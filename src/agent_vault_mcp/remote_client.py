"""Stdlib-only Streamable HTTP MCP transport and profile storage client for remote CLI."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import json
import os
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__

_RETRYABLE_CONN_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


def _profiles_path() -> Path:
    env_path = os.environ.get("AGENT_VAULT_PROFILES_FILE", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return (base / "agent-vault" / "profiles.json").resolve()


def _load_profiles() -> dict[str, Any]:
    path = _profiles_path()
    if not path.is_file():
        return {"default_profile": None, "profiles": {}}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return {"default_profile": None, "profiles": {}}
    profiles = raw.get("profiles")
    if not isinstance(profiles, dict):
        profiles = {}
    default_profile = raw.get("default_profile")
    if default_profile is not None:
        default_profile = str(default_profile)
    return {"default_profile": default_profile, "profiles": profiles}


def _save_profiles(data: dict[str, Any]) -> Path:
    path = _profiles_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".profiles-", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Server URL must use http:// or https:// scheme (got {url!r})")
    clean = url.strip().rstrip("/")
    if clean.endswith("/mcp"):
        clean = clean[:-4].rstrip("/")
    return clean


def _mask_token(token: str) -> str:
    if not token:
        return ""
    if len(token) <= 8:
        return "***"
    return f"{token[:4]}...{token[-4:]}"


def _resolve_connection(args: argparse.Namespace, *, require_token: bool = True) -> tuple[str, str, str | None]:
    """Resolve (url, token, profile_name) using precedence: CLI flags > env vars > profile."""
    profile_name = getattr(args, "profile", None)
    flag_url = getattr(args, "url", None)
    flag_token = getattr(args, "token", None)

    env_url = os.environ.get("AGENT_VAULT_URL", "").strip()
    env_token = os.environ.get("AGENT_VAULT_TOKEN", "").strip()

    store = _load_profiles()
    profiles: dict[str, Any] = store["profiles"]
    chosen_profile = str(profile_name).strip() if profile_name else store.get("default_profile")
    entry: dict[str, Any] = {}
    if profile_name:
        if chosen_profile not in profiles:
            raise ValueError(f"Profile '{chosen_profile}' not found in {_profiles_path()}")
        entry = profiles[chosen_profile]
    elif chosen_profile and chosen_profile in profiles:
        entry = profiles[chosen_profile]

    url = (flag_url or env_url or str(entry.get("url") or "")).strip().rstrip("/")
    token = (flag_token or env_token or str(entry.get("token") or "")).strip()

    if not url:
        raise ValueError(
            "Remote server URL is required (pass --url, set AGENT_VAULT_URL, "
            "or configure a profile with 'agent-vault remote profile set')."
        )
    if require_token and not token:
        raise ValueError(
            "Remote bearer token is required (pass --token, set AGENT_VAULT_TOKEN, "
            "or pair/configure a profile)."
        )
    url = _validate_http_url(url)
    return url, token, chosen_profile


def _decode_response_bytes(raw: bytes, headers: dict[str, str]) -> str:
    if "gzip" in headers.get("content-encoding", "").lower() and raw:
        try:
            raw = gzip.decompress(raw)
        except OSError:
            pass
    return raw.decode("utf-8", errors="replace")


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block cross-origin redirects and https->http downgrades during signed downloads."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        src = urllib.parse.urlsplit(req.full_url)
        dst = urllib.parse.urlsplit(newurl)
        if dst.scheme not in ("http", "https"):
            raise urllib.error.URLError(f"Refusing redirect to unsupported scheme: {dst.scheme!r}")
        if src.scheme == "https" and dst.scheme != "https":
            raise urllib.error.URLError("Refusing HTTPS to HTTP downgrade redirect")
        if (src.scheme.lower(), src.netloc.lower()) != (dst.scheme.lower(), dst.netloc.lower()):
            raise urllib.error.URLError(f"Refusing cross-origin redirect to {dst.scheme}://{dst.netloc}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_verified_file(
    url: str,
    dest_path: Path,
    *,
    expected_sha256: str = "",
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Download a signed asset URL to a temp file, verify SHA-256, and atomically move into place."""
    validated_url = urllib.parse.urlsplit(url.strip())
    if validated_url.scheme not in ("http", "https") or not validated_url.netloc:
        raise ValueError(f"Download URL must use http:// or https:// scheme (got {url!r})")
    dest = dest_path.expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    expected = expected_sha256.strip().lower()
    opener = urllib.request.build_opener(_SameOriginRedirectHandler())
    req = urllib.request.Request(url, method="GET")
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=".avm-dl-", suffix=".tmp")
    tmp = Path(tmp_name)
    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        with opener.open(req, timeout=timeout) as resp, os.fdopen(fd, "wb") as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                fh.write(chunk)
                total_bytes += len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        digest = hasher.hexdigest()
        if expected and digest != expected:
            tmp.unlink(missing_ok=True)
            raise ValueError(f"SHA-256 mismatch: expected {expected}, got {digest}")
        os.replace(tmp, dest)
        return {
            "downloaded": True,
            "path": str(dest),
            "size_bytes": total_bytes,
            "sha256": digest,
            "verified": bool(expected),
        }
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


class _KeepAliveHTTPClient:
    """Single persistent HTTP/HTTPS keep-alive connection with transparent gzip decoding."""

    def __init__(self, base_url: str, timeout: float = 30.0) -> None:
        parsed = urllib.parse.urlparse(_validate_http_url(base_url))
        self._scheme = parsed.scheme
        self._host = parsed.hostname or ""
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._timeout = timeout
        self._conn: http.client.HTTPConnection | None = None

    def __enter__(self) -> _KeepAliveHTTPClient:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _get_conn(self) -> http.client.HTTPConnection:
        if self._conn is None:
            if self._scheme == "https":
                self._conn = http.client.HTTPSConnection(
                    self._host,
                    self._port,
                    timeout=self._timeout,
                    context=ssl.create_default_context(),
                )
            else:
                self._conn = http.client.HTTPConnection(
                    self._host,
                    self._port,
                    timeout=self._timeout,
                )
        return self._conn

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def _resolve_path(self, path: str) -> str:
        rel = path if path.startswith("/") else f"/{path}"
        return f"{self._base_path}{rel}" if self._base_path else rel

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        req_headers = dict(headers or {})
        req_headers.setdefault("Accept-Encoding", "gzip")
        req_headers.setdefault("Connection", "keep-alive")
        if payload is not None:
            req_headers.setdefault("Content-Type", "application/json")
        target_path = self._resolve_path(path)
        allow_retry = method.upper() in ("GET", "HEAD", "DELETE", "OPTIONS") or (
            isinstance(payload, dict) and payload.get("method") in ("initialize", "notifications/initialized")
        )

        for attempt in range(2):
            conn = self._get_conn()
            try:
                conn.request(method, target_path, body=body_bytes, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                status = int(resp.status)
                if resp_headers.get("connection", "").lower() == "close":
                    self.close()
                return status, resp_headers, _decode_response_bytes(raw, resp_headers)
            except _RETRYABLE_CONN_ERRORS:
                self.close()
                if attempt == 0 and allow_retry:
                    continue
                raise
        raise RuntimeError("Unreachable retry state")


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], str]:
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    req_headers.setdefault("Accept-Encoding", "gzip")
    if payload is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw_text = _decode_response_bytes(resp.read(), resp_headers)
            return int(resp.status), resp_headers, raw_text
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        raw_text = _decode_response_bytes(exc.read(), resp_headers)
        return int(exc.code), resp_headers, raw_text


def _parse_sse_or_json(
    content_type: str,
    text: str,
    *,
    expected_id: int | str | None = None,
) -> dict[str, Any]:
    if "application/json" in content_type.lower():
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
        return {"result": parsed}
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush_event() -> None:
        if not data_lines:
            return
        raw_ev = "\n".join(data_lines).strip()
        data_lines.clear()
        if not raw_ev:
            return
        try:
            obj = json.loads(raw_ev)
        except ValueError:
            return
        if isinstance(obj, dict):
            events.append(obj)

    for line in text.splitlines():
        if line == "":
            _flush_event()
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush_event()

    if expected_id is not None:
        for ev in events:
            if ev.get("id") == expected_id:
                return ev
    for ev in reversed(events):
        if "result" in ev or "error" in ev:
            return ev
    if events:
        return events[-1]
    stripped = text.strip()
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    raise RuntimeError(f"Unexpected MCP response payload: {text[:400]!r}")


def _extract_tool_output(rpc_payload: dict[str, Any]) -> tuple[bool, Any]:
    if "error" in rpc_payload and rpc_payload["error"] is not None:
        return True, rpc_payload["error"]
    result = rpc_payload.get("result")
    if not isinstance(result, dict):
        return False, result
    is_error = bool(result.get("isError"))
    structured = result.get("structuredContent")
    if not is_error and structured is not None:
        return False, structured
    content = result.get("content")
    if isinstance(content, list):
        texts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text") or ""))
        joined = "\n".join(texts).strip()
        if not is_error and joined:
            try:
                return False, json.loads(joined)
            except ValueError:
                return False, joined
        return is_error, joined or result
    return is_error, result


def mcp_call_tool(
    url: str,
    token: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    timeout: float = 30.0,
) -> tuple[bool, Any]:
    """Call an MCP tool over Streamable HTTP using stdlib keep-alive + gzip."""
    base_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    with _KeepAliveHTTPClient(url, timeout=timeout) as client:
        status, headers, text = client.request(
            "POST",
            "/mcp",
            payload={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "agent-vault-remote", "version": __version__},
                },
            },
            headers=base_headers,
        )
        if status >= 300:
            return True, {"http_status": status, "detail": text, "location": headers.get("location")}

        session_id = headers.get("mcp-session-id")
        session_headers = dict(base_headers)
        if session_id:
            session_headers["mcp-session-id"] = session_id

        try:
            init_status, _init_headers, init_text = client.request(
                "POST",
                "/mcp",
                payload={"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers=session_headers,
            )
            if init_status >= 300:
                return True, {"http_status": init_status, "detail": init_text, "location": _init_headers.get("location")}
            call_status, call_headers, call_text = client.request(
                "POST",
                "/mcp",
                payload={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                },
                headers=session_headers,
            )
            if call_status >= 300:
                return True, {"http_status": call_status, "detail": call_text, "location": call_headers.get("location")}
            parsed = _parse_sse_or_json(call_headers.get("content-type", ""), call_text, expected_id=2)
            return _extract_tool_output(parsed)
        finally:
            if session_id:
                try:
                    client.request("DELETE", "/mcp", headers=session_headers)
                except (http.client.HTTPException, OSError) as exc:
                    if os.environ.get("AGENT_VAULT_DEBUG"):
                        print(f"debug: DELETE /mcp cleanup failed: {exc}", file=sys.stderr)
