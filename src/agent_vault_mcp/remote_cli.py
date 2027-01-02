"""Agnostic, stdlib-only remote HTTP/MCP CLI for Agent Vault MCP."""

from __future__ import annotations

import argparse
import base64
import gzip
import http.client
import json
import os
import ssl
import sys
import tempfile
import time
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
    # Parse SSE event blocks delimited by blank lines, accumulating multi-line data: fields.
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


def _print_result(data: Any, *, is_error: bool = False) -> int:
    stream = sys.stderr if is_error else sys.stdout
    if isinstance(data, (dict, list)):
        print(json.dumps(data, indent=2, ensure_ascii=False), file=stream)
    else:
        print(str(data), file=stream)
    return 1 if is_error else 0


def _split_csv(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def _cmd_profile_set(args: argparse.Namespace) -> int:
    name = args.name.strip()
    if not name:
        raise ValueError("Profile name must not be empty")
    url = args.url.strip().rstrip("/")
    token = args.token.strip()
    if not url or not token:
        raise ValueError("Both --url and --token are required")
    url = _validate_http_url(url)
    data = _load_profiles()
    data["profiles"][name] = {"url": url, "token": token}
    if args.default or not data.get("default_profile"):
        data["default_profile"] = name
    path = _save_profiles(data)
    return _print_result(
        {
            "saved": True,
            "profile": name,
            "url": url,
            "token_preview": _mask_token(token),
            "is_default": data.get("default_profile") == name,
            "profiles_file": str(path),
        }
    )


def _cmd_profile_list(_args: argparse.Namespace) -> int:
    data = _load_profiles()
    default_name = data.get("default_profile")
    out = []
    for name in sorted(data["profiles"].keys()):
        entry = data["profiles"][name]
        token = str(entry.get("token") or "")
        out.append(
            {
                "name": name,
                "url": str(entry.get("url") or ""),
                "has_token": bool(token),
                "token_preview": _mask_token(token),
                "is_default": name == default_name,
            }
        )
    return _print_result(
        {
            "profiles_file": str(_profiles_path()),
            "default_profile": default_name,
            "count": len(out),
            "profiles": out,
        }
    )


def _cmd_profile_use(args: argparse.Namespace) -> int:
    name = args.name.strip()
    data = _load_profiles()
    if name not in data["profiles"]:
        raise ValueError(f"Profile '{name}' not found in {_profiles_path()}")
    data["default_profile"] = name
    path = _save_profiles(data)
    return _print_result({"default_profile": name, "profiles_file": str(path)})


def _cmd_health(args: argparse.Namespace) -> int:
    url, token, _profile = _resolve_connection(args, require_token=False)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    status, _resp_headers, text = _http_json("GET", f"{url}/healthz", headers=headers)
    try:
        payload = json.loads(text)
    except ValueError:
        payload = {"status": "error", "http_status": status, "body": text}
    return _print_result(payload, is_error=status >= 400)


def _cmd_login(args: argparse.Namespace) -> int:
    """Authenticate a CLI/headless profile using OAuth 2.0 Device Flow (RFC 8628)."""
    url = (getattr(args, "url", None) or os.environ.get("AGENT_VAULT_URL", "")).strip().rstrip("/")
    if not url:
        raise ValueError("--url (or AGENT_VAULT_URL) is required for login")
    url = _validate_http_url(url)
    client_id = (args.client_id or "").strip()
    client_name = (args.client_name or "Agent Vault Remote CLI").strip()
    scope = (args.scope or "read write").strip()

    # Register a public OAuth client via DCR when no explicit client_id is supplied so
    # issued refresh tokens can be rotated via /oauth/token.
    if not client_id:
        reg_status, _reg_hdrs, reg_text = _http_json(
            "POST",
            f"{url}/oauth/register",
            payload={
                "client_name": client_name,
                "token_endpoint_auth_method": "none",
                "grant_types": ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
                "response_types": [],
                "redirect_uris": ["http://127.0.0.1/callback"],
            },
            timeout=20.0,
        )
        if 200 <= reg_status < 300:
            try:
                reg_data = json.loads(reg_text)
                client_id = str(reg_data.get("client_id") or "").strip()
            except ValueError:
                pass
        if not client_id:
            client_id = "agent-vault-remote-cli"

    form = urllib.parse.urlencode(
        {"client_id": client_id, "client_name": client_name, "scope": scope}
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{url}/oauth/device/code",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            dev_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return _print_result({"error": "device_code_failed", "http_status": exc.code, "detail": detail}, is_error=True)

    user_code = str(dev_data["user_code"])
    device_code = str(dev_data["device_code"])
    ver_uri = str(dev_data.get("verification_uri_complete") or dev_data.get("verification_uri") or f"{url}/device")
    interval = float(args.poll_interval if args.poll_interval is not None else dev_data.get("interval", 5))
    timeout_s = float(args.timeout if args.timeout is not None else dev_data.get("expires_in", 600))
    deadline = time.monotonic() + max(5.0, timeout_s)

    print(
        f"Open {ver_uri} in your browser and approve code: {user_code}",
        file=sys.stderr,
        flush=True,
    )

    while time.monotonic() < deadline:
        time.sleep(max(0.05, interval))
        poll_body = urllib.parse.urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": device_code,
                "client_id": client_id,
            }
        ).encode("utf-8")
        poll_req = urllib.request.Request(
            f"{url}/oauth/token",
            data=poll_body,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(poll_req, timeout=20.0) as resp:
                tok_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(err_raw)
            except ValueError:
                return _print_result({"error": "invalid_response", "http_status": exc.code, "detail": err_raw}, is_error=True)
            err_code = str(err_obj.get("error") or "")
            if err_code in ("authorization_pending", "slow_down"):
                if err_code == "slow_down":
                    interval += 5.0
                continue
            return _print_result(err_obj, is_error=True)

        except (urllib.error.URLError, TimeoutError, OSError):
            continue

        access_token = str(tok_data["access_token"])
        profile_name = (getattr(args, "profile", None) or "default").strip() or "default"
        data = _load_profiles()
        data["profiles"][profile_name] = {
            "url": url,
            "token": access_token,
            "refresh_token": str(tok_data.get("refresh_token") or ""),
            "client_id": client_id,
        }
        if not data.get("default_profile") or getattr(args, "profile", None):
            data["default_profile"] = profile_name
        path = _save_profiles(data)
        return _print_result(
            {
                "logged_in": True,
                "profile": profile_name,
                "profiles_file": str(path),
                "url": url,
                "scope": tok_data.get("scope"),
                "expires_in": tok_data.get("expires_in"),
                "token_preview": _mask_token(access_token),
            }
        )

    return _print_result({"error": "expired_token", "detail": "Timed out waiting for device approval"}, is_error=True)


def _cmd_pair(args: argparse.Namespace) -> int:
    url = (getattr(args, "url", None) or os.environ.get("AGENT_VAULT_URL", "")).strip().rstrip("/")
    if not url:
        raise ValueError("--url (or AGENT_VAULT_URL) is required for pairing")
    url = _validate_http_url(url)
    body: dict[str, Any] = {"code": args.code.strip()}
    if args.label:
        body["label"] = args.label.strip()
    status, _headers, text = _http_json("POST", f"{url}/auth/pair", payload=body)
    try:
        payload = json.loads(text)
    except ValueError:
        return _print_result({"error": "invalid_response", "http_status": status, "body": text}, is_error=True)
    if status >= 400:
        return _print_result(payload, is_error=True)

    profile_name = (getattr(args, "profile", None) or "default").strip() or "default"
    data = _load_profiles()
    data["profiles"][profile_name] = {"url": url, "token": str(payload["token"])}
    if not data.get("default_profile") or getattr(args, "profile", None):
        data["default_profile"] = profile_name
    path = _save_profiles(data)
    return _print_result(
        {
            "paired": True,
            "profile": profile_name,
            "profiles_file": str(path),
            "url": url,
            "token_id": payload.get("id"),
            "principal_id": payload.get("principal_id"),
            "principal_slug": payload.get("principal_slug"),
            "label": payload.get("label"),
            "scopes": payload.get("scopes"),
            "token_preview": _mask_token(str(payload.get("token") or "")),
        }
    )


def _run_tool(args: argparse.Namespace, tool_name: str, arguments: dict[str, Any]) -> int:
    url, token, _profile = _resolve_connection(args, require_token=True)
    is_err, output = mcp_call_tool(url, token, tool_name, arguments)
    return _print_result(output, is_error=is_err)


def _cmd_memory_index(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "limit": args.limit,
        "offset": args.offset,
        "include_superseded": bool(args.include_superseded),
    }
    if args.scope:
        payload["scope"] = args.scope
    if args.tag:
        payload["tag"] = args.tag
    return _run_tool(args, "memory_index", payload)


def _cmd_memory_digest(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "memory_digest",
        {"budget": args.budget},
    )


def _cmd_memory_search(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "query": args.query,
        "limit": args.limit,
        "mode": args.mode,
        "include_superseded": bool(args.include_superseded),
    }
    if args.scope:
        payload["scope"] = args.scope
    if args.tag:
        payload["tag"] = args.tag
    return _run_tool(args, "memory_search", payload)


def _cmd_memory_get(args: argparse.Namespace) -> int:
    return _run_tool(args, "memory_get", {"uid": args.uid})


def _cmd_memory_append(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "title": args.title,
        "body": args.body,
        "scope": args.scope,
        "on_duplicate": args.on_duplicate,
        "visibility": args.visibility,
    }
    if args.ts:
        payload["ts"] = args.ts
    if args.idempotency_key:
        payload["idempotency_key"] = args.idempotency_key
    tags = _split_csv(args.tags)
    if tags is not None:
        payload["tags"] = tags
    return _run_tool(args, "memory_append", payload)


def _cmd_memory_supersede(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "target_uid": args.target_uid,
        "replace_assets": bool(args.replace_assets),
    }
    if args.title is not None:
        payload["title"] = args.title
    if args.body is not None:
        payload["body"] = args.body
    if args.scope is not None:
        payload["scope"] = args.scope
    if args.ts is not None:
        payload["ts"] = args.ts
    if args.visibility is not None:
        payload["visibility"] = args.visibility
    tags = _split_csv(args.tags)
    if tags is not None:
        payload["tags"] = tags
    attach = _split_csv(args.attach)
    if attach is not None:
        payload["attach_asset_uids"] = attach
    detach = _split_csv(args.detach)
    if detach is not None:
        payload["detach_asset_uids"] = detach
    return _run_tool(args, "memory_supersede", payload)


def _cmd_asset_list(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"limit": args.limit, "offset": args.offset}
    if args.tag:
        payload["tag"] = args.tag
    if args.kind:
        payload["kind"] = args.kind
    return _run_tool(args, "asset_list", payload)


def _cmd_asset_search(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"query": args.query, "limit": args.limit}
    if args.tag:
        payload["tag"] = args.tag
    if args.kind:
        payload["kind"] = args.kind
    return _run_tool(args, "asset_search", payload)


def _cmd_asset_get(args: argparse.Namespace) -> int:
    return _run_tool(args, "asset_get", {"uid": args.uid})


def _cmd_asset_upload(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Asset file not found: {path}")
    data = path.read_bytes()
    payload: dict[str, Any] = {
        "filename": args.filename or path.name,
        "description": args.description or "",
        "visibility": args.visibility,
    }
    if args.title:
        payload["title"] = args.title
    if args.kind:
        payload["kind"] = args.kind
    if args.memory_uid:
        payload["memory_uid"] = args.memory_uid
    if args.mime_type:
        payload["mime_type"] = args.mime_type
    if args.ts:
        payload["ts"] = args.ts
    tags = _split_csv(args.tags)
    if tags is not None:
        payload["tags"] = tags
    payload["content_base64"] = base64.b64encode(data).decode("ascii")
    return _run_tool(args, "asset_upload", payload)


def _cmd_scopes(args: argparse.Namespace) -> int:
    return _run_tool(args, "vault_scopes", {})


def _cmd_tags(args: argparse.Namespace) -> int:
    return _run_tool(args, "vault_tags", {"limit": args.limit})


def register_remote_parser(subparsers: argparse._SubParsersAction[Any]) -> argparse.ArgumentParser:
    """Attach the agnostic 'remote' command tree to the root agent-vault CLI parser."""
    conn_opts = argparse.ArgumentParser(add_help=False)
    conn_opts.add_argument(
        "--profile",
        default=argparse.SUPPRESS,
        help="Named profile from profiles.json (env: AGENT_VAULT_PROFILES_FILE)",
    )
    conn_opts.add_argument(
        "--url",
        default=argparse.SUPPRESS,
        help="Server base URL (overrides AGENT_VAULT_URL and profile)",
    )
    conn_opts.add_argument(
        "--token",
        default=argparse.SUPPRESS,
        help="Bearer token (overrides AGENT_VAULT_TOKEN and profile)",
    )

    p_remote = subparsers.add_parser(
        "remote",
        help="Client-agnostic remote CLI for Agent Vault MCP servers",
        parents=[conn_opts],
    )
    remote_sub = p_remote.add_subparsers(dest="remote_command", required=True)

    # profile
    p_profile = remote_sub.add_parser("profile", help="Manage remote server connection profiles")
    prof_sub = p_profile.add_subparsers(dest="profile_command", required=True)

    p_prof_set = prof_sub.add_parser("set", help="Create or update a named connection profile")
    p_prof_set.add_argument("name", help="Profile name")
    p_prof_set.add_argument("--url", required=True, help="Server base URL")
    p_prof_set.add_argument("--token", required=True, help="Bearer token")
    p_prof_set.add_argument("--default", action="store_true", help="Mark as default profile")
    p_prof_set.set_defaults(func=_cmd_profile_set)

    p_prof_list = prof_sub.add_parser("list", help="List configured profiles (tokens masked)")
    p_prof_list.set_defaults(func=_cmd_profile_list)

    p_prof_use = prof_sub.add_parser("use", help="Switch the default profile")
    p_prof_use.add_argument("name", help="Profile name to activate")
    p_prof_use.set_defaults(func=_cmd_profile_use)

    # health
    p_health = remote_sub.add_parser("health", help="Check remote /healthz status", parents=[conn_opts])
    p_health.set_defaults(func=_cmd_health)

    # login (RFC 8628 Device Flow)
    p_login = remote_sub.add_parser(
        "login",
        help="Authenticate via OAuth 2.0 Device Flow (RFC 8628) in your browser and save to a profile",
        parents=[conn_opts],
    )
    p_login.add_argument("--client-id", default="agent-vault-remote-cli")
    p_login.add_argument("--client-name", default="Agent Vault Remote CLI")
    p_login.add_argument("--scope", default="read write")
    p_login.add_argument("--poll-interval", type=float, default=None)
    p_login.add_argument("--timeout", type=float, default=None)
    p_login.set_defaults(func=_cmd_login)

    # pair
    p_pair = remote_sub.add_parser(
        "pair",
        help="Redeem a single-use pairing code and save credentials to a profile",
        parents=[conn_opts],
    )
    p_pair.add_argument("--code", required=True, help="Single-use pairing code (e.g. ABCD-1234)")
    p_pair.add_argument("--label", default=None, help="Optional override for device token label")
    p_pair.set_defaults(func=_cmd_pair)

    # scopes
    p_scopes = remote_sub.add_parser("scopes", help="List configured scopes for the active user", parents=[conn_opts])
    p_scopes.set_defaults(func=_cmd_scopes)

    # tags
    p_tags = remote_sub.add_parser("tags", help="List allowed tags with memory and asset counts", parents=[conn_opts])
    p_tags.add_argument("--limit", type=int, default=50, help="Maximum tags to return")
    p_tags.set_defaults(func=_cmd_tags)

    # memory
    p_mem = remote_sub.add_parser("memory", help="Query and write remote episodic memories")
    mem_sub = p_mem.add_subparsers(dest="memory_command", required=True)

    p_m_idx = mem_sub.add_parser("index", help="Show compact memory index", parents=[conn_opts])
    p_m_idx.add_argument("--limit", type=int, default=30)
    p_m_idx.add_argument("--offset", type=int, default=0)
    p_m_idx.add_argument("--scope", default=None)
    p_m_idx.add_argument("--tag", default=None)
    p_m_idx.add_argument("--include-superseded", action="store_true")
    p_m_idx.set_defaults(func=_cmd_memory_index)

    p_m_dig = mem_sub.add_parser("digest", help="Fetch startup memory digest", parents=[conn_opts])
    p_m_dig.add_argument("--budget", type=int, default=400)
    p_m_dig.set_defaults(func=_cmd_memory_digest)

    p_m_search = mem_sub.add_parser("search", help="Search episodic memories", parents=[conn_opts])
    p_m_search.add_argument("query", help="Search query")
    p_m_search.add_argument("--limit", type=int, default=8)
    p_m_search.add_argument("--mode", default="relevant")
    p_m_search.add_argument("--scope", default=None)
    p_m_search.add_argument("--tag", default=None)
    p_m_search.add_argument("--include-superseded", action="store_true")
    p_m_search.set_defaults(func=_cmd_memory_search)

    p_m_get = mem_sub.add_parser("get", help="Retrieve a memory by UID", parents=[conn_opts])
    p_m_get.add_argument("uid", help="Memory UID or unique prefix")
    p_m_get.set_defaults(func=_cmd_memory_get)

    p_m_app = mem_sub.add_parser("append", help="Append a new memory", parents=[conn_opts])
    p_m_app.add_argument("--title", required=True)
    p_m_app.add_argument("--body", required=True)
    p_m_app.add_argument("--scope", default="journal")
    p_m_app.add_argument("--ts", default=None)
    p_m_app.add_argument("--tags", default=None, help="Comma-separated tags")
    p_m_app.add_argument("--idempotency-key", default=None)
    p_m_app.add_argument("--on-duplicate", default="warn")
    p_m_app.add_argument("--visibility", default="private", choices=("private", "shared", "public"))
    p_m_app.set_defaults(func=_cmd_memory_append)

    p_m_sup = mem_sub.add_parser("supersede", help="Supersede an existing memory", parents=[conn_opts])
    p_m_sup.add_argument("target_uid", help="Target memory UID to supersede")
    p_m_sup.add_argument("--title", default=None)
    p_m_sup.add_argument("--body", default=None)
    p_m_sup.add_argument("--scope", default=None)
    p_m_sup.add_argument("--ts", default=None)
    p_m_sup.add_argument("--tags", default=None, help="Comma-separated tags")
    p_m_sup.add_argument("--attach", default=None, help="Comma-separated asset UIDs to attach")
    p_m_sup.add_argument("--detach", default=None, help="Comma-separated asset UIDs to detach")
    p_m_sup.add_argument("--replace-assets", action="store_true")
    p_m_sup.add_argument("--visibility", default=None, choices=("private", "shared", "public"))
    p_m_sup.set_defaults(func=_cmd_memory_supersede)

    # asset
    p_asset = remote_sub.add_parser("asset", help="Query and upload remote vault assets")
    asset_sub = p_asset.add_subparsers(dest="asset_command", required=True)

    p_a_list = asset_sub.add_parser("list", help="List cataloged assets", parents=[conn_opts])
    p_a_list.add_argument("--tag", default=None)
    p_a_list.add_argument("--kind", default=None)
    p_a_list.add_argument("--limit", type=int, default=20)
    p_a_list.add_argument("--offset", type=int, default=0)
    p_a_list.set_defaults(func=_cmd_asset_list)

    p_a_search = asset_sub.add_parser("search", help="Search cataloged assets", parents=[conn_opts])
    p_a_search.add_argument("query", help="Search query")
    p_a_search.add_argument("--tag", default=None)
    p_a_search.add_argument("--kind", default=None)
    p_a_search.add_argument("--limit", type=int, default=10)
    p_a_search.set_defaults(func=_cmd_asset_search)

    p_a_get = asset_sub.add_parser("get", help="Retrieve asset metadata by UID", parents=[conn_opts])
    p_a_get.add_argument("uid", help="Asset UID or unique prefix")
    p_a_get.set_defaults(func=_cmd_asset_get)

    p_a_up = asset_sub.add_parser("upload", help="Upload a file via MCP asset_upload", parents=[conn_opts])
    p_a_up.add_argument("file", help="Local file path to upload")
    p_a_up.add_argument("--filename", default=None, help="Override stored filename")
    p_a_up.add_argument("--title", default=None)
    p_a_up.add_argument("--description", default="")
    p_a_up.add_argument("--tags", default=None, help="Comma-separated tags")
    p_a_up.add_argument("--kind", default=None)
    p_a_up.add_argument("--memory-uid", default=None)
    p_a_up.add_argument("--mime-type", default=None)
    p_a_up.add_argument("--ts", default=None)
    p_a_up.add_argument("--visibility", default="private", choices=("private", "shared", "public"))
    p_a_up.set_defaults(func=_cmd_asset_upload)

    return p_remote
