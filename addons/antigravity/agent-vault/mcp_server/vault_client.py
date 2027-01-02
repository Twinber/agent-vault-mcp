#!/usr/bin/env python3
"""Persistent Streamable HTTP MCP client for Agent Vault MCP (stdlib only)."""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import mimetypes
import os
import ssl
import tempfile
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

from cache import chmod_private_fd, ensure_private_dir

logger = logging.getLogger("agent_vault_app.vault_client")

CLIENT_VERSION = "0.4.4"
_MAX_REDIRECTS = 3
_RETRYABLE_CONN_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


class SessionExpiredError(RuntimeError):
    """Raised when the remote MCP session is missing or expired (safe to re-init once)."""


class TransportError(RuntimeError):
    """Raised on transient network/socket errors talking to the MCP endpoint."""


class ToolNotFoundError(RuntimeError):
    """Raised when the remote MCP server does not expose the requested tool."""


class UnauthorizedError(RuntimeError):
    """Raised when the remote MCP server rejects the bearer token (HTTP 401)."""


def _origin_key(url: str) -> tuple[str, str, int]:
    """Return normalized ``(scheme, hostname, effective_port)`` for an http(s) URL."""
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Disallowed URL scheme '{scheme}' (only http/https allowed)")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"URL is missing hostname: {url}")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _make_connection(
    scheme: str,
    host: str,
    port: int,
    timeout: float,
) -> http.client.HTTPConnection:
    if scheme == "https":
        ctx = ssl.create_default_context()
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _request_path(parsed: urllib.parse.SplitResult | urllib.parse.ParseResult) -> str:
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _parse_mcp_payload(
    raw_bytes: bytes,
    content_type: str,
    *,
    expected_id: int | str | None = None,
) -> dict[str, Any]:
    text = raw_bytes.decode("utf-8", errors="replace")
    if "application/json" in content_type.lower():
        return json.loads(text)
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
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
            _flush()
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()

    if expected_id is not None:
        for ev in events:
            if ev.get("id") == expected_id:
                return ev
    for ev in reversed(events):
        if "result" in ev or "error" in ev:
            return ev
    if events:
        return events[-1]
    raise RuntimeError(f"Unparseable MCP response ({content_type}): {text[:300]}")


def _is_tool_not_found_msg(msg: str) -> bool:
    low = (msg or "").lower()
    return any(
        needle in low
        for needle in (
            "unknown tool",
            "tool not found",
            "not found: tool",
            "no such tool",
            "-32601",
        )
    )


def _is_session_expired_msg(msg: str) -> bool:
    low = (msg or "").lower()
    return any(
        needle in low
        for needle in (
            "session not found",
            "invalid session",
            "session expired",
            "unknown session",
            "mcp-session-id",
        )
    )


class VaultMCPClient:
    """Thread-local Streamable HTTP MCP client with persistent keep-alive connections."""

    def __init__(self, base_url: str, token: str, timeout: float = 40.0) -> None:
        clean_url = base_url.rstrip("/")
        if clean_url.endswith("/mcp"):
            clean_url = clean_url[:-4]
        self.base_url = clean_url
        self._origin = _origin_key(self.base_url)
        parsed = urllib.parse.urlparse(self.base_url)
        self._base_path = parsed.path.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.session_id: str | None = None
        self._req_id = 0
        self._conn: http.client.HTTPConnection | None = None

    def _get_conn(self) -> http.client.HTTPConnection:
        if self._conn is None:
            scheme, host, port = self._origin
            self._conn = _make_connection(scheme, host, port, self.timeout)
        return self._conn

    def _reset_conn(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def _mcp_path(self) -> str:
        return f"{self._base_path}/mcp" if self._base_path else "/mcp"

    def _post_mcp(self, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        had_session = bool(self.session_id)
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Connection": "keep-alive",
        }
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        data = json.dumps(payload).encode("utf-8")
        path = self._mcp_path()
        req_method = str(payload.get("method") or "")
        params_obj = payload.get("params")
        tool_name = str(params_obj.get("name") or "") if isinstance(params_obj, dict) else ""
        is_safe_retry = req_method in ("initialize", "notifications/initialized") or tool_name in (
            "memory_index",
            "memory_digest",
            "memory_search",
            "memory_get",
            "memory_around",
            "memory_related",
            "memory_graph",
            "vault_scopes",
            "vault_tags",
            "asset_list",
            "asset_search",
            "asset_get",
            "asset_signed_url",
            "resource_grants",
        )

        for attempt in range(2):
            conn = self._get_conn()
            try:
                conn.request("POST", path, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                status = resp.status
                if resp_headers.get("connection", "").lower() == "close":
                    self._reset_conn()
                break
            except _RETRYABLE_CONN_ERRORS as exc:
                self._reset_conn()
                if attempt == 0 and is_safe_retry:
                    continue
                raise TransportError(f"Connection failed talking to MCP endpoint: {exc}") from exc
            except (OSError, http.client.HTTPException) as exc:
                self._reset_conn()
                raise TransportError(f"Transport error talking to MCP endpoint: {exc}") from exc

        if status >= 400:
            err_body = raw.decode("utf-8", errors="replace")
            if status == 401:
                raise UnauthorizedError(f"Authentication rejected (HTTP 401): {err_body[:200]}")
            if status == 404 and had_session:
                raise SessionExpiredError(f"MCP session expired (HTTP 404): {err_body[:200]}")
            if status in (400, 404) and had_session and _is_session_expired_msg(err_body):
                raise SessionExpiredError(f"MCP session expired (HTTP {status}): {err_body[:200]}")
            raise RuntimeError(f"HTTP {status} from MCP endpoint: {err_body}")
        return status, resp_headers, raw

    def initialize(self) -> None:
        self._req_id += 1
        _, hdrs, raw = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "agent-vault-mcp-app", "version": CLIENT_VERSION},
                },
            }
        )
        sid = hdrs.get("mcp-session-id")
        if sid:
            self.session_id = sid
        _parse_mcp_payload(raw, hdrs.get("content-type", ""))
        self._post_mcp({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.session_id is None:
            self.initialize()
        self._req_id += 1
        _, hdrs, raw = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            }
        )
        parsed = _parse_mcp_payload(raw, hdrs.get("content-type", ""))
        if "error" in parsed:
            err = parsed["error"]
            err_code = err.get("code") if isinstance(err, dict) else None
            err_msg = str(err)
            if err_code == -32601 or _is_tool_not_found_msg(err_msg):
                raise ToolNotFoundError(f"Tool '{name}' not found: {err_msg}")
            if _is_session_expired_msg(err_msg):
                raise SessionExpiredError(f"MCP session expired: {err_msg}")
            raise RuntimeError(f"MCP error: {err}")
        result = parsed.get("result", {})
        content = result.get("content", [])
        text = content[0].get("text", "{}") if content else "{}"
        if result.get("isError"):
            if _is_tool_not_found_msg(text):
                raise ToolNotFoundError(f"Tool '{name}' not found: {text}")
            if _is_session_expired_msg(text):
                raise SessionExpiredError(f"MCP session expired: {text}")
            raise RuntimeError(f"Tool '{name}' failed: {text}")
        return json.loads(text)

    def _upload_path(self) -> str:
        return f"{self._base_path}/assets/upload" if self._base_path else "/assets/upload"

    def upload_file(self, file_path: Path) -> dict[str, Any]:
        """Upload a local file via multipart/form-data POST /assets/upload (stdlib only)."""
        src = Path(file_path)
        if not src.is_file():
            raise FileNotFoundError(f"File not found: {src}")
        boundary = f"----AgentVaultBoundary{uuid.uuid4().hex}"
        mime = mimetypes.guess_type(src.name)[0] or "application/octet-stream"
        file_bytes = src.read_bytes()
        safe_name = src.name.replace('"', "_").replace("\r", "_").replace("\n", "_")

        body = bytearray()
        body.extend(f"--{boundary}\r\n".encode())
        body.extend(
            f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'.encode()
        )
        body.extend(f"Content-Type: {mime}\r\n\r\n".encode())
        body.extend(file_bytes)
        body.extend(f"\r\n--{boundary}--\r\n".encode())

        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(body)),
        }
        scheme, host, port = self._origin
        upload_conn: http.client.HTTPConnection | None = None
        try:
            upload_conn = _make_connection(scheme, host, port, max(self.timeout, 120.0))
            upload_conn.request("POST", self._upload_path(), body=bytes(body), headers=headers)
            resp = upload_conn.getresponse()
            raw = resp.read()
            status = resp.status
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(f"Upload transport error: {exc}") from exc
        finally:
            if upload_conn is not None:
                try:
                    upload_conn.close()
                except OSError:
                    pass

        if status == 401:
            err_body = raw.decode("utf-8", errors="replace")
            raise UnauthorizedError(f"Authentication rejected (HTTP 401): {err_body[:200]}")
        if status >= 400:
            err_body = raw.decode("utf-8", errors="replace")
            raise RuntimeError(f"Upload failed HTTP {status}: {err_body[:400]}")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if "sha256" not in parsed:
            parsed["sha256"] = hashlib.sha256(file_bytes).hexdigest()
        return parsed

    def download_signed(self, url: str, dest: Path, max_bytes: int | None = None) -> Path:
        """Download a signed asset URL enforcing scheme, same-origin, and atomic 0o600 write."""
        current_url = url
        resp: http.client.HTTPResponse | None = None
        dl_conn: http.client.HTTPConnection | None = None
        try:
            for hop in range(_MAX_REDIRECTS + 1):
                target_origin = _origin_key(current_url)
                if target_origin != self._origin:
                    raise ValueError(
                        f"Refusing cross-origin download URL: {current_url}"
                    )
                parsed = urllib.parse.urlparse(current_url)
                req_path = _request_path(parsed)
                scheme, host, port = target_origin
                if dl_conn is None:
                    dl_conn = _make_connection(scheme, host, port, 60.0)
                dl_conn.request("GET", req_path, headers={"Connection": "keep-alive"})
                resp = dl_conn.getresponse()
                if resp.status in (301, 302, 303, 307, 308):
                    location = resp.getheader("Location")
                    conn_hdr = (resp.getheader("Connection") or "").lower()
                    resp.read()
                    if conn_hdr == "close":
                        try:
                            dl_conn.close()
                        except OSError:
                            pass
                        dl_conn = None
                    if not location or hop >= _MAX_REDIRECTS:
                        raise RuntimeError(f"Invalid redirect downloading asset (HTTP {resp.status})")
                    next_url = urllib.parse.urljoin(current_url, location)
                    if _origin_key(next_url) != self._origin:
                        raise ValueError(
                            f"Refusing cross-origin redirect to: {next_url}"
                        )
                    current_url = next_url
                    continue
                if resp.status >= 400:
                    body = resp.read().decode("utf-8", errors="replace")
                    raise RuntimeError(f"HTTP {resp.status} downloading signed asset: {body[:200]}")
                break

            assert resp is not None
            if max_bytes is not None:
                cl = resp.getheader("Content-Length")
                if cl is not None:
                    try:
                        if int(cl) > max_bytes:
                            raise ValueError(f"Asset exceeds max download size ({cl} > {max_bytes})")
                    except ValueError as exc:
                        if "exceeds max" in str(exc):
                            raise

            ensure_private_dir(dest.parent)
            tmp_path: Path | None = None
            written = 0
            try:
                with tempfile.NamedTemporaryFile(
                    dir=dest.parent,
                    prefix=".dl_",
                    suffix=dest.suffix,
                    delete=False,
                ) as out:
                    tmp_path = Path(out.name)
                    chmod_private_fd(out.fileno(), 0o600)
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if max_bytes is not None and written > max_bytes:
                            raise ValueError(f"Asset stream exceeded max size ({max_bytes} bytes)")
                        out.write(chunk)
                    out.flush()
                os.replace(tmp_path, dest)
                try:
                    os.chmod(dest, 0o600)
                except OSError as exc:
                    logger.debug("Could not chmod 0o600 on %s: %s", dest, exc)
                return dest
            except BaseException:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
        finally:
            if dl_conn is not None:
                try:
                    dl_conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        """Send DELETE /mcp to release stateful remote session and close keep-alive socket."""
        sid = self.session_id
        self.session_id = None
        if sid:
            try:
                conn = self._get_conn()
                conn.request(
                    "DELETE",
                    self._mcp_path(),
                    headers={
                        "Authorization": f"Bearer {self.token}",
                        "mcp-session-id": sid,
                    },
                )
                resp = conn.getresponse()
                resp.read()
                logger.debug("Closed remote MCP session (status=%s)", resp.status)
            except (OSError, http.client.HTTPException) as exc:
                logger.debug("Ignoring error closing remote MCP session: %s", exc)
        self._reset_conn()
