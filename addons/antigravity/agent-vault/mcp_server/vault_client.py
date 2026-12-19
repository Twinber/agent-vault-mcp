#!/usr/bin/env python3
"""Minimal Streamable HTTP MCP client for Agent Vault MCP (stdlib only)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def load_vault_config() -> tuple[str, str]:
    """Load (base_url, bearer_token) from environment or optional AGENT_VAULT_ENV_FILE."""
    env_vals: dict[str, str] = {}
    env_file_raw = os.environ.get("AGENT_VAULT_ENV_FILE", "").strip()
    if env_file_raw:
        env_file = Path(env_file_raw).expanduser()
        if env_file.is_file():
            for raw_line in env_file.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env_vals[k.strip()] = v.strip().strip('"').strip("'")

    base_url = (
        os.environ.get("AGENT_VAULT_URL", "").strip()
        or env_vals.get("AGENT_VAULT_URL", "").strip()
    ).rstrip("/")
    token = (
        os.environ.get("AGENT_VAULT_TOKEN", "").strip()
        or env_vals.get("AGENT_VAULT_TOKEN", "").strip()
    )

    if base_url.endswith("/mcp"):
        base_url = base_url[:-4]

    if not base_url or not token:
        raise RuntimeError(
            "Agent Vault is not configured. Set AGENT_VAULT_URL and AGENT_VAULT_TOKEN "
            "in the plugin settings (or via AGENT_VAULT_ENV_FILE)."
        )
    return base_url, token


def _parse_mcp_payload(raw_bytes: bytes, content_type: str) -> dict[str, Any]:
    text = raw_bytes.decode("utf-8", errors="replace")
    if "application/json" in content_type:
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise RuntimeError(f"Unparseable MCP response ({content_type}): {text[:300]}")


class VaultMCPClient:
    """Thread-local friendly Streamable HTTP MCP client over Python stdlib."""

    def __init__(self, base_url: str, token: str, timeout: float = 40.0) -> None:
        self.base_url = base_url.rstrip("/")
        if self.base_url.endswith("/mcp"):
            self.base_url = self.base_url[:-4]
        self.token = token
        self.timeout = timeout
        self.session_id: str | None = None
        self._req_id = 0

    def _post_mcp(self, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/mcp",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, resp.read()
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} from MCP endpoint: {err_body}") from exc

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
                    "clientInfo": {"name": "agent-vault-mcp-app", "version": "0.2.0"},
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
            raise RuntimeError(f"MCP error: {parsed['error']}")
        result = parsed.get("result", {})
        content = result.get("content", [])
        text = content[0].get("text", "{}") if content else "{}"
        if result.get("isError"):
            raise RuntimeError(f"Tool '{name}' failed: {text}")
        return json.loads(text)

    def download_signed(self, url: str, dest: Path) -> Path:
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=60) as resp:
            with open(tmp, "wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)
        os.replace(tmp, dest)
        return dest
