#!/usr/bin/env python3
"""Multi-profile storage and OAuth/pairing helpers for Agent Vault MCP App."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cache import ensure_private_dir, write_private_file
from vault_client import VaultMCPClient, _origin_key

logger = logging.getLogger("agent_vault_app.profiles")

DEFAULT_CLIENT_ID = "agent-vault-antigravity"
DEFAULT_CLIENT_NAME = "Agent Vault Antigravity"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
VALID_AUTH_TYPES = frozenset({"device", "pair", "token"})
_MAX_LABEL_LEN = 64
_PROFILES_VERSION = 1


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_server_url(raw_url: str) -> str:
    """Validate and normalize a base Agent Vault server URL (http/https, no trailing /mcp)."""
    clean = str(raw_url or "").strip().rstrip("/")
    if not clean:
        raise ValueError("Server URL is required.")
    if clean.endswith("/mcp"):
        clean = clean[:-4].rstrip("/")
    _origin_key(clean)
    return clean


def normalize_label(raw_label: str) -> str:
    label = re.sub(r"\s+", " ", str(raw_label or "").strip())
    if not label:
        raise ValueError("Profile label is required.")
    if len(label) > _MAX_LABEL_LEN:
        raise ValueError(f"Profile label must be <= {_MAX_LABEL_LEN} characters.")
    return label


def make_profile_id(label: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:24] or "vault"
    suffix = secrets.token_hex(4)
    candidate = f"{slug}-{suffix}"
    if not PROFILE_ID_RE.match(candidate):
        return f"vault-{suffix}"
    return candidate


def validate_profile_id(raw_id: str) -> str:
    pid = str(raw_id or "").strip()
    if not PROFILE_ID_RE.match(pid):
        raise ValueError(f"Invalid profile id: {pid!r}")
    return pid


def _public_profile_view(entry: dict[str, Any], active_id: str | None) -> dict[str, Any]:
    """Return UI-safe profile metadata (NEVER includes tokens or secrets)."""
    pid = str(entry["id"])
    return {
        "id": pid,
        "label": str(entry.get("label") or pid),
        "url": str(entry.get("url") or ""),
        "auth_type": str(entry.get("auth_type") or "token"),
        "has_refresh_token": bool(entry.get("refresh_token")),
        "created_at": str(entry.get("created_at") or ""),
        "active": pid == active_id,
    }


class _NoCrossOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block cross-origin redirects and https->http downgrades in OAuth/pairing POST requests."""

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
        if (src.scheme, src.netloc.lower()) != (dst.scheme, dst.netloc.lower()):
            raise urllib.error.URLError(f"Refusing cross-origin redirect to {dst.scheme}://{dst.netloc}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OAUTH_OPENER = urllib.request.build_opener(_NoCrossOriginRedirectHandler())


def _validate_device_uri(candidate: str, base_url: str, fallback: str) -> str:
    raw = str(candidate or "").strip()
    if not raw:
        return fallback
    src = urllib.parse.urlsplit(base_url)
    dst = urllib.parse.urlsplit(raw)
    if dst.scheme not in ("http", "https") or not dst.netloc:
        return fallback
    if (src.scheme.lower(), src.netloc.lower()) != (dst.scheme.lower(), dst.netloc.lower()):
        raise RuntimeError(
            f"Server returned cross-origin verification_uri ({dst.scheme}://{dst.netloc}); expected {src.scheme}://{src.netloc}."
        )
    return raw


def _http_form_post(url: str, fields: dict[str, str], timeout: float = 20.0) -> tuple[int, dict[str, Any]]:
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with _OAUTH_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except ValueError:
            payload = {"error": "http_error", "error_description": raw[:300]}
        return exc.code, payload
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach server: {exc.reason}") from exc


def _http_json_post(url: str, payload: dict[str, Any], timeout: float = 20.0) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with _OAUTH_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw.strip() else {}
        except ValueError:
            data = {"error": "http_error", "error_description": raw[:300]}
        return exc.code, data
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach server: {exc.reason}") from exc


def register_public_oauth_client(base_url: str, client_name: str = DEFAULT_CLIENT_NAME) -> str:
    """Best-effort RFC 7591 public client registration for refresh_token rotation."""
    clean_url = normalize_server_url(base_url)
    try:
        status, data = _http_json_post(
            f"{clean_url}/oauth/register",
            {
                "client_name": client_name,
                "redirect_uris": ["http://127.0.0.1/callback"],
                "token_endpoint_auth_method": "none",
                "grant_types": [DEVICE_GRANT_TYPE, "refresh_token"],
                "scope": "read write",
            },
            timeout=10.0,
        )
        if 200 <= status < 300 and isinstance(data, dict) and data.get("client_id"):
            return str(data["client_id"]).strip()
    except Exception as exc:
        logger.debug("Optional DCR registration skipped for %s: %s", clean_url, exc)
    return DEFAULT_CLIENT_ID


def start_device_flow(
    base_url: str,
    *,
    client_id: str | None = None,
    client_name: str = DEFAULT_CLIENT_NAME,
    scope: str = "read write",
) -> dict[str, Any]:
    """Start an RFC 8628 Device Authorization flow against an Agent Vault server."""
    clean_url = normalize_server_url(base_url)
    resolved_client_id = (client_id or "").strip() or register_public_oauth_client(clean_url, client_name=client_name)
    status, data = _http_form_post(
        f"{clean_url}/oauth/device/code",
        {
            "client_id": resolved_client_id,
            "client_name": client_name,
            "scope": scope,
        },
    )
    if status >= 400 or "device_code" not in data or "user_code" not in data:
        msg = data.get("error_description") or data.get("error") or f"HTTP {status}"
        raise RuntimeError(f"Failed to start browser sign-in: {msg}")
    default_ver_uri = f"{clean_url}/device"
    ver_uri = _validate_device_uri(str(data.get("verification_uri") or ""), clean_url, default_ver_uri)
    ver_complete = _validate_device_uri(str(data.get("verification_uri_complete") or ""), clean_url, ver_uri)
    return {
        "url": clean_url,
        "client_id": resolved_client_id,
        "device_code": str(data["device_code"]),
        "user_code": str(data["user_code"]),
        "verification_uri": ver_uri,
        "verification_uri_complete": ver_complete,
        "interval": max(1, int(data.get("interval") or 5)),
        "expires_in": max(30, int(data.get("expires_in") or 600)),
    }


def poll_device_flow(
    base_url: str,
    device_code: str,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
) -> dict[str, Any]:
    """Poll POST /oauth/token once for RFC 8628 device approval."""
    clean_url = normalize_server_url(base_url)
    code = str(device_code or "").strip()
    if not code:
        raise ValueError("device_code is required.")
    cid = str(client_id or DEFAULT_CLIENT_ID).strip() or DEFAULT_CLIENT_ID
    status, data = _http_form_post(
        f"{clean_url}/oauth/token",
        {
            "grant_type": DEVICE_GRANT_TYPE,
            "device_code": code,
            "client_id": cid,
        },
    )
    if 200 <= status < 300 and data.get("access_token"):
        return {
            "status": "approved",
            "access_token": str(data["access_token"]),
            "refresh_token": str(data.get("refresh_token") or ""),
            "client_id": cid,
            "scope": str(data.get("scope") or ""),
            "expires_in": data.get("expires_in"),
        }
    err_code = str(data.get("error") or "")
    if err_code == "authorization_pending":
        return {"status": "pending"}
    if err_code == "slow_down":
        return {"status": "slow_down"}
    if err_code == "expired_token":
        return {"status": "expired", "error": "Device code expired. Please start sign-in again."}
    if err_code == "access_denied":
        return {"status": "denied", "error": "Sign-in request was denied in the browser."}
    msg = data.get("error_description") or err_code or f"HTTP {status}"
    return {"status": "error", "error": msg}


def redeem_pairing_code(
    base_url: str,
    code: str,
    *,
    label: str = DEFAULT_CLIENT_NAME,
) -> dict[str, Any]:
    """Redeem a single-use pairing code via POST /auth/pair."""
    clean_url = normalize_server_url(base_url)
    clean_code = str(code or "").strip()
    if not clean_code:
        raise ValueError("Pairing code is required.")
    payload: dict[str, Any] = {"code": clean_code}
    clean_label = str(label or "").strip()
    if clean_label:
        payload["label"] = clean_label
    status, data = _http_json_post(f"{clean_url}/auth/pair", payload)
    if status >= 400 or not data.get("token"):
        msg = data.get("error_description") or data.get("detail") or data.get("error") or f"HTTP {status}"
        raise RuntimeError(f"Pairing failed: {msg}")
    return {
        "token": str(data["token"]),
        "refresh_token": str(data.get("refresh_token") or ""),
        "label": clean_label or str(data.get("label") or "Paired Vault"),
    }


def refresh_access_token(
    base_url: str,
    refresh_token: str,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
) -> dict[str, Any]:
    """Rotate an OAuth refresh_token via POST /oauth/token."""
    clean_url = normalize_server_url(base_url)
    rt = str(refresh_token or "").strip()
    if not rt:
        raise ValueError("refresh_token is required.")
    cid = str(client_id or DEFAULT_CLIENT_ID).strip() or DEFAULT_CLIENT_ID
    status, data = _http_form_post(
        f"{clean_url}/oauth/token",
        {
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": cid,
        },
    )
    if status >= 400 or not data.get("access_token"):
        msg = data.get("error_description") or data.get("error") or f"HTTP {status}"
        raise RuntimeError(f"Session refresh failed: {msg}")
    return {
        "access_token": str(data["access_token"]),
        "refresh_token": str(data.get("refresh_token") or rt),
        "expires_in": data.get("expires_in"),
    }


def verify_connection(base_url: str, token: str, timeout: float = 15.0) -> None:
    """Validate URL and bearer token by calling memory_index(limit=1)."""
    clean_url = normalize_server_url(base_url)
    clean_tok = str(token or "").strip()
    if not clean_tok:
        raise ValueError("Bearer token is required.")
    client = VaultMCPClient(clean_url, clean_tok, timeout=timeout)
    try:
        client.call_tool("memory_index", {"limit": 1})
    finally:
        client.close()


class ProfileStore:
    """Thread- and process-safe JSON store for Agent Vault connection profiles (0o600 atomic writes)."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.path = self.data_dir / "profiles.json"
        self.lock_path = self.data_dir / ".profiles.lock"
        self._lock = threading.Lock()

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        """Acquire a cross-process advisory lock around profiles.json read-modify-write."""
        ensure_private_dir(self.data_dir)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        fh = os.fdopen(fd, "r+b")
        try:
            if sys.platform == "win32":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    fh.seek(0)
                    with contextlib.suppress(OSError):
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        with self._lock, self._file_lock():
            yield

    def _load_unlocked(self, *, strict: bool = False) -> dict[str, Any]:
        if not self.path.is_file():
            return {"version": _PROFILES_VERSION, "active_profile_id": None, "profiles": []}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            if strict:
                raise RuntimeError(f"Refusing to overwrite unreadable profiles file {self.path}: {exc}") from exc
            logger.warning("Could not read %s: %s", self.path, exc)
            return {"version": _PROFILES_VERSION, "active_profile_id": None, "profiles": []}
        if not isinstance(raw, dict):
            return {"version": _PROFILES_VERSION, "active_profile_id": None, "profiles": []}
        profiles = raw.get("profiles")
        if not isinstance(profiles, list):
            profiles = []
        valid_profiles: list[dict[str, Any]] = []
        for item in profiles:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id") or "").strip()
            url = str(item.get("url") or "").strip()
            token = str(item.get("token") or "").strip()
            if not PROFILE_ID_RE.match(pid) or not url or not token:
                continue
            valid_profiles.append(item)
        active = raw.get("active_profile_id")
        valid_ids = {str(p["id"]) for p in valid_profiles}
        if active not in valid_ids:
            active = str(valid_profiles[0]["id"]) if valid_profiles else None
        return {
            "version": _PROFILES_VERSION,
            "active_profile_id": active,
            "profiles": valid_profiles,
        }

    def _save_unlocked(self, data: dict[str, Any]) -> None:
        ensure_private_dir(self.data_dir)
        encoded = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        write_private_file(self.path, encoded)

    def _public_view_unlocked(self, data: dict[str, Any]) -> dict[str, Any]:
        active_id = data.get("active_profile_id")
        return {
            "active_profile_id": active_id,
            "profiles": [_public_profile_view(p, active_id) for p in data["profiles"]],
        }

    def list_public(self) -> dict[str, Any]:
        with self._locked():
            return self._public_view_unlocked(self._load_unlocked())

    def get_active(self) -> dict[str, Any] | None:
        with self._locked():
            data = self._load_unlocked()
            active_id = data.get("active_profile_id")
            if not active_id:
                return None
            for p in data["profiles"]:
                if p.get("id") == active_id:
                    return dict(p)
            return None

    def get_by_id(self, profile_id: str) -> dict[str, Any] | None:
        with self._locked():
            data = self._load_unlocked()
            for p in data["profiles"]:
                if p.get("id") == profile_id:
                    return dict(p)
            return None

    def resolve(self, profile: str | None = None) -> dict[str, Any] | None:
        """Resolve an optional profile label or ID to a saved profile dict (fail-closed)."""
        if profile is None or not str(profile).strip():
            return self.get_active()
        needle = str(profile).strip()
        needle_low = needle.lower()
        with self._locked():
            profiles = self._load_unlocked()["profiles"]
            for p in profiles:
                if p.get("id") == needle:
                    return dict(p)
            matches = [
                p
                for p in profiles
                if str(p.get("label") or "").strip().lower() == needle_low
            ]
            if len(matches) == 1:
                return dict(matches[0])
            if len(matches) > 1:
                ids = ", ".join(str(p.get("id")) for p in matches)
                raise ValueError(
                    f"Ambiguous vault profile label '{needle}' matches multiple profiles ({ids}). "
                    "Pass the exact profile ID instead."
                )
            available = (
                ", ".join(f"{p.get('label') or p.get('id')} ({p.get('id')})" for p in profiles)
                if profiles
                else "(none)"
            )
            raise ValueError(
                f"Unknown vault profile '{needle}'. Available profiles: {available}."
            )

    def upsert_profile(
        self,
        label: str,
        url: str,
        token: str,
        *,
        refresh_token: str = "",
        client_id: str = "",
        auth_type: str = "token",
        profile_id: str | None = None,
        activate: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        clean_label = normalize_label(label)
        clean_url = normalize_server_url(url)
        clean_tok = str(token or "").strip()
        if not clean_tok:
            raise ValueError("Bearer token is required.")
        clean_auth = auth_type if auth_type in VALID_AUTH_TYPES else "token"
        clean_rt = str(refresh_token or "").strip()
        clean_cid = str(client_id or "").strip()

        with self._locked():
            data = self._load_unlocked()
            existing_idx: int | None = None
            if profile_id:
                target_id = validate_profile_id(profile_id)
                existing_idx = next(
                    (i for i, p in enumerate(data["profiles"]) if p.get("id") == target_id),
                    None,
                )
            else:
                label_key = clean_label.lower()
                existing_idx = next(
                    (
                        i
                        for i, p in enumerate(data["profiles"])
                        if str(p.get("label") or "").strip().lower() == label_key
                        and str(p.get("url") or "").strip().rstrip("/") == clean_url
                    ),
                    None,
                )
                target_id = (
                    str(data["profiles"][existing_idx]["id"])
                    if existing_idx is not None
                    else make_profile_id(clean_label)
                )
            now = _utc_now_iso()
            record: dict[str, Any] = {
                "id": target_id,
                "label": clean_label,
                "url": clean_url,
                "token": clean_tok,
                "refresh_token": clean_rt,
                "client_id": clean_cid,
                "auth_type": clean_auth,
                "created_at": data["profiles"][existing_idx].get("created_at", now)
                if existing_idx is not None
                else now,
                "updated_at": now,
            }
            if existing_idx is not None:
                data["profiles"][existing_idx] = record
            else:
                data["profiles"].append(record)
            if activate or not data.get("active_profile_id"):
                data["active_profile_id"] = target_id
            self._save_unlocked(data)
            public_state = self._public_view_unlocked(data)
            return _public_profile_view(record, data["active_profile_id"]), public_state

    def switch(self, profile_id: str) -> dict[str, Any]:
        pid = validate_profile_id(profile_id)
        with self._locked():
            data = self._load_unlocked()
            if not any(p.get("id") == pid for p in data["profiles"]):
                raise ValueError(f"Profile not found: {pid}")
            data["active_profile_id"] = pid
            self._save_unlocked(data)
            return self._public_view_unlocked(data)

    def rename(self, profile_id: str, new_label: str) -> dict[str, Any]:
        pid = validate_profile_id(profile_id)
        clean_label = normalize_label(new_label)
        with self._locked():
            data = self._load_unlocked()
            for p in data["profiles"]:
                if p.get("id") == pid:
                    p["label"] = clean_label
                    p["updated_at"] = _utc_now_iso()
                    self._save_unlocked(data)
                    return self._public_view_unlocked(data)
            raise ValueError(f"Profile not found: {pid}")

    def delete(self, profile_id: str) -> tuple[bool, dict[str, Any]]:
        """Delete a profile. Returns ``(was_active, public_state)``."""
        pid = validate_profile_id(profile_id)
        with self._locked():
            data = self._load_unlocked()
            before = len(data["profiles"])
            data["profiles"] = [p for p in data["profiles"] if p.get("id") != pid]
            if len(data["profiles"]) == before:
                raise ValueError(f"Profile not found: {pid}")
            was_active = data.get("active_profile_id") == pid
            if was_active:
                data["active_profile_id"] = (
                    str(data["profiles"][0]["id"]) if data["profiles"] else None
                )
            self._save_unlocked(data)
            return was_active, self._public_view_unlocked(data)

    def update_tokens(
        self,
        profile_id: str,
        token: str,
        refresh_token: str | None = None,
    ) -> None:
        pid = validate_profile_id(profile_id)
        clean_tok = str(token or "").strip()
        if not clean_tok:
            raise ValueError("Updated token must not be empty.")
        with self._locked():
            data = self._load_unlocked()
            for p in data["profiles"]:
                if p.get("id") == pid:
                    p["token"] = clean_tok
                    if refresh_token is not None:
                        p["refresh_token"] = str(refresh_token).strip()
                    p["updated_at"] = _utc_now_iso()
                    self._save_unlocked(data)
                    return
            raise ValueError(f"Profile not found: {pid}")
