"""Agnostic, stdlib-only remote HTTP/MCP CLI for Agent Vault MCP (full 24-tool parity)."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .remote_client import (
    _KeepAliveHTTPClient,
    _load_profiles,
    _mask_token,
    _parse_sse_or_json,
    _profiles_path,
    _resolve_connection,
    _save_profiles,
    _validate_http_url,
    download_verified_file,
    mcp_call_tool,
)

__all__ = [
    "_KeepAliveHTTPClient",
    "_http_json",
    "_load_profiles",
    "_parse_sse_or_json",
    "_resolve_connection",
    "_save_profiles",
    "_validate_http_url",
    "mcp_call_tool",
    "register_remote_parser",
]

from .remote_client import _http_json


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
    return _run_tool(args, "memory_digest", {"budget": args.budget})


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


def _cmd_memory_around(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "memory_around",
        {
            "uid": args.uid,
            "window": args.window,
            "include_superseded": bool(args.include_superseded),
        },
    )


def _cmd_memory_related(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "memory_related",
        {
            "uid": args.uid,
            "limit": args.limit,
            "min_similarity": args.min_similarity,
            "include_superseded": bool(args.include_superseded),
        },
    )


def _cmd_memory_graph(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "limit": args.limit,
        "min_similarity": args.min_similarity,
        "max_edges_per_node": args.max_edges_per_node,
        "include_superseded": bool(args.include_superseded),
    }
    if args.scope:
        payload["scope"] = args.scope
    return _run_tool(args, "memory_graph", payload)


def _cmd_memory_link_asset(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "memory_link_asset",
        {
            "memory_uid": args.memory_uid,
            "asset_uid": args.asset_uid,
            "role": args.role,
        },
    )


def _cmd_memory_unlink_asset(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "memory_unlink_asset",
        {
            "memory_uid": args.memory_uid,
            "asset_uid": args.asset_uid,
        },
    )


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


def _cmd_asset_register(args: argparse.Namespace) -> int:
    if args.media_json:
        media_items = json.loads(args.media_json)
        if not isinstance(media_items, list):
            raise ValueError("--media-json must be a JSON array")
    elif args.path:
        item: dict[str, Any] = {"path": args.path}
        if args.mime:
            item["mime_type"] = args.mime
        media_items = [item]
    else:
        raise ValueError("Provide either --media-json or --path")
    payload: dict[str, Any] = {
        "title": args.title,
        "media_items": media_items,
        "description": args.description or "",
        "visibility": args.visibility,
    }
    if args.ts:
        payload["ts"] = args.ts
    if args.kind:
        payload["kind"] = args.kind
    if args.memory_uid:
        payload["memory_uid"] = args.memory_uid
    tags = _split_csv(args.tags)
    if tags is not None:
        payload["tags"] = tags
    return _run_tool(args, "asset_register", payload)


def _cmd_asset_signed_url(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "media_id": args.media_id,
        "public_only": bool(args.public_only),
    }
    if args.ttl is not None:
        payload["ttl_seconds"] = args.ttl
    return _run_tool(args, "asset_signed_url", payload)


def _cmd_asset_download(args: argparse.Namespace) -> int:
    url, token, _profile = _resolve_connection(args, require_token=True)
    is_err, meta = mcp_call_tool(url, token, "asset_get", {"uid": args.uid})
    if is_err or not isinstance(meta, dict):
        return _print_result(meta, is_error=True)
    media = meta.get("media") or []
    if not isinstance(media, list) or not media:
        return _print_result({"error": "Asset has no attached media items"}, is_error=True)
    idx = int(args.media_index)
    if idx < 0 or idx >= len(media):
        return _print_result({"error": f"media_index {idx} out of range (0..{len(media) - 1})"}, is_error=True)
    item = media[idx]
    media_id = item.get("id")
    if media_id is None:
        return _print_result({"error": "Media entry missing id"}, is_error=True)
    expected_sha = str(item.get("sha256") or "").strip().lower()
    is_err, signed = mcp_call_tool(
        url,
        token,
        "asset_signed_url",
        {"media_id": int(media_id), "public_only": bool(args.public_only)},
    )
    if is_err or not isinstance(signed, dict):
        return _print_result(signed, is_error=True)
    download_url = str(signed.get("url") or "").strip()
    if not download_url:
        return _print_result({"error": "asset_signed_url did not return a URL"}, is_error=True)
    if download_url.startswith("/"):
        download_url = f"{url}{download_url}"
    result = download_verified_file(
        download_url,
        Path(args.out),
        expected_sha256=expected_sha,
    )
    result["uid"] = meta.get("uid", args.uid)
    result["media_id"] = int(media_id)
    return _print_result(result)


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


def _cmd_scope_manage(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"action": args.scope_action, "name": args.name}
    if getattr(args, "description", None) is not None:
        payload["description"] = args.description
    if getattr(args, "target_name", None) is not None:
        payload["target_name"] = args.target_name
    return _run_tool(args, "vault_scope_manage", payload)


def _cmd_tags(args: argparse.Namespace) -> int:
    return _run_tool(args, "vault_tags", {"limit": getattr(args, "limit", 50)})


def _cmd_tag_manage(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"action": args.tag_action, "tag": args.tag}
    if getattr(args, "description", None) is not None:
        payload["description"] = args.description
    if getattr(args, "target_tag", None) is not None:
        payload["target_tag"] = args.target_tag
    return _run_tool(args, "vault_tag_manage", payload)


def _cmd_grants_list(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "resource_grants",
        {"resource_type": args.resource_type, "resource_uid": args.resource_uid},
    )


def _cmd_grants_grant(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "resource_grant",
        {
            "resource_type": args.resource_type,
            "resource_uid": args.resource_uid,
            "principal_slug": args.principal_slug,
            "permission": args.permission,
        },
    )


def _cmd_grants_revoke(args: argparse.Namespace) -> int:
    return _run_tool(
        args,
        "resource_revoke",
        {
            "resource_type": args.resource_type,
            "resource_uid": args.resource_uid,
            "principal_slug": args.principal_slug,
        },
    )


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

    # scopes (bare `remote scopes` lists scopes; subcommands manage them)
    p_scopes = remote_sub.add_parser("scopes", help="List or manage per-user scopes", parents=[conn_opts])
    p_scopes.set_defaults(func=_cmd_scopes)
    scopes_sub = p_scopes.add_subparsers(dest="scope_action")

    p_sc_list = scopes_sub.add_parser("list", help="List configured scopes", parents=[conn_opts])
    p_sc_list.set_defaults(func=_cmd_scopes)

    p_sc_create = scopes_sub.add_parser("create", help="Create a new scope", parents=[conn_opts])
    p_sc_create.add_argument("name", help="Scope name")
    p_sc_create.add_argument("--description", default="", help="Scope description")
    p_sc_create.set_defaults(func=_cmd_scope_manage)

    p_sc_update = scopes_sub.add_parser("update", help="Update a scope description", parents=[conn_opts])
    p_sc_update.add_argument("name", help="Scope name")
    p_sc_update.add_argument("--description", required=True, help="New description")
    p_sc_update.set_defaults(func=_cmd_scope_manage)

    p_sc_merge = scopes_sub.add_parser("merge", help="Merge one scope into another", parents=[conn_opts])
    p_sc_merge.add_argument("name", help="Source scope name")
    p_sc_merge.add_argument("target_name", help="Destination scope name")
    p_sc_merge.set_defaults(func=_cmd_scope_manage)

    p_sc_delete = scopes_sub.add_parser("delete", help="Delete an unused scope", parents=[conn_opts])
    p_sc_delete.add_argument("name", help="Scope name to delete")
    p_sc_delete.set_defaults(func=_cmd_scope_manage)

    # tags (bare `remote tags` lists tags; subcommands manage them)
    p_tags = remote_sub.add_parser("tags", help="List or manage per-user tags", parents=[conn_opts])
    p_tags.add_argument("--limit", type=int, default=50, help="Maximum tags to return")
    p_tags.set_defaults(func=_cmd_tags)
    tags_sub = p_tags.add_subparsers(dest="tag_action")

    p_tg_list = tags_sub.add_parser("list", help="List allowed tags with counts", parents=[conn_opts])
    p_tg_list.add_argument("--limit", type=int, default=50, help="Maximum tags to return")
    p_tg_list.set_defaults(func=_cmd_tags)

    p_tg_create = tags_sub.add_parser("create", help="Create a new tag", parents=[conn_opts])
    p_tg_create.add_argument("tag", help="Tag name")
    p_tg_create.add_argument("--description", default="", help="Tag description")
    p_tg_create.set_defaults(func=_cmd_tag_manage)

    p_tg_update = tags_sub.add_parser("update", help="Update a tag description", parents=[conn_opts])
    p_tg_update.add_argument("tag", help="Tag name")
    p_tg_update.add_argument("--description", required=True, help="New description")
    p_tg_update.set_defaults(func=_cmd_tag_manage)

    p_tg_merge = tags_sub.add_parser("merge", help="Merge one tag into another", parents=[conn_opts])
    p_tg_merge.add_argument("tag", help="Source tag name")
    p_tg_merge.add_argument("target_tag", help="Destination tag name")
    p_tg_merge.set_defaults(func=_cmd_tag_manage)

    p_tg_delete = tags_sub.add_parser("delete", help="Delete a tag", parents=[conn_opts])
    p_tg_delete.add_argument("tag", help="Tag name to delete")
    p_tg_delete.set_defaults(func=_cmd_tag_manage)

    # grants
    p_grants = remote_sub.add_parser("grants", help="Manage explicit read/write resource grants")
    grants_sub = p_grants.add_subparsers(dest="grants_command", required=True)

    p_g_list = grants_sub.add_parser("list", help="List grants on a resource", parents=[conn_opts])
    p_g_list.add_argument("resource_type", choices=("memory", "asset"))
    p_g_list.add_argument("resource_uid", help="Resource UID")
    p_g_list.set_defaults(func=_cmd_grants_list)

    p_g_grant = grants_sub.add_parser("grant", help="Grant read or write access", parents=[conn_opts])
    p_g_grant.add_argument("resource_type", choices=("memory", "asset"))
    p_g_grant.add_argument("resource_uid", help="Resource UID")
    p_g_grant.add_argument("principal_slug", help="Target principal slug")
    p_g_grant.add_argument("--permission", default="read", choices=("read", "write"))
    p_g_grant.set_defaults(func=_cmd_grants_grant)

    p_g_revoke = grants_sub.add_parser("revoke", help="Revoke access from a principal", parents=[conn_opts])
    p_g_revoke.add_argument("resource_type", choices=("memory", "asset"))
    p_g_revoke.add_argument("resource_uid", help="Resource UID")
    p_g_revoke.add_argument("principal_slug", help="Target principal slug")
    p_g_revoke.set_defaults(func=_cmd_grants_revoke)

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

    p_m_around = mem_sub.add_parser("around", help="Retrieve chronological neighbors of a memory", parents=[conn_opts])
    p_m_around.add_argument("uid", help="Memory UID")
    p_m_around.add_argument("--window", type=int, default=2)
    p_m_around.add_argument("--include-superseded", action="store_true")
    p_m_around.set_defaults(func=_cmd_memory_around)

    p_m_rel = mem_sub.add_parser("related", help="Retrieve semantically linked memories", parents=[conn_opts])
    p_m_rel.add_argument("uid", help="Memory UID")
    p_m_rel.add_argument("--limit", type=int, default=5)
    p_m_rel.add_argument("--min-similarity", type=float, default=0.4)
    p_m_rel.add_argument("--include-superseded", action="store_true")
    p_m_rel.set_defaults(func=_cmd_memory_related)

    p_m_graph = mem_sub.add_parser("graph", help="Fetch semantic memory graph", parents=[conn_opts])
    p_m_graph.add_argument("--scope", default=None)
    p_m_graph.add_argument("--limit", type=int, default=300)
    p_m_graph.add_argument("--min-similarity", type=float, default=0.45)
    p_m_graph.add_argument("--max-edges-per-node", type=int, default=4)
    p_m_graph.add_argument("--include-superseded", action="store_true")
    p_m_graph.set_defaults(func=_cmd_memory_graph)

    p_m_link = mem_sub.add_parser("link-asset", help="Link an asset to a memory", parents=[conn_opts])
    p_m_link.add_argument("memory_uid", help="Memory UID")
    p_m_link.add_argument("asset_uid", help="Asset UID")
    p_m_link.add_argument("--role", default="attachment", choices=("attachment", "origin", "reference"))
    p_m_link.set_defaults(func=_cmd_memory_link_asset)

    p_m_unlink = mem_sub.add_parser("unlink-asset", help="Unlink an asset from a memory", parents=[conn_opts])
    p_m_unlink.add_argument("memory_uid", help="Memory UID")
    p_m_unlink.add_argument("asset_uid", help="Asset UID")
    p_m_unlink.set_defaults(func=_cmd_memory_unlink_asset)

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
    p_asset = remote_sub.add_parser("asset", help="Query, register, upload, and download remote vault assets")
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

    p_a_reg = asset_sub.add_parser("register", help="Register an already-stored asset on the server", parents=[conn_opts])
    p_a_reg.add_argument("title", help="Asset title")
    p_a_reg.add_argument("--media-json", default=None, help="JSON array of media_items objects")
    p_a_reg.add_argument("--path", default=None, help="Single stored media path")
    p_a_reg.add_argument("--mime", default=None, help="Optional MIME type when using --path")
    p_a_reg.add_argument("--description", default="")
    p_a_reg.add_argument("--tags", default=None, help="Comma-separated tags")
    p_a_reg.add_argument("--ts", default=None)
    p_a_reg.add_argument("--kind", default=None)
    p_a_reg.add_argument("--memory-uid", default=None)
    p_a_reg.add_argument("--visibility", default="private", choices=("private", "shared", "public"))
    p_a_reg.set_defaults(func=_cmd_asset_register)

    p_a_signed = asset_sub.add_parser("signed-url", help="Generate a signed download URL for a media_id", parents=[conn_opts])
    p_a_signed.add_argument("media_id", type=int, help="Numeric media ID")
    p_a_signed.add_argument("--public-only", action="store_true")
    p_a_signed.add_argument("--ttl", type=int, default=None, help="Optional TTL seconds")
    p_a_signed.set_defaults(func=_cmd_asset_signed_url)

    p_a_dl = asset_sub.add_parser("download", help="Download an asset with SHA-256 verification", parents=[conn_opts])
    p_a_dl.add_argument("uid", help="Asset UID")
    p_a_dl.add_argument("--out", required=True, help="Destination file path")
    p_a_dl.add_argument("--media-index", type=int, default=0)
    p_a_dl.add_argument("--public-only", action="store_true")
    p_a_dl.set_defaults(func=_cmd_asset_download)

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
