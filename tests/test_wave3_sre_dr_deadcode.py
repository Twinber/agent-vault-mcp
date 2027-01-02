"""Regression tests for Wave 3 SRE probes, DR helpers, audit redaction, packaging, and parity."""

from __future__ import annotations

import io
import json
import logging
import secrets
import sys
import tarfile
from pathlib import Path

import httpx
import pytest

from agent_vault_mcp.audit_log import _JsonFormatter, _sanitize_detail
from agent_vault_mcp.cli import _pg_subprocess_env_and_target, _safe_extract_tar
from agent_vault_mcp.config import Settings
from agent_vault_mcp.server import build_app
from agent_vault_mcp.taxonomy import ACTIVE_DOWNLOAD_EXTENSIONS as SERVER_ACTIVE_EXTS

ADDON_ROOT = Path(__file__).resolve().parents[1] / "addons" / "antigravity"
if str(ADDON_ROOT) not in sys.path:
    sys.path.insert(0, str(ADDON_ROOT))
ADDON_MCP = ADDON_ROOT / "agent-vault" / "mcp_server"
if str(ADDON_MCP) not in sys.path:
    sys.path.insert(0, str(ADDON_MCP))

import package_addon  # noqa: E402
import taxonomy as addon_taxonomy  # noqa: E402


@pytest.mark.anyio
async def test_livez_stays_200_when_healthz_is_degraded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        token=secrets.token_urlsafe(32),
        data_dir=tmp_path / "data",
        database_url="",
        public_url="http://127.0.0.1:8765",
        allowed_hosts=["127.0.0.1:*", "localhost:*", "testserver"],
        signing_secret=secrets.token_urlsafe(32),
        oauth_enabled=False,
    )
    app = build_app(settings)
    monkeypatch.setattr(app.state.memory_store, "health_ping", lambda: False)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_live = await client.get("/livez", headers={"Host": "10.42.0.9:8765"})
            assert r_live.status_code == 200
            assert r_live.json() == {"status": "ok"}

            r_health = await client.get("/healthz", headers={"Host": "10.42.0.9:8765"})
            assert r_health.status_code == 503


def test_safe_extract_tar_blocks_traversal_and_links(tmp_path: Path) -> None:
    def _make_tar(builder) -> Path:
        tar_path = tmp_path / f"bad-{secrets.token_hex(4)}.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            builder(tf)
        return tar_path

    def _add_traversal(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("../escape.txt")
        data = b"pwn"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    def _add_symlink(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("sym")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    def _add_hardlink(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("hard")
        info.type = tarfile.LNKTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    for fn in (_add_traversal, _add_symlink, _add_hardlink):
        dest = tmp_path / f"out-{secrets.token_hex(4)}"
        dest.mkdir()
        with pytest.raises((ValueError, RuntimeError)):
            _safe_extract_tar(_make_tar(fn), dest)


def test_audit_log_redacts_secrets_and_formats_json() -> None:
    tok = secrets.token_urlsafe(24)
    pw = secrets.token_urlsafe(16)
    cleaned = _sanitize_detail(
        {
            "ok": True,
            "nested": {
                "access_token": tok,
                "password": pw,
                "authorization": f"Bearer {tok}",
                "refresh_token": tok,
            },
        }
    )
    dumped = json.dumps(cleaned)
    assert tok not in dumped
    assert pw not in dumped

    rec = logging.LogRecord("agent_vault_mcp.audit", logging.INFO, __file__, 1, "audit-msg", (), None)
    rendered = _JsonFormatter().format(rec)
    parsed = json.loads(rendered)
    assert parsed["msg"] == "audit-msg"


def test_pg_subprocess_env_preserves_ssl_query_params_and_scrubs_password() -> None:
    secret_pw = secrets.token_urlsafe(18)
    dsn = f"postgresql://vault:{secret_pw}@db.internal:5432/agent_vault?sslmode=verify-full&sslrootcert=/certs/ca.pem"
    env, target = _pg_subprocess_env_and_target(dsn)
    assert env["PGPASSWORD"] == secret_pw
    assert target is not None
    assert secret_pw not in target
    assert "sslmode=verify-full" in target
    assert "sslrootcert=/certs/ca.pem" in target


def test_taxonomy_active_download_extensions_parity() -> None:
    assert SERVER_ACTIVE_EXTS == addon_taxonomy.ACTIVE_DOWNLOAD_EXTENSIONS


def test_package_addon_rejects_symlinks(tmp_path: Path) -> None:
    addon = tmp_path / "demo-addon"
    for rel in package_addon.REQUIRED_FILES:
        p = addon / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if rel == "plugin.json":
            p.write_text(json.dumps({"name": "demo-addon", "version": "1.0.0"}), encoding="utf-8")
        else:
            p.write_text("ok", encoding="utf-8")
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")
    (addon / "assets" / "leak.txt").symlink_to(outside)

    with pytest.raises(ValueError, match="symlink"):
        package_addon.package_addon(addon, tmp_path / "dist")
