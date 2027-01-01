#!/usr/bin/env python3
"""Build a deterministic, clean runtime .zip package (plus .sha256) for the Antigravity addon."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

REQUIRED_FILES = (
    "plugin.json",
    "mcp_config.json",
    "README.md",
    "assets/logo.svg",
    "mcp_server/server.py",
    "skills/agent-vault/SKILL.md",
    "ui/dist/agent-vault.html",
)

DETERMINISTIC_DATE_TIME = (2026, 1, 1, 0, 0, 0)
REGULAR_FILE_ATTR = 0o100644 << 16


def _collect_runtime_files(addon_dir: Path) -> list[str]:
    """Return sorted, deduplicated POSIX relative paths for runtime addon files."""
    if not addon_dir.is_dir():
        raise FileNotFoundError(f"Addon directory does not exist: {addon_dir}")

    files: set[str] = set()
    for rel in REQUIRED_FILES:
        path = addon_dir / rel
        if not path.is_file() or path.stat().st_size == 0:
            raise FileNotFoundError(f"Required runtime file missing or empty: {path}")
        files.add(rel)

    assets_dir = addon_dir / "assets"
    if assets_dir.is_dir():
        for entry in assets_dir.rglob("*"):
            if not entry.is_file():
                continue
            rel_path = entry.relative_to(addon_dir)
            if any(part.startswith(".") for part in rel_path.parts):
                continue
            files.add(rel_path.as_posix())

    mcp_server_dir = addon_dir / "mcp_server"
    if mcp_server_dir.is_dir():
        for entry in mcp_server_dir.glob("*.py"):
            if entry.is_file() and not entry.name.startswith("."):
                files.add(entry.relative_to(addon_dir).as_posix())

    skills_dir = addon_dir / "skills"
    if skills_dir.is_dir():
        for entry in skills_dir.rglob("*"):
            if not entry.is_file():
                continue
            rel_path = entry.relative_to(addon_dir)
            if any(part.startswith(".") for part in rel_path.parts):
                continue
            files.add(rel_path.as_posix())

    return sorted(files)


def package_addon(
    addon_dir: Path,
    out_dir: Path,
    expected_version: str | None = None,
) -> dict[str, object]:
    """Package the Antigravity addon into a deterministic .zip and .sha256 sidecar."""
    addon_dir = addon_dir.resolve()
    out_dir = out_dir.resolve()

    plugin_json = addon_dir / "plugin.json"
    if not plugin_json.is_file():
        raise FileNotFoundError(f"Missing plugin.json: {plugin_json}")

    manifest = json.loads(plugin_json.read_text(encoding="utf-8"))
    name = manifest.get("name")
    version = manifest.get("version")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("plugin.json 'name' must be a non-empty string")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("plugin.json 'version' must be a non-empty string")
    name = name.strip()
    version = version.strip()

    if expected_version is not None and version != expected_version.strip():
        raise ValueError(
            f"plugin.json version {version!r} does not match expected version {expected_version!r}"
        )

    files = _collect_runtime_files(addon_dir)

    out_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"{name}-antigravity-v{version}.zip"
    zip_path = out_dir / zip_name
    sha256_path = out_dir / f"{zip_name}.sha256"

    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in files:
            arcname = f"{name}/{rel}"
            info = zipfile.ZipInfo(arcname, date_time=DETERMINISTIC_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = REGULAR_FILE_ATTR
            data = (addon_dir / rel).read_bytes()
            zf.writestr(info, data)

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha256_path.write_text(f"{digest}  {zip_name}\n", encoding="utf-8")

    return {
        "name": name,
        "version": version,
        "zip_path": str(zip_path),
        "sha256_path": str(sha256_path),
        "sha256": digest,
        "size_bytes": zip_path.stat().st_size,
        "files": files,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Package the Agent Vault Antigravity addon into a deterministic .zip archive."
    )
    parser.add_argument(
        "--addon-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "agent-vault",
        help="Path to the addon directory containing plugin.json.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("dist"),
        help="Output directory for the .zip and .sha256 files.",
    )
    parser.add_argument(
        "--expected-version",
        type=str,
        default=None,
        help="Fail if plugin.json version does not match this value.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit packaging metadata as JSON on stdout.",
    )
    args = parser.parse_args(argv)

    result = package_addon(
        addon_dir=args.addon_dir,
        out_dir=args.out,
        expected_version=args.expected_version,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Packaged {result['zip_path']} ({result['size_bytes']} bytes)")
        print(f"SHA-256: {result['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
