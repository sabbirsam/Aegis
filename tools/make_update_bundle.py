"""Build and sign an Aegis update bundle from data/rules and data/models.

Usage:
  python tools/make_update_bundle.py --key ~/.aegis-dev/update_private.pem --version 5 \
      [--data-dir data] [--out dist/aegis-update-5.zip] [--app-version 0.2.0 --app-url https://...] \
      [--bundle-url aegis-update-5.zip --manifest-out dist/manifest.json] [--notes "text"]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import time
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from aegis.updater import ALLOWED_DIRS, ALLOWED_SUFFIXES, canonical  # noqa: E402


def build(key_path: Path, version: int, data_dir: Path, out: Path, notes: str = "", app_version: str = "",
          app_url: str = "", bundle_url: str = "", manifest_out: Path | None = None) -> dict:
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    files, blobs = [], {}
    for sub in ALLOWED_DIRS:
        d = data_dir / sub
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix.lower() in ALLOWED_SUFFIXES:
                rel = p.relative_to(data_dir).as_posix()
                data = p.read_bytes()
                blobs[rel] = data
                files.append({"path": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    if not files:
        raise SystemExit("No payload files found under rules/ or models/.")
    manifest = {"format": 1, "version": int(version),
                "released": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "notes": notes, "files": files}
    if app_version:
        manifest["app_version"] = app_version
        manifest["app_url"] = app_url
    if bundle_url:
        manifest["bundle_url"] = bundle_url
    manifest["signature"] = base64.b64encode(key.sign(canonical(manifest))).decode()
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        for rel, data in blobs.items():
            zf.writestr(rel, data)
    if manifest_out:
        manifest_out.parent.mkdir(parents=True, exist_ok=True)
        manifest_out.write_text(json.dumps(manifest, indent=2), "utf-8")
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True)
    ap.add_argument("--version", type=int, required=True)
    ap.add_argument("--data-dir", default=str(ROOT / "data"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--notes", default="")
    ap.add_argument("--app-version", default="")
    ap.add_argument("--app-url", default="")
    ap.add_argument("--bundle-url", default="")
    ap.add_argument("--manifest-out", default=None)
    a = ap.parse_args(argv)
    out = Path(a.out) if a.out else ROOT / "dist" / f"aegis-update-{a.version}.zip"
    m = build(Path(a.key).expanduser(), a.version, Path(a.data_dir), out, a.notes, a.app_version, a.app_url,
              a.bundle_url or out.name, Path(a.manifest_out) if a.manifest_out else None)
    print(f"Wrote {out} (version {m['version']}, {len(m['files'])} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
