"""Generate an Ed25519 update-signing keypair.

Private key goes to ~/.aegis-dev/update_private.pem (OUTSIDE the repo, never commit it).
Public key goes to data/keys/update_pubkey.pem (ships with the app).

Usage: python tools/gen_signing_key.py [--out-dir DIR] [--pub PATH] [--force]
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(Path.home() / ".aegis-dev"))
    ap.add_argument("--pub", default=str(ROOT / "data" / "keys" / "update_pubkey.pem"))
    ap.add_argument("--force", action="store_true", help="overwrite existing keys")
    a = ap.parse_args(argv)
    out = Path(a.out_dir).resolve()
    if ROOT in out.parents or out == ROOT:
        print("Refusing to write the private key inside the repository tree.", file=sys.stderr)
        return 2
    priv_path, pub_path = out / "update_private.pem", Path(a.pub)
    if priv_path.exists() and not a.force:
        print(f"{priv_path} already exists; use --force to replace it.", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    priv_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    pub_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"Private key: {priv_path}  (KEEP SECRET, back it up, never commit)")
    print(f"Public key : {pub_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
