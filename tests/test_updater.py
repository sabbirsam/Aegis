import importlib.util
import shutil
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.updater import Updater

ROOT = Path(__file__).resolve().parents[1]


def _load_tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


mk = _load_tool("make_update_bundle")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    dd = tmp_path / "data"
    monkeypatch.setenv("AEGIS_DATA_DIR", str(dd))
    key = Ed25519PrivateKey.generate()
    kp = tmp_path / "priv.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    src = tmp_path / "src"
    (src / "rules").mkdir(parents=True)
    (src / "models").mkdir()
    (src / "rules" / "a.json").write_text('{"v": 1}')
    (src / "models" / "m.json").write_text('{"w": [1]}')
    # existing installed data
    (dd / "rules").mkdir(parents=True)
    (dd / "rules" / "a.json").write_text('{"v": 0}')

    def bundle(version, name=None, key_path=kp):
        out = tmp_path / (name or f"b{version}.zip")
        mk.build(key_path, version, src, out)
        return out

    return dict(up=Updater(None, pubkey_pem=pub), dd=dd, bundle=bundle, src=src, tmp=tmp_path, kp=kp)


def test_happy_path_and_rollback(env):
    up, dd = env["up"], env["dd"]
    r = up.import_offline(env["bundle"](1))
    assert r["ok"], r
    assert (dd / "rules" / "a.json").read_text() == '{"v": 1}'
    assert (dd / "models" / "m.json").exists()
    assert up.status()["installed_version"] == 1
    (env["src"] / "rules" / "a.json").write_text('{"v": 2}')
    assert up.import_offline(env["bundle"](2))["ok"]
    assert (dd / "rules" / "a.json").read_text() == '{"v": 2}'
    assert up.rollback()["ok"]
    assert (dd / "rules" / "a.json").read_text() == '{"v": 1}'
    assert up.status()["installed_version"] == 1
    assert up.rollback()["ok"]
    assert (dd / "rules" / "a.json").read_text() == '{"v": 0}'
    assert not (dd / "models").exists() or not any((dd / "models").iterdir())
    assert not up.rollback()["ok"]


def test_folder_import(env):
    folder = env["tmp"] / "unz"
    with zipfile.ZipFile(env["bundle"](1)) as z:
        z.extractall(folder)
    assert env["up"].import_offline(folder)["ok"]


def _rewrite(zpath, out, mutate):
    with zipfile.ZipFile(zpath) as zi, zipfile.ZipFile(out, "w") as zo:
        for i in zi.infolist():
            data = mutate(i.filename, zi.read(i.filename))
            if data is not None:
                zo.writestr(i.filename, data)
        mutate(None, None)
    return out


def test_tampered_payload_rejected(env):
    b = env["bundle"](1)
    bad = env["tmp"] / "bad.zip"
    _rewrite(b, bad, lambda n, d: b'{"v": 666}' if n == "rules/a.json" else d)
    r = env["up"].import_offline(bad)
    assert not r["ok"]
    assert (env["dd"] / "rules" / "a.json").read_text() == '{"v": 0}'


def test_tampered_manifest_rejected(env):
    b = env["bundle"](1)
    bad = env["tmp"] / "bad.zip"
    _rewrite(b, bad, lambda n, d: d.replace(b'"version": 1', b'"version": 9') if n == "manifest.json" else d)
    assert not env["up"].import_offline(bad)["ok"]


def test_bad_signature_rejected(env):
    other = Ed25519PrivateKey.generate()
    kp2 = env["tmp"] / "other.pem"
    kp2.write_bytes(other.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    r = env["up"].import_offline(env["bundle"](1, key_path=kp2))
    assert not r["ok"] and "sign" in r["message"].lower()


def test_rollback_version_rejected(env):
    up = env["up"]
    assert up.import_offline(env["bundle"](5))["ok"]
    r = up.import_offline(env["bundle"](5, name="same.zip"))
    assert not r["ok"] and "rollback" in r["message"].lower()
    assert not up.import_offline(env["bundle"](3, name="older.zip"))["ok"]


def test_zip_slip_rejected(env):
    b = env["bundle"](1)
    bad = env["tmp"] / "slip.zip"
    shutil.copy(b, bad)
    with zipfile.ZipFile(bad, "a") as z:
        z.writestr("rules/../../evil.json", "{}")
    r = env["up"].import_offline(bad)
    assert not r["ok"] and "unsafe" in r["message"].lower()
    assert not (env["dd"].parent / "evil.json").exists()


def test_disallowed_dir_rejected(env):
    b = env["bundle"](1)
    bad = env["tmp"] / "dir.zip"
    shutil.copy(b, bad)
    with zipfile.ZipFile(bad, "a") as z:
        z.writestr("bin/x.json", "{}")
    assert not env["up"].import_offline(bad)["ok"]


def test_no_url_check_is_silent(env):
    r = env["up"].check()
    assert r["ok"] and r["skipped"]
