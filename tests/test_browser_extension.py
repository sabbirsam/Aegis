"""Static checks of the MV3 extension: manifest, permissions, no remote code, JS syntax, matcher."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parents[1] / "extension"
NODE = shutil.which("node")
JS = sorted(EXT.glob("*.js"))


def manifest():
    return json.loads((EXT / "manifest.json").read_text("utf-8"))


def test_manifest_and_minimal_permissions():
    m = manifest()
    assert m["manifest_version"] == 3
    # activeTab: the popup reads the current tab's address only when the user clicks it (for "Trust this site")
    assert set(m["permissions"]) == {"webNavigation", "downloads", "storage", "notifications", "alarms", "activeTab"}
    assert m["host_permissions"] == ["http://127.0.0.1/*"]
    assert not {"content_scripts", "externally_connectable", "web_accessible_resources"} & set(m)
    csp = m["content_security_policy"]["extension_pages"]
    assert "script-src 'self'" in csp and "unsafe" not in csp
    files = [m["background"]["service_worker"], m["action"]["default_popup"], m["options_ui"]["page"],
             *m["icons"].values(), *m["action"]["default_icon"].values()]
    assert all((EXT / f).is_file() for f in files)


def test_no_remote_code_dialogs_or_side_bars():
    for f in [*JS, *EXT.glob("*.html"), EXT / "style.css"]:
        text = f.read_text("utf-8")
        for url in re.findall(r"https?://[^\s\"'`)<]+", text):
            assert url.startswith("http://127.0.0.1"), (f.name, url)
        assert not re.search(r"\beval\(|new Function|innerHTML|\b(confirm|alert|prompt)\(", text), f.name
        assert not re.search(r"border-(left|right|inline-start)|inset\s", text), f.name
        for tag in re.findall(r"<script[^>]*>", text):
            assert "src=" in tag, f.name


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("path", JS, ids=lambda p: p.name)
def test_js_syntax(path):
    r = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_offline_matcher_and_local_filter():
    script = f"""
    const m = await import({json.dumps((EXT / "common.js").as_uri())});
    const list = {{domains: ["bad.invalid"], urls: ["host.test/payload"]}};
    console.log(JSON.stringify([
      m.matchBlocklist(list, "http://a.bad.invalid/x"), m.matchBlocklist(list, "http://host.test/payload?x"),
      m.matchBlocklist(list, "http://host.test/other"), m.matchBlocklist(null, "http://bad.invalid"),
      m.isLocal("http://127.0.0.1:8765/?token=x"), m.isLocal("http://192.168.1.1/"), m.isLocal("https://example.com/"),
      await m.expectedProof("tok", "abc")]));
    """
    r = subprocess.run([NODE, "--experimental-global-webcrypto", "--input-type=module", "-e", script],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    import hashlib
    import hmac
    proof = hmac.new(hashlib.sha256(b"tok").digest(), b"abc", hashlib.sha256).hexdigest()
    assert json.loads(r.stdout) == ["bad.invalid", "host.test/payload", None, None, True, True, False, proof]


SMOKE = """
const listeners = {}, calls = [];
const event = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
const area = (data = {}) => ({
  data,
  get: async (k) => (k in data ? { [k]: data[k] } : {}),
  set: async (o) => Object.assign(data, o),
  remove: async (k) => { delete data[k]; },
});
const noop = async () => {};
globalThis.chrome = {
  runtime: { id: "x".repeat(32), getURL: (p) => "ext://" + p, openOptionsPage: noop,
             onMessage: event("message"), onStartup: event("startup"), onInstalled: event("installed") },
  storage: { session: area(), local: area({ blocklist: { domains: ["bad.invalid"], urls: [] } }) },
  action: { setBadgeText: noop, setBadgeBackgroundColor: noop, setTitle: noop },
  webNavigation: { onBeforeNavigate: event("nav"), onCommitted: event("commit") },
  tabs: { onRemoved: event("tabGone"), update: async (id, o) => calls.push(["tab", id, o.url]) },
  downloads: { onCreated: event("dlNew"), onChanged: event("dlChange"),
               search: async () => [{ id: 7, filename: "C:/d/x.exe", url: "http://bad.invalid/x.exe" }],
               removeFile: async (id) => calls.push(["removeFile", id]), erase: noop },
  notifications: { create: (id, o) => calls.push(["notify", id, o.title]), clear: noop,
                   onButtonClicked: event("button") },
  alarms: { create: noop, onAlarm: event("alarm") },
};
await import(BACKGROUND);
await listeners.nav({ tabId: 1, frameId: 0, url: "http://ok.invalid/" });
await listeners.nav({ tabId: 1, frameId: 0, url: "http://a.bad.invalid/login" });
await listeners.dlChange({ id: 7, state: { current: "complete" } });
const before = calls.filter((c) => c[0] === "removeFile").length;
await listeners.button("dl:7", 0);
console.log(JSON.stringify({ calls, before }));
"""


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_background_blocks_offline_and_deletes_only_on_choice():
    script = SMOKE.replace("BACKGROUND", json.dumps((EXT / "background.js").as_uri()))
    r = subprocess.run([NODE, "--experimental-global-webcrypto", "--input-type=module", "-e", script],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    tabs = [c for c in out["calls"] if c[0] == "tab"]
    assert len(tabs) == 1 and tabs[0][2].startswith("ext://warning.html?id=")
    assert ["notify", "dl:7", "Dangerous download"] in out["calls"]
    assert out["before"] == 0 and ["removeFile", 7] in out["calls"]
