"""The status never says "protected" while an enabled protection module is not actually running."""
import pytest

from aegis.service import AegisCore


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    c = AegisCore()
    yield c
    c.close()


def test_dead_realtime_is_reported_and_restartable(core, monkeypatch):
    state = {"running": False}
    m = core.module("realtime")
    if m is None:
        pytest.skip("real-time module unavailable here")
    calls = []
    monkeypatch.setattr(m, "status", lambda: {"running": state["running"]})
    monkeypatch.setattr(m, "start", lambda: (calls.append("start"), state.update(running=True)))
    monkeypatch.setattr(m, "stop", lambda: (calls.append("stop"), state.update(running=False)))
    core._started, core._started_ts = True, 0.0          # started long ago
    st = core.status()
    assert st["state"] == "threat"
    assert any(c["code"] == "stopped:realtime" for c in st["causes"])
    core.toggle("realtime", True)                         # the "Restart" fix
    assert calls[-2:] == ["stop", "start"]
    assert not any(c["code"] == "stopped:realtime" for c in core.status()["causes"])
    core._started = False


def test_not_reported_while_starting(core, monkeypatch):
    import time
    m = core.module("realtime")
    if m is None:
        pytest.skip("real-time module unavailable here")
    monkeypatch.setattr(m, "status", lambda: {"running": False})
    core._started, core._started_ts = True, time.time()
    assert not any(c["code"].startswith("stopped:") for c in core.status()["causes"])
    core._started = False
