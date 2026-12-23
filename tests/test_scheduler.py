import time
from datetime import datetime, timedelta

from aegis.config import Settings
from aegis.scheduler import Scheduler


class FakeScanner:
    def __init__(self):
        self.calls = []
        self.running = False

    def start(self, kind, paths=None):
        self.calls.append((kind, paths))
        return len(self.calls)

    def is_running(self):
        return self.running


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def mk(tmp_path, schedules, now):
    s = Settings(tmp_path / "s.json")
    s.update({"schedules": schedules})
    sc = FakeScanner()
    clk = Clock(now)
    return Scheduler(s, sc, tick=0.05, clock=clk), sc, clk, s


NOW = datetime(2026, 3, 11, 10, 0)  # a Wednesday


def test_next_runs_daily_weekly_interval(tmp_path):
    items = [{"id": "d", "enabled": True, "kind": "daily", "time": "09:30", "scan_kind": "quick"},
             {"id": "w", "enabled": True, "kind": "weekly", "weekday": 0, "time": "03:00", "scan_kind": "full"},
             {"id": "i", "enabled": True, "kind": "interval", "interval_minutes": 90, "scan_kind": "quick"},
             {"id": "off", "enabled": False, "kind": "daily", "time": "01:00"}]
    sch, _, _, _ = mk(tmp_path, items, NOW)
    r = {x["id"]: x for x in sch.next_runs()}
    assert r["d"]["next_run_iso"] == "2026-03-12T09:30"
    assert r["w"]["next_run_iso"] == "2026-03-16T03:00"
    assert r["i"]["next_run"] is not None
    assert r["off"]["next_run"] is None


def test_daily_fires_once_when_due(tmp_path):
    sch, sc, clk, _ = mk(tmp_path, [{"id": "d", "enabled": True, "kind": "daily", "time": "11:00",
                                    "scan_kind": "quick"}], NOW)
    sch._started_at = NOW
    assert sch.run_due() == []
    clk.t = NOW + timedelta(hours=1, minutes=1)
    assert sch.run_due() == ["d"] and sc.calls == [("quick", None)]
    assert sch.run_due() == []  # not again the same day


def test_interval_and_paths(tmp_path):
    sch, sc, clk, _ = mk(tmp_path, [{"id": "i", "enabled": True, "kind": "interval", "interval_minutes": 10,
                                    "scan_kind": "custom", "paths": ["C:/x"]}], NOW)
    sch._started_at = NOW
    assert sch.run_due() == []
    clk.t = NOW + timedelta(minutes=11)
    assert sch.run_due() == ["i"] and sc.calls == [("custom", ["C:/x"])]
    clk.t = NOW + timedelta(minutes=15)
    assert sch.run_due() == []
    clk.t = NOW + timedelta(minutes=22)
    assert sch.run_due() == ["i"]


def test_weekly_fires_on_weekday(tmp_path):
    sch, sc, clk, _ = mk(tmp_path, [{"id": "w", "enabled": True, "kind": "weekly", "weekday": 3, "time": "08:00",
                                    "scan_kind": "full"}], NOW)  # Thursday
    sch._started_at = NOW
    clk.t = datetime(2026, 3, 12, 8, 5)
    assert sch.run_due() == ["w"]


def test_catch_up_one_missed_run_at_startup(tmp_path):
    item = {"id": "d", "enabled": True, "kind": "daily", "time": "02:00", "scan_kind": "quick",
            "last_run": (NOW - timedelta(days=3)).timestamp()}
    sch, sc, _, _ = mk(tmp_path, [item], NOW)
    sch.start()
    try:
        assert sc.calls == [("quick", None)]  # exactly one catch-up despite 3 missed days
    finally:
        sch.stop()


def test_no_catch_up_when_never_run_or_up_to_date(tmp_path):
    sch, sc, _, _ = mk(tmp_path, [{"id": "d", "enabled": True, "kind": "daily", "time": "02:00"},
                                  {"id": "e", "enabled": True, "kind": "daily", "time": "02:00",
                                   "last_run": (NOW - timedelta(hours=1)).timestamp()}], NOW)
    sch.start()
    sch.stop()
    assert sc.calls == []


def test_skips_when_scan_running_and_persists_last_run(tmp_path):
    sch, sc, clk, st = mk(tmp_path, [{"id": "i", "enabled": True, "kind": "interval", "interval_minutes": 1}], NOW)
    sch._started_at = NOW
    sch.run_due()
    clk.t = NOW + timedelta(minutes=2)
    sc.running = True
    assert sch.run_due() == []
    sc.running = False
    clk.t += timedelta(minutes=2)
    assert sch.run_due() == ["i"]
    assert st.get("schedules")[0]["last_run"]


def test_safe_stop_and_thread_loop(tmp_path):
    sch, sc, clk, _ = mk(tmp_path, [{"id": "i", "enabled": True, "kind": "interval", "interval_minutes": 1}], NOW)
    sch.start()
    clk.t = NOW + timedelta(minutes=5)
    for _ in range(60):
        if sc.calls:
            break
        time.sleep(0.05)
    sch.stop()
    assert sc.calls and not sch._thread.is_alive()
    sch.stop()  # idempotent


def test_quiet_mode_holds_scheduled_scan_until_it_ends(tmp_path):
    sch, sc, clk, _ = mk(tmp_path, [{"id": "d", "enabled": True, "kind": "daily", "time": "11:00",
                                    "scan_kind": "quick"}], NOW)
    quiet = [True]
    sch.defer = lambda: quiet[0]
    sch._started_at = NOW
    clk.t = NOW + timedelta(hours=1, minutes=1)
    assert sch.run_due() == [] and sc.calls == []          # gaming: held back, not lost
    clk.t = NOW + timedelta(hours=2)
    quiet[0] = False
    assert sch.run_due() == ["d"] and sc.calls == [("quick", None)]


def test_broken_quiet_check_does_not_block_scans(tmp_path):
    sch, sc, clk, _ = mk(tmp_path, [{"id": "d", "enabled": True, "kind": "daily", "time": "11:00",
                                    "scan_kind": "quick"}], NOW)
    sch.defer = lambda: 1 / 0
    sch._started_at = NOW
    clk.t = NOW + timedelta(hours=1, minutes=1)
    assert sch.run_due() == ["d"]
