import asyncio

from aegis.notify import EventBus, toast


def test_bus_history_and_unsub():
    b = EventBus(history=3)
    got = []
    un = b.subscribe(got.append)
    b.subscribe(lambda e: 1 / 0)  # bad subscriber must not break publishing
    for i in range(5):
        b.publish("t", {"i": i})
    un()
    b.publish("t", {"i": 99})
    assert len(got) == 5 and [e["data"]["i"] for e in b.history()] == [3, 4, 99]
    assert b.history(since_seq=5)[0]["data"]["i"] == 99


def test_stream():
    b = EventBus()
    b.publish("old", {})

    async def go():
        out = []

        async def pub():
            await asyncio.sleep(0.1)
            b.publish("new", {"x": 1})
        asyncio.create_task(pub())
        async for ev in b.stream(replay=True, heartbeat=5):
            out.append(ev["type"])
            if len(out) == 2:
                break
        return out
    assert asyncio.run(go()) == ["old", "new"]


def test_toast_never_raises(monkeypatch):
    monkeypatch.setenv("AEGIS_NO_TOAST", "1")
    assert toast("a", "b") is False
