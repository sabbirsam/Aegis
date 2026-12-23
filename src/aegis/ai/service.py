"""AIService (``core.ai``): key rotation, caching, on-demand and background analysis."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from ..engine.features import EXEC_EXTENSIONS
from . import evidence as ev_mod
from . import verdict as vd
from .keys import LOCAL_DEFAULT_URL, NO_KEY, PROVIDERS, KeyStore, check_base_url
from .providers import Providers, ProviderError

log = logging.getLogger("aegis.ai")

TIMEOUT_S = 30.0
BEHAVIOR_TIMEOUT_S = 15.0
DEADLINE_S = 100.0         # all keys together
MODEL_COOLDOWN_S = 6 * 3600  # a key whose model is gone waits for the user to pick another
BUSY_COOLDOWN_S = 60.0
DEFAULT_COOLDOWN_S = 60.0
CACHE_TTL_S = 30 * 86400
STRATEGIES = ("failover", "round_robin")
DEFAULT_MODELS = {"anthropic": "claude-opus-5-5", "gemini": "gemini-3-flash-preview", "openai": "gpt-4o-mini",
                  "openrouter": "openrouter/auto", "xai": "grok-4", "local": "llama3.1"}
# ids that older Aegis versions offered but the provider never served
RENAMED_MODELS = {"claude-opus-5-6": "claude-opus-5-5", "claude-sonnet-5-6": "claude-sonnet-5-5"}
DEFAULT_SETTINGS = {"strategy": "failover", "models": DEFAULT_MODELS, "openai_base_url": "",
                    "auto_analyze": True, "auto_analyze_unsigned": False, "send_content_allowed": False}
ACTIONS = ["quarantine", "restrict", "allow_once", "exclude"]
THREAT_TOPICS = ("threat", "scan.threat", "detection.action_needed")

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS ai_cache(key TEXT, model TEXT, result TEXT, ts REAL, PRIMARY KEY(key, model))",
    "CREATE TABLE IF NOT EXISTS ai_results(detection_id INTEGER PRIMARY KEY, result TEXT, ts REAL)",
)


class AIError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class AIService:
    def __init__(self, core, *, providers: Providers | None = None, store: KeyStore | None = None,
                 verify_signature=None, watch_dirs: list[str] | None = None):
        self.core, self.db = core, core.db
        for sql in SCHEMA:
            self.db.execute(sql)
        self.keys = store or KeyStore(core.db)
        self.providers = providers or Providers()
        if verify_signature is None:
            from ..tools.authenticode import verify as verify_signature
        self.verify_signature = verify_signature
        self.watch_dirs = watch_dirs
        self._queue: queue.Queue = queue.Queue(maxsize=200)
        self._lock = threading.Lock()
        self._workers: list[threading.Thread] = []
        self._inflight: dict[int, dict | None] = {}  # detection id -> latest event payload
        self._last_all_failed: float | None = None
        self._stop = threading.Event()
        self._watcher: threading.Thread | None = None
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="aegis-ai-call")
        self._unsub = core.bus.subscribe(self._on_event)

    # ------------------------------------------------------------------ settings
    def settings(self) -> dict:
        saved = self.core.settings.get("ai", {}) or {}
        out = {**DEFAULT_SETTINGS, **{k: v for k, v in saved.items() if k in DEFAULT_SETTINGS}}
        out["models"] = {**DEFAULT_MODELS, **(saved.get("models") or {})}
        return out

    def update_settings(self, patch: dict) -> dict:
        clean: dict = {}
        for k, v in (patch or {}).items():
            if k == "strategy":
                if v not in STRATEGIES:
                    raise AIError(422, "invalid_settings", "strategy must be failover or round_robin.")
            elif k == "models":
                v = {p: m for p, m in (v or {}).items() if m} if isinstance(v, dict) else v
                if not isinstance(v, dict) or any(p not in PROVIDERS or not isinstance(m, str) or not 0 < len(m) <= 120
                                                  for p, m in v.items()):
                    raise AIError(422, "invalid_settings", "models must map a provider to a model name.")
            elif k == "openai_base_url":
                try:
                    v = check_base_url(v)
                except ValueError as exc:
                    raise AIError(422, "invalid_settings", str(exc))
            elif k in ("auto_analyze", "auto_analyze_unsigned", "send_content_allowed"):
                if not isinstance(v, bool):
                    raise AIError(422, "invalid_settings", f"{k} must be true or false.")
            else:
                continue
            clean[k] = v
        if clean:
            self.core.settings.update({"ai": clean})
        self._sync_watcher()
        return self.settings()

    def add_key(self, provider: str, key: str, **fields) -> dict:
        """The shared address is pinned to the key now, so a later settings change or import cannot redirect it."""
        if provider == "openai" and not fields.get("base_url"):
            fields["base_url"] = self.settings()["openai_base_url"]
        if provider == "local":
            fields["base_url"] = fields.get("base_url") or LOCAL_DEFAULT_URL
            key = key or NO_KEY
        elif provider in ("openrouter", "xai"):
            fields["base_url"] = ""  # always the provider's own address
        return self.keys.add(provider, key, **fields)

    def list_models(self, provider: str = "", key: str = "", base_url: str = "", key_id: int | None = None) -> dict:
        """Ask the provider which models this key can use, so new models show up without an Aegis update."""
        if key_id is not None:
            row = self.keys.row(key_id)
            if row is None:
                raise AIError(404, "not_found", "Unknown key.")
            provider, key, base_url = row["provider"], self.keys.secret(row), row["base_url"]
        if provider not in PROVIDERS:
            raise AIError(422, "invalid_request", "Unknown provider.")
        if not key and provider != "local":  # reuse a key already saved for this provider
            for r in self.keys.rows():
                if r["provider"] == provider and r.get("enabled", 1) and not r.get("invalid"):
                    key, base_url = self.keys.secret(r), base_url or r["base_url"]
                    break
        if provider == "local":
            base_url, key = base_url or LOCAL_DEFAULT_URL, key or NO_KEY
        if not key:
            raise AIError(422, "invalid_request", "Enter the API key first.")
        try:
            base_url = check_base_url(base_url)
        except ValueError as exc:
            raise AIError(422, "invalid_request", str(exc))
        try:
            models = self.providers.list_models(provider, key, base_url, TIMEOUT_S)
            if models:  # remembered, so the next key for this provider shows them without asking again
                cache = dict(self.core.settings.get("ai.model_cache", {}) or {})
                cache[provider] = {"models": list(models)[:500], "ts": time.time()}
                self.core.settings.update({"ai": {"model_cache": cache}})
            return {"models": models}
        except ProviderError as exc:
            return {"models": [], "error": exc.message, "kind": exc.kind}

    def model_cache(self) -> dict:
        """Model lists loaded earlier, per provider: {provider: {models, ts}}."""
        cache = self.core.settings.get("ai.model_cache", {}) or {}
        return {p: v for p, v in cache.items() if p in PROVIDERS and isinstance(v, dict)}

    def _model(self, row: dict) -> str:
        m = row["model"] or self.settings()["models"].get(row["provider"]) or DEFAULT_MODELS.get(row["provider"], "")
        return RENAMED_MODELS.get(m, m)

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self._stop.clear()
        if self._unsub is None:
            self._unsub = self.core.bus.subscribe(self._on_event)
        self._sync_watcher()

    def stop(self) -> None:
        self._stop.set()
        if self._unsub:
            self._unsub()
            self._unsub = None
        with self._lock:
            workers, self._workers = self._workers, []
        for _ in workers:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        self._watcher = None

    def status(self) -> dict:
        keys = [self.keys.view(r) for r in self.keys.rows()]
        cfg = self.settings()
        return {"keys": len(keys), "ready": sum(k["status"] == "ready" for k in keys), "queued": self._queue.qsize(),
                "strategy": cfg["strategy"], "auto_analyze": cfg["auto_analyze"]}

    # ------------------------------------------------------------------ rotation
    def _publish(self, topic: str, payload: dict) -> None:
        try:
            self.core.bus.publish(topic, payload)
        except Exception:
            log.exception("publish failed")

    def _attempt(self, row: dict, system: str, user: str, schema: dict, timeout: float) -> tuple[dict, str]:
        """One key, one request, with all bookkeeping. Raises ProviderError."""
        provider = row["provider"]
        try:
            key = self.keys.secret(row)
        except Exception as exc:
            self.keys.record(row["id"], False, "Stored key could not be decrypted on this account.")
            raise ProviderError("error", f"Stored key could not be decrypted ({type(exc).__name__}).")
        try:
            data, model = self.providers.call(provider, key, self._model(row), system, user, schema, timeout, row["base_url"])
        except ProviderError as exc:
            self.keys.record(row["id"], False, exc.message)
            info = {"key_id": row["id"], "provider": provider, "label": row["label"], "key": row["masked"]}
            if exc.kind == "rate_limit":
                wait = exc.retry_after if exc.retry_after is not None else DEFAULT_COOLDOWN_S
                until = self.keys.cool_down(row["id"], wait)
                self._publish("ai.key_limited", {**info, "reason": "rate_limit", "cooldown_until": until,
                                                 "message": f"{row['label']} reached its limit."})
            elif exc.kind == "model":
                until = self.keys.cool_down(row["id"], MODEL_COOLDOWN_S)
                self._publish("ai.key_limited", {**info, "reason": "model", "cooldown_until": until,
                                                 "message": f"{row['label']}: {exc.message} Edit the key and choose "
                                                            "another model. Other keys are used meanwhile."})
            elif exc.kind == "busy":
                self.keys.cool_down(row["id"], BUSY_COOLDOWN_S)
            elif exc.kind == "auth":
                self.keys.set_invalid(row["id"])
                self._publish("ai.key_limited", {**info, "reason": "invalid", "cooldown_until": None,
                                                 "message": f"{row['label']} was rejected. Check the key."})
            raise
        self.keys.record(row["id"], True)
        return data, model

    def ask(self, system: str, user: str, schema: dict, timeout: float = TIMEOUT_S,
            deadline: float = DEADLINE_S) -> tuple[dict | None, dict]:
        """Try keys in strategy order. Returns (data, meta); data is None with meta['status'] on failure."""
        rows = self.keys.candidates(self.settings()["strategy"])
        if not rows:
            if not self.keys.rows():
                return None, {"status": "no_keys", "message": "No AI key is set up."}
            message = "Every AI key is disabled, invalid or waiting for its limit to reset."
            self._all_failed(message)
            return None, {"status": "unavailable", "message": message}
        end = time.monotonic() + deadline
        message, tried = "All AI keys failed.", 0
        for row in rows:
            left = end - time.monotonic()
            if left <= 0.5:
                break
            tried += 1
            try:
                data, model = self._attempt(row, system, user, schema, min(timeout, left))
            except ProviderError as exc:
                message = exc.message
                log.info("AI key %s (%s) failed: %s; trying the next key", row["id"], row["label"], exc.message)
                if exc.kind == "no_verdict":  # the model answered; another key would not change that
                    return None, {"status": "no_verdict", "message": message}
                continue
            return data, {"status": "ok", "provider": row["provider"], "model": model, "key_model": self._model(row)}
        if tried > 1:
            message = f"Tried {tried} AI keys; none answered. Last error: {message}"
        self._all_failed(message)
        return None, {"status": "unavailable", "message": message}

    def _all_failed(self, message: str) -> None:
        now = time.monotonic()
        if self._last_all_failed is None or now - self._last_all_failed >= 60:
            self._last_all_failed = now
            self._publish("ai.all_keys_failed", {"message": message})

    # ------------------------------------------------------------------ cache
    def _cached(self, key: str) -> dict | None:
        models = {self._model(r) for r in self.keys.rows() if r["enabled"]}
        if not key or not models:
            return None
        marks = ",".join("?" * len(models))
        rows = self.db.query(f"SELECT result FROM ai_cache WHERE key=? AND model IN ({marks}) AND ts>? "
                             "ORDER BY ts DESC LIMIT 1", (key, *models, time.time() - CACHE_TTL_S))
        return {**json.loads(rows[0]["result"]), "cached": True} if rows else None

    def _store_cache(self, key: str, model: str, result: dict) -> None:
        if key:
            self.db.execute("INSERT OR REPLACE INTO ai_cache(key,model,result,ts) VALUES(?,?,?,?)",
                            (key, model, json.dumps(result), time.time()))

    def _store_result(self, detection_id: int, result: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO ai_results(detection_id,result,ts) VALUES(?,?,?)",
                        (int(detection_id), json.dumps(result), time.time()))

    def result_for(self, detection_id: int) -> dict | None:
        rows = self.db.query("SELECT result FROM ai_results WHERE detection_id=?", (int(detection_id),))
        return json.loads(rows[0]["result"]) if rows else None

    # ------------------------------------------------------------------ file verdicts
    def analyze(self, path: str | None = None, detection_id: int | None = None,
                include_content: bool = False) -> dict:
        """Returns {status, result, message}. include_content is only for an explicit user click."""
        det = None
        if detection_id is not None:
            row = self.core.detection_row(detection_id)
            if not row:
                raise AIError(404, "not_found", "Unknown detection.")
            det = self.core.detection_view(row)
            path = det["path"]
        if not path:
            raise AIError(422, "invalid_request", "Give detection_id or path.")
        if include_content and not self.settings()["send_content_allowed"]:
            raise AIError(403, "content_not_allowed",
                          "Sending file content is turned off. Turn it on in AI settings first.")
        if not det and not os.path.isfile(path):
            raise AIError(404, "not_found", "That file does not exist.")
        meta: dict = {"status": "ok"}
        try:
            result = None if include_content else self._cached((det or {}).get("sha256") or "")
            if result is None:
                packet, sha = ev_mod.file_evidence(path, detection=det, include_content=include_content,
                                                   settings=self.core.settings,
                                                   verify_signature=self.verify_signature)
                result = None if include_content else self._cached(sha)
                if result is None:
                    data, meta = self.ask(vd.FILE_SYSTEM, vd.wrap(packet), vd.VERDICT_SCHEMA)
                    if data is not None:
                        result = {**vd.normalise_verdict(data), "provider": meta["provider"], "model": meta["model"],
                                  "sha256": sha, "cached": False, "ts": time.time()}
                        self._store_cache(sha, meta["key_model"], result)
        except OSError:
            raise AIError(400, "read_failed", "The file could not be read.")
        if result is None:
            return {"status": meta["status"], "result": None, "message": meta.get("message", "")}
        if detection_id is not None:
            self._store_result(detection_id, result)
        return {"status": "ok", "result": result, "message": ""}

    # ------------------------------------------------------------------ behaviour
    def explain_behavior(self, evidence: dict, timeout: float | None = None) -> dict:
        """{purpose, risk, summary, recommended_action, confidence, provider}. Never raises; answers in 15 s."""
        timeout = BEHAVIOR_TIMEOUT_S if timeout is None else timeout
        try:
            packet = ev_mod.behavior_evidence(evidence if isinstance(evidence, dict) else {})
        except Exception:
            log.warning("unreadable behaviour evidence", exc_info=True)
            packet = {"timeline": []}
        try:
            if self.keys.rows():
                digest = hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest()
                key = f"behavior:{packet.get('sha256', '')}:{digest}"
                hit = self._cached(key)
                if hit:
                    return hit
                future = self._pool.submit(self.ask, vd.BEHAVIOR_SYSTEM, vd.wrap(packet), vd.BEHAVIOR_SCHEMA,
                                           timeout, timeout)
                data, meta = future.result(timeout=timeout)
                if data is not None:
                    result = {**vd.normalise_behavior(data), "provider": meta["provider"]}
                    self._store_cache(key, meta["key_model"], result)
                    return result
        except Exception as exc:  # includes the timeout
            log.info("AI behaviour explanation unavailable: %s", type(exc).__name__)
        return vd.local_behavior(packet)

    # ------------------------------------------------------------------ key tests / usage
    def test_key(self, key_id: int) -> dict:
        row = self.keys.row(key_id)
        if row is None:
            raise AIError(404, "not_found", "Unknown key.")
        out = {"id": row["id"], "provider": row["provider"], "label": row["label"], "model": self._model(row)}
        started = time.monotonic()
        try:
            self._attempt(row, vd.FILE_SYSTEM, vd.wrap({"connection_test": True, "file_name": "test.txt"}),
                          vd.VERDICT_SCHEMA, TIMEOUT_S)
            self.keys.clear_limits(row["id"])
            out.update(ok=True, status="ok", error="")
        except ProviderError as exc:
            if exc.kind == "no_verdict":  # the key works; the model just declined the probe
                self.keys.clear_limits(row["id"])
                out.update(ok=True, status="ok", error=exc.message)
            else:
                status = {"rate_limit": "rate_limited", "auth": "invalid"}.get(exc.kind, "error")
                out.update(ok=False, status=status, error=exc.message)
        out["latency_ms"] = int((time.monotonic() - started) * 1000)
        return out

    def test_all(self) -> dict:
        ids = [r["id"] for r in self.keys.rows()]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.test_key, ids))
        ok = sum(r["ok"] for r in results)
        return {"results": results, "total": len(results), "ok": ok, "failed": len(results) - ok}

    def usage(self) -> dict:
        keys = [self.keys.view(r) for r in self.keys.rows()]
        days = self.db.query("SELECT day, SUM(requests) AS requests, SUM(ok) AS ok, SUM(failures) AS failures "
                             "FROM ai_usage GROUP BY day ORDER BY day DESC LIMIT 30")
        return {"keys": keys, "days": days,
                "today": {k: sum(x["today"][k] for x in keys) for k in ("requests", "ok", "failures")}}

    # ------------------------------------------------------------------ background analysis
    def _on_event(self, ev: dict) -> None:
        """Runs inside publish(): only look up and enqueue."""
        try:
            topic, data = ev.get("type"), ev.get("data") or {}
            if topic not in THREAT_TOPICS or data.get("ai"):
                return
            finding = data.get("finding") or data
            det_id = data.get("detection_id")
            if det_id is None:
                rows = self.db.query("SELECT id FROM detections WHERE path=? ORDER BY id DESC LIMIT 1",
                                     (finding.get("path"),))
                det_id = rows[0]["id"] if rows else None
            if det_id is None:
                return
            if self.result_for(det_id) is None:
                if str(finding.get("verdict", "")).lower() != "suspicious" or not self.settings()["auto_analyze"] \
                        or not self.keys.rows():
                    return
            elif topic != "detection.action_needed":
                return
            self.submit(int(det_id), data if topic == "detection.action_needed" else None)
        except Exception:
            log.warning("AI event handling failed", exc_info=True)

    def submit(self, detection_id: int, payload: dict | None = None) -> bool:
        with self._lock:
            if detection_id in self._inflight:
                self._inflight[detection_id] = payload or self._inflight[detection_id]
                return False
            try:
                self._queue.put_nowait(detection_id)
            except queue.Full:
                return False
            self._inflight[detection_id] = payload
            while len(self._workers) < 2:
                t = threading.Thread(target=self._work, daemon=True, name="aegis-ai-worker")
                self._workers.append(t)
                t.start()
        return True

    def _work(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                self._process(item)
            except Exception:
                log.warning("AI background analysis failed", exc_info=True)
            finally:
                if item is not None:
                    with self._lock:
                        self._inflight.pop(item, None)
                self._queue.task_done()

    def drain(self) -> None:
        """Wait until the queue is empty (tests)."""
        self._queue.join()

    def _process(self, detection_id: int) -> None:
        result = self.result_for(detection_id) or self.analyze(detection_id=detection_id)["result"]
        row = self.core.detection_row(detection_id)
        if not result or not row:
            return
        det = self.core.detection_view(row)
        if det["status"] != "open":
            return
        with self._lock:
            payload = self._inflight.get(detection_id)
        base = payload or {"detection_id": det["id"], "path": det["path"], "name": os.path.basename(det["path"]),
                           "verdict": det["verdict"], "score": det["score"], "reasons": det["reasons"],
                           "actions": list(ACTIONS)}
        self._publish("detection.action_needed", {**base, "ai": {
            k: result[k] for k in ("verdict", "confidence", "summary", "provider", "recommended_action")}})

    # ---- optional: new unsigned programs and scripts in Downloads
    def _sync_watcher(self) -> None:
        if self.settings()["auto_analyze_unsigned"] and not self._stop.is_set() \
                and (self._watcher is None or not self._watcher.is_alive()):
            self._watcher = threading.Thread(target=self._watch, daemon=True, name="aegis-ai-watch")
            self._watcher.start()

    def new_executables(self, since: float) -> list[str]:
        out = []
        for folder in self.watch_dirs or [os.path.join(os.path.expanduser("~"), "Downloads")]:
            try:
                with os.scandir(folder) as it:
                    for e in it:
                        if e.is_file() and os.path.splitext(e.name)[1].lower() in EXEC_EXTENSIONS:
                            st = e.stat()
                            if max(st.st_mtime, st.st_ctime) > since:
                                out.append(e.path)
            except OSError:
                continue
        return out[:20]

    def _watch(self) -> None:
        since = time.time()
        while not self._stop.wait(30) and self.settings()["auto_analyze_unsigned"]:
            now = time.time()
            for path in self.new_executables(since):
                try:
                    self.check_new_file(path)
                except Exception:
                    log.warning("AI check of a new file failed", exc_info=True)
            since = now

    def check_new_file(self, path: str) -> dict | None:
        """Ask about an unsigned program; a bad answer becomes a detection the user decides on."""
        cfg = self.settings()
        if not (cfg["auto_analyze"] and cfg["auto_analyze_unsigned"]) or not self.keys.rows():
            return None
        from ..engine.pipeline import is_excluded_path
        if is_excluded_path(path, self.core.settings) or self.verify_signature(path).get("status") == "valid":
            return None
        result = self.analyze(path=path)["result"]
        if not result or result["verdict"] not in ("suspicious", "malicious"):
            return result
        if self.db.query("SELECT id FROM detections WHERE sha256=?", (result["sha256"],)):
            return result
        reasons = [f"AI opinion ({result['provider']}): {result['summary']}", *result["reasons"]]
        cur = self.db.execute(  # AI alone is never more than "suspicious" and never acts
            "INSERT INTO detections(scan_id,path,sha256,verdict,score,threat_name,category,reasons,layers,action,ts,source)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (None, path, result["sha256"], "suspicious", round(result["confidence"] * 100, 1),
             "AI:Review.Unsigned", "suspicious", json.dumps(reasons), "{}", "reported", time.time(), "ai"))
        self._store_result(cur.lastrowid, result)
        self.submit(cur.lastrowid)
        return result
