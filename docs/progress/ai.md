# AI layer: progress (2026-12-23)

## Done (brief complete, including explain_behavior / requirement 8)
- Files: `src/aegis/ai/{__init__,dpapi,keys,providers,evidence,verdict,service}.py`, `src/aegis/plugins/ai.py`,
  `tests/test_ai_service.py`, `tests/test_ai_routes.py`, "AI verdicts" section in `docs/SECURITY_MODULES.md`.
- Routes under `/api/ai`: `keys` (GET, POST), `keys/{id}` (PUT, DELETE), `keys/{id}/test`, `test-all`, `settings`
  (GET, PUT), `analyze`, `results/{detection_id}`, `explain-behavior`, `usage`.
- Settings (`ai.*`): `strategy`, `models.{anthropic,gemini,openai}`, `openai_base_url`, `auto_analyze` (true),
  `auto_analyze_unsigned` (false), `send_content_allowed` (false).
- Events: `ai.key_limited` {key_id, provider, label, key(masked), reason: rate_limit|invalid, cooldown_until, message};
  `ai.all_keys_failed` {message}; `detection.action_needed` republished with `ai` {verdict, confidence, summary,
  provider, recommended_action}.
- `anthropic` 2.25.0 installed into `.venv` with pip.

## Not done, in order (all outside the AI agent's files)
1. Add `anthropic` and `httpx` to `pyproject.toml` dependencies, then check the PyInstaller build includes them.
2. `protection/containment.py` `_explain_ai` drops `provider` and `confidence` and sets `source: "ai"` even when the
   answer is the local rule summary (`provider: "local"`). Pass `provider` through and label it correctly.
3. UI: key manager, settings (incl. the send-content toggle), "Ask AI again", AI opinion on toasts and in Threats.
4. Never tried against a real provider (no keys, no network in tests). Add a real key and press "Test all".
   The Gemini and OpenAI default model names (`gemini-2.5-flash`, `gpt-4o-mini`) were not checked online.

## Tests
- AI tests: 36 passed, 0 failed.
- Full suite (`.venv\Scripts\python -m pytest -q`): 449 passed, 2 failed, 2 skipped.
- Failing: `tests/test_realtime.py::test_debounce_then_quarantine_signature_hit` and
  `::test_suspicious_is_reported_not_quarantined`. Cause: `realtime.py` now also publishes
  `detection.action_needed` / `detection.quarantined` after `threat` (app-control work), and the tests read
  `events[-1]`. Not caused by AI files; the app-control owner should fix it.

## Notes for whoever resumes
- AI is advisory only; nothing in `ai/` quarantines, deletes or blocks.
- `include_content: true` is refused (403 `content_not_allowed`) unless `send_content_allowed` is on.
- An OpenAI-compatible key keeps the server address it was added with; changing the address needs the key typed again
  (stops a settings import from sending keys elsewhere).
- `/analyze` returns 200 with `status`: ok | no_keys | no_verdict | unavailable.
- Tests inject `Providers(http=MockTransport, anthropic_factory=fake)` and a fake cipher.
