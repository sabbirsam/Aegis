"""One request to one provider with one key. Every failure becomes a :class:`ProviderError`."""
from __future__ import annotations

import json
import re

import httpx

from .keys import PRESET_URLS

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
GEMINI_LIST_URL = "https://generativelanguage.googleapis.com/v1beta/models"
OPENAI_URL = "https://api.openai.com/v1"
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ProviderError(Exception):
    """kind: rate_limit | auth | model | busy | no_verdict | timeout | network | error"""

    def __init__(self, kind: str, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.kind, self.message, self.retry_after = kind, message, retry_after


def _seconds(value) -> float | None:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)s?\s*", str(value or ""))
    return min(float(m.group(1)), 24 * 3600) if m else None


def _parse_json(text: str) -> dict:
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`").removeprefix("json").strip()
    try:
        obj = json.loads(text)
    except ValueError:
        raise ProviderError("no_verdict", "The model did not return valid JSON.")
    if not isinstance(obj, dict):
        raise ProviderError("no_verdict", "The model did not return a JSON object.")
    return obj


def _strip_extra(schema):
    """Gemini's responseSchema does not accept additionalProperties."""
    if isinstance(schema, dict):
        return {k: _strip_extra(v) for k, v in schema.items() if k != "additionalProperties"}
    if isinstance(schema, list):
        return [_strip_extra(v) for v in schema]
    return schema


class Providers:
    def __init__(self, http: httpx.Client | None = None, anthropic_factory=None):
        self._http = http
        self._anthropic_factory = anthropic_factory

    @property
    def http(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client()  # redirects are not followed, so keys stay with the configured host
        return self._http

    def call(self, provider: str, key: str, model: str, system: str, user: str, schema: dict,
             timeout: float, base_url: str = "") -> tuple[dict, str]:
        """Return (parsed JSON object, model that served it)."""
        try:
            if provider == "anthropic":
                return self._anthropic(key, model, system, user, schema, timeout)
            if provider == "gemini":
                return self._gemini(key, model, system, user, schema, timeout)
            return self._openai(key, model, system, user, schema, timeout, base_url or PRESET_URLS.get(provider, ""))
        except ProviderError as exc:
            exc.message = exc.message.replace(key, "[key]")[:300]
            raise
        except Exception as exc:  # library surprises must not escape with a key in them
            raise ProviderError("error", f"{type(exc).__name__}: {str(exc).replace(key, '[key]')[:200]}")

    def list_models(self, provider: str, key: str, base_url: str, timeout: float) -> list[str]:
        """Model ids the key can use, newest first where the provider says so."""
        try:
            if provider == "anthropic":
                import anthropic
                make = self._anthropic_factory or anthropic.Anthropic
                client = make(api_key=key, timeout=timeout, max_retries=0)
                try:
                    return [m.id for m in client.models.list()]
                except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
                    raise ProviderError("auth", "The API key was rejected.")
                except anthropic.APIConnectionError:
                    raise ProviderError("network", "Could not reach the Claude API.")
                except anthropic.APIStatusError as exc:
                    raise ProviderError("error", f"Claude API error (HTTP {getattr(exc, 'status_code', 0)}).")
            if provider == "gemini":
                data = self._get(GEMINI_LIST_URL, {"x-goog-api-key": key}, timeout, {"pageSize": 1000})
                return [str(m.get("name", "")).removeprefix("models/") for m in data.get("models", [])
                        if "generateContent" in (m.get("supportedGenerationMethods") or [])]
            data = self._get(f"{base_url or PRESET_URLS.get(provider) or OPENAI_URL}/models",
                             {"Authorization": f"Bearer {key}"}, timeout)
            items = data.get("data") if isinstance(data, dict) else data
            return sorted({str(m.get("id")) for m in items or [] if isinstance(m, dict) and m.get("id")})
        except ProviderError as exc:
            exc.message = exc.message.replace(key, "[key]")[:300]
            raise
        except Exception as exc:
            raise ProviderError("error", f"{type(exc).__name__}: {str(exc).replace(key, '[key]')[:200]}")

    def _get(self, url: str, headers: dict, timeout: float, params: dict | None = None) -> dict:
        try:
            r = self.http.get(url, headers=headers, params=params, timeout=timeout)
        except httpx.HTTPError:
            raise ProviderError("network", "Could not reach the AI service.")
        if r.status_code in (401, 403):
            raise ProviderError("auth", "The API key was rejected.")
        if r.status_code != 200:
            raise ProviderError("error", f"AI service error (HTTP {r.status_code}).")
        try:
            return r.json()
        except ValueError:
            raise ProviderError("error", "The AI service returned an unreadable reply.")

    # ---- Claude (official SDK)
    def _anthropic(self, key, model, system, user, schema, timeout):
        import anthropic

        make = self._anthropic_factory or anthropic.Anthropic
        client = make(api_key=key, timeout=timeout, max_retries=0)  # key rotation replaces SDK retries
        output = {"format": {"type": "json_schema", "schema": schema}}
        if "haiku-4" not in model:  # Haiku 4.5 rejects effort
            output["effort"] = "low"
        kwargs = dict(model=model, max_tokens=4000, system=system,
                      messages=[{"role": "user", "content": user}], output_config=output)
        if "haiku" not in model:  # Haiku has no server-side fallback
            kwargs.update(betas=[FALLBACK_BETA], fallbacks="default")
        try:
            resp = client.beta.messages.create(**kwargs)
        except anthropic.RateLimitError as exc:
            headers = getattr(exc.response, "headers", {}) or {}
            raise ProviderError("rate_limit", "Rate limit or quota reached.", _seconds(headers.get("retry-after")))
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
            raise ProviderError("auth", "The API key was rejected.")
        except anthropic.APITimeoutError:
            raise ProviderError("timeout", "The AI model took too long to answer.")
        except anthropic.APIConnectionError:
            raise ProviderError("network", "Could not reach the Claude API.")
        except anthropic.NotFoundError:
            raise ProviderError("model", f"Model {model} is not available for this key.")
        except anthropic.APIStatusError as exc:
            status = getattr(exc, "status_code", 0)
            if status == 402 or "credit balance" in str(exc).lower():
                raise ProviderError("rate_limit", f"Claude API is not available for this key (HTTP {status}).")
            if status in (500, 502, 503, 504, 529):
                raise ProviderError("busy", f"The Claude API is busy right now (HTTP {status}).")
            raise ProviderError("error", f"Claude API error (HTTP {status}).")
        if resp.stop_reason in ("refusal", "schema_enforcement_failed", "max_tokens"):
            raise ProviderError("no_verdict", f"No verdict from the model ({resp.stop_reason}).")
        text = next((b.text for b in resp.content if b.type == "text"), "")
        return _parse_json(text), str(getattr(resp, "model", model) or model)

    # ---- HTTP providers
    def _post(self, url: str, headers: dict, body: dict, timeout: float) -> dict:
        try:
            r = self.http.post(url, headers=headers, json=body, timeout=timeout)
        except httpx.TimeoutException:
            raise ProviderError("timeout", "The AI model took too long to answer.")
        except httpx.HTTPError:
            raise ProviderError("network", "Could not reach the AI service.")
        if r.status_code == 200:
            try:
                return r.json()
            except ValueError:
                raise ProviderError("error", "The AI service returned an unreadable reply.")
        text = r.text or ""
        if r.status_code in (429, 402) or "insufficient_quota" in text or "RESOURCE_EXHAUSTED" in text:
            delay = _seconds(r.headers.get("retry-after"))
            if delay is None:
                m = re.search(r'"retryDelay"\s*:\s*"([\d.]+s)"', text)
                delay = _seconds(m.group(1) if m else None)
            raise ProviderError("rate_limit", "Rate limit or quota reached.", delay)
        if r.status_code in (401, 403) or "API_KEY_INVALID" in text or "API key not valid" in text:
            raise ProviderError("auth", "The API key was rejected.")
        if r.status_code == 404 or (r.status_code == 400 and re.search(r"model\b.{0,80}\b(not found|does not exist|not supported)", text, re.I | re.S)):
            name = str(body.get("model") or "") or url.rsplit("/models/", 1)[-1].split(":")[0]
            raise ProviderError("model", f"Model {name} is not available for this key." if name else
                                "This model is not available for this key.")
        if r.status_code in (500, 502, 503, 504, 529):
            raise ProviderError("busy", "The AI model is busy right now (HTTP %d)." % r.status_code)
        raise ProviderError("error", f"AI service error (HTTP {r.status_code}).")

    def _gemini(self, key, model, system, user, schema, timeout):
        if not re.fullmatch(r"[\w.\-]+", model):
            raise ProviderError("error", "Invalid Gemini model name.")
        data = self._post(GEMINI_URL.format(model=model), {"x-goog-api-key": key}, {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"responseMimeType": "application/json", "responseSchema": _strip_extra(schema),
                                 # Gemini 3 thinks long by default; a short think answers in seconds, not tens
                                 **({"thinkingConfig": {"thinkingLevel": "low"}} if model.startswith("gemini-3") else {})},
        }, timeout)
        try:
            cand = data["candidates"][0]
            if cand.get("finishReason") not in (None, "STOP"):
                raise ProviderError("no_verdict", f"No verdict from the model ({cand.get('finishReason')}).")
            text = "".join(p.get("text", "") for p in cand["content"]["parts"] if not p.get("thought"))
        except (KeyError, IndexError, TypeError):
            raise ProviderError("no_verdict", "The model returned no answer.")
        return _parse_json(text), model

    def _openai(self, key, model, system, user, schema, timeout, base_url):
        system = f"{system}\nReply with one JSON object matching this JSON Schema:\n{json.dumps(schema)}"
        data = self._post(f"{base_url or OPENAI_URL}/chat/completions", {"Authorization": f"Bearer {key}"}, {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_object"},
        }, timeout)
        try:
            choice = data["choices"][0]
            if choice.get("finish_reason") == "content_filter" or choice["message"].get("refusal"):
                raise ProviderError("no_verdict", "No verdict from the model (refused).")
            text = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ProviderError("no_verdict", "The model returned no answer.")
        return _parse_json(text), model
