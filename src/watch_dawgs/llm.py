"""Talks to the Gemini API (Google AI Studio free tier) over plain REST. This is the only code that sends
text to an LLM.

The safeguards (plan section 11.6): the key comes from GEMINI_API_KEY and is never logged. Requests are
rate limited and capped per day, below Google's free-tier limits. A failed call is retried at most twice
on 429/5xx, then one optional fallback model (GEMINI_FALLBACK_MODEL, same key) gets a single try.
Answers use temperature 0 and JSON, and every answer is cached on disk, so re-runs, demos and evals
cost no quota. CI never calls this module.
"""

import hashlib
import json
import os
import time
import urllib.error
from dataclasses import dataclass
from datetime import UTC, datetime

from . import feeds

API = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
# Checked 2026-11-28: gemini-2.5-flash is retired for new users (HTTP 404); 3.5-flash answered in 2.4 s,
# 3.8-flash timed out at 90 s, flash-latest returned 503. Override with GEMINI_MODEL.
DEFAULT_MODEL = "gemini-3.5-flash"


class LlmUnavailable(Exception):
    """No answer: quota exhausted, timeout, upstream error or blocked response."""


@dataclass(frozen=True)
class LlmReply:
    text: str
    model: str
    cached: bool
    usage: dict


def _error_body(e: urllib.error.HTTPError) -> dict:
    try:
        error = json.loads(e.read() or b"{}").get("error", {})
    except (ValueError, OSError, AttributeError):
        return {}
    return error if isinstance(error, dict) else {}


def _retry_delay(e: urllib.error.HTTPError, error: dict) -> float | None:
    """Seconds to wait from a Retry-After header or a google.rpc.RetryInfo detail ("37s"), if given."""
    header = e.headers.get("Retry-After") if e.headers else None
    if header and header.isdigit():
        return float(header)
    for detail in error.get("details") or []:
        if isinstance(detail, dict) and str(detail.get("@type", "")).endswith("RetryInfo"):
            try:
                return float(str(detail.get("retryDelay", "")).rstrip("s"))
            except ValueError:
                return None
    return None


def _read_json(path) -> dict | None:
    """The file's JSON, or None if it is missing or unreadable (for example half-written by a killed run)."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_json(path, data: dict) -> None:
    # Write to a temporary file and then rename it, so a crash never leaves a half-written file behind.
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".partial")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    tmp.replace(path)


def _post(url: str, headers: dict, body: dict, timeout: int = 60) -> dict:
    with feeds.open_url(url, headers, timeout, json.dumps(body).encode()) as r:
        return json.loads(r.read())


class GeminiClient:
    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_MODEL,
        rpm: int = 10,
        daily_limit: int = 200,
        post=_post,
        sleep=time.sleep,
        clock=time.monotonic,
        fallback_model: str | None = None,
    ):
        if not api_key:
            raise ValueError("GEMINI_API_KEY is empty")
        self._key, self.model, self.fallback_model = api_key, model, fallback_model
        self._interval, self._daily_limit = 60.0 / rpm, daily_limit
        self._post, self._sleep, self._clock = post, sleep, clock
        self._last = None

    @classmethod
    def from_env(cls) -> "GeminiClient | None":
        key = os.environ.get("GEMINI_API_KEY", "").strip()
        if not key:
            return None
        return cls(
            key,
            os.environ.get("GEMINI_MODEL", DEFAULT_MODEL),
            int(os.environ.get("GEMINI_RPM", "10")),
            int(os.environ.get("GEMINI_DAILY_LIMIT", "200")),
            fallback_model=os.environ.get("GEMINI_FALLBACK_MODEL", "").strip() or None,
        )

    def generate(self, system: str, prompt: str) -> LlmReply:
        """The primary model, then the fallback model once on any failure. Free-tier quotas are per model, so
        the fallback still answers when the primary's quota is spent, overloaded (503) or slow (timeout)."""
        try:
            return self._generate(self.model, system, prompt)
        except LlmUnavailable as e:
            if not self.fallback_model:
                raise
            try:
                return self._generate(self.fallback_model, system, prompt)
            except LlmUnavailable as e2:
                raise LlmUnavailable(f"{e}; fallback {self.fallback_model}: {e2}") from None

    def _generate(self, model: str, system: str, prompt: str) -> LlmReply:
        key = hashlib.sha256("\n".join([model, system, prompt]).encode()).hexdigest()
        cache = feeds.data_dir() / "llm_cache" / f"{key}.json"
        if (hit := _read_json(cache)) is not None:
            return LlmReply(hit["text"], hit["model"], True, hit["usage"])
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0, "responseMimeType": "application/json", "maxOutputTokens": 4096},
        }
        data = self._call(body, model)
        candidates = data.get("candidates") or []
        if not candidates:
            reason = (data.get("promptFeedback") or {}).get("blockReason", "no candidates")
            raise LlmUnavailable(f"blocked: {reason}")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts)
        if not text.strip():
            raise LlmUnavailable(f"empty answer (finishReason {candidates[0].get('finishReason')})")
        meta = data.get("usageMetadata") or {}
        usage = {"prompt_tokens": meta.get("promptTokenCount"), "output_tokens": meta.get("candidatesTokenCount")}
        _write_json(cache, {"text": text, "model": model, "usage": usage})
        return LlmReply(text, model, False, usage)

    def _call(self, body: dict, model: str) -> dict:
        url = API.format(model=model)
        headers = {"Content-Type": "application/json", "x-goog-api-key": self._key}
        for attempt in range(3):
            self._spend_quota()  # every HTTP attempt counts against the free tier
            self._throttle()
            try:
                return self._post(url, headers, body)
            except urllib.error.HTTPError as e:
                error = _error_body(e)
                delay = _retry_delay(e, error)
                # A 429 is retried only with a short server-given delay (per-minute limit). Without one it
                # means the quota is spent, and retrying only burns more of it.
                retriable = e.code in (500, 502, 503, 504) or (e.code == 429 and delay is not None and delay <= 60)
                if not retriable or attempt == 2:
                    message = (error.get("message") or "")[:200].replace(self._key, "<redacted>")
                    raise LlmUnavailable(f"HTTP {e.code} from Gemini" + (f": {message}" if message else "")) from None
                self._sleep(delay if delay is not None else 2.0 * 2**attempt)
            except (urllib.error.URLError, OSError, ValueError) as e:
                raise LlmUnavailable(f"network error: {type(e).__name__}") from None
        raise LlmUnavailable("retries exhausted")  # unreachable; keeps the type checker honest

    def _throttle(self) -> None:
        now = self._clock()
        if self._last is not None and now - self._last < self._interval:
            self._sleep(self._interval - (now - self._last))
        self._last = self._clock()

    def _spend_quota(self) -> None:
        path = feeds.data_dir() / "llm_usage.json"
        today = datetime.now(UTC).date().isoformat()
        usage = _read_json(path) or {}
        if usage.get(today, 0) >= self._daily_limit:
            raise LlmUnavailable(f"daily limit of {self._daily_limit} requests reached (GEMINI_DAILY_LIMIT)")
        usage[today] = usage.get(today, 0) + 1
        _write_json(path, usage)
