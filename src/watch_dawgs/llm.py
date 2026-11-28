"""Gemini API (Google AI Studio free tier) over REST: the only code that sends text to an LLM.

Controls (plan section 11.6): key from GEMINI_API_KEY (never logged); client-side rate limit and daily
cap below the free-tier limits; at most 2 retries on 429/5xx with backoff; temperature 0; JSON output;
every response cached on disk so re-runs, demos and evals spend no quota. CI never calls this.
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
    ):
        if not api_key:
            raise ValueError("GEMINI_API_KEY is empty")
        self._key, self.model = api_key, model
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
        )

    def generate(self, system: str, prompt: str) -> LlmReply:
        key = hashlib.sha256("\n".join([self.model, system, prompt]).encode()).hexdigest()
        cache = feeds.data_dir() / "llm_cache" / f"{key}.json"
        if cache.exists():
            hit = json.loads(cache.read_text(encoding="utf-8"))
            return LlmReply(hit["text"], hit["model"], True, hit["usage"])
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0, "responseMimeType": "application/json", "maxOutputTokens": 4096},
        }
        data = self._call(body)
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
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"text": text, "model": self.model, "usage": usage}), encoding="utf-8")
        return LlmReply(text, self.model, False, usage)

    def _call(self, body: dict) -> dict:
        url = API.format(model=self.model)
        headers = {"Content-Type": "application/json", "x-goog-api-key": self._key}
        for attempt in range(3):
            self._spend_quota()  # every HTTP attempt counts against the free tier
            self._throttle()
            try:
                return self._post(url, headers, body)
            except urllib.error.HTTPError as e:
                if e.code not in (429, 500, 502, 503, 504) or attempt == 2:
                    raise LlmUnavailable(
                        f"HTTP {e.code} from Gemini{self._reason(e)}"
                    ) from None  # never echo the request
                retry_after = e.headers.get("Retry-After") if e.headers else None
                self._sleep(float(retry_after) if retry_after and retry_after.isdigit() else 2.0 * 2**attempt)
            except (urllib.error.URLError, OSError, ValueError) as e:
                raise LlmUnavailable(f"network error: {type(e).__name__}") from None
        raise LlmUnavailable("retries exhausted")  # unreachable; keeps the type checker honest

    def _reason(self, e: urllib.error.HTTPError) -> str:
        """Google's error message (e.g. a retired model), shortened, with the key redacted just in case."""
        try:
            message = json.loads(e.read() or b"{}").get("error", {}).get("message", "")
        except (ValueError, OSError, AttributeError):
            return ""
        return f": {message[:200].replace(self._key, '<redacted>')}" if message else ""

    def _throttle(self) -> None:
        now = self._clock()
        if self._last is not None and now - self._last < self._interval:
            self._sleep(self._interval - (now - self._last))
        self._last = self._clock()

    def _spend_quota(self) -> None:
        path = feeds.data_dir() / "llm_usage.json"
        today = datetime.now(UTC).date().isoformat()
        usage = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if usage.get(today, 0) >= self._daily_limit:
            raise LlmUnavailable(f"daily limit of {self._daily_limit} requests reached (GEMINI_DAILY_LIMIT)")
        usage[today] = usage.get(today, 0) + 1
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(usage), encoding="utf-8")
