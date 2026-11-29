"""Gemini adapter: parsing, cache, retries, limits. A fake transport replaces the network."""

import urllib.error

import pytest

from watch_dawgs.llm import GeminiClient, LlmUnavailable

OK = {
    "candidates": [{"content": {"parts": [{"text": '{"summary": "x"}'}]}, "finishReason": "STOP"}],
    "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 30},
}


@pytest.fixture(autouse=True)
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("WATCH_DAWGS_DATA", str(tmp_path / "data"))


class Transport:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, url, headers, body):
        self.calls.append((url, headers, body))
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def http_error(code, retry_after=None, body=None):
    import io

    headers = {"Retry-After": retry_after} if retry_after else {}
    return urllib.error.HTTPError("u", code, "err", headers, io.BytesIO(body) if body else None)


def client(transport, sleeps=None, **kw):
    return GeminiClient(
        "test-key-123", model="m1", post=transport, sleep=(sleeps if sleeps is not None else []).append, **kw
    )


def test_parses_answer_sends_safe_request_and_caches():
    t = Transport(OK)
    c = client(t)
    reply = c.generate("sys", "prompt")
    assert (reply.text, reply.cached, reply.usage) == (
        '{"summary": "x"}',
        False,
        {"prompt_tokens": 120, "output_tokens": 30},
    )
    url, headers, body = t.calls[0]
    assert url.endswith("/models/m1:generateContent") and "test-key-123" not in url  # key goes in a header
    assert headers["x-goog-api-key"] == "test-key-123"
    assert body["generationConfig"]["temperature"] == 0
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    again = c.generate("sys", "prompt")
    assert again.cached and len(t.calls) == 1  # no second request, no quota spent


def test_retries_503_and_rate_limited_429_with_server_delay():
    sleeps = []
    per_minute = http_error(
        429, body=b'{"error": {"details": [{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "3s"}]}}'
    )
    t = Transport(http_error(503), per_minute, OK)
    assert client(t, sleeps).generate("s", "p").text
    assert len(t.calls) == 3 and 2.0 in sleeps and 3.0 in sleeps  # plus the 6 s throttle spacing


def test_quota_exhausted_429_is_not_retried():
    t = Transport(http_error(429, body=b'{"error": {"message": "You exceeded your current quota"}}'))
    with pytest.raises(LlmUnavailable, match="exceeded your current quota"):
        client(t).generate("s", "p")
    assert len(t.calls) == 1  # retrying would only spend more quota


@pytest.mark.parametrize("error,message", [(http_error(400), "HTTP 400"), (http_error(403), "HTTP 403")])
def test_client_errors_are_not_retried_and_hide_the_key(error, message):
    t = Transport(error)
    with pytest.raises(LlmUnavailable, match=message) as e:
        client(t).generate("s", "p")
    assert len(t.calls) == 1 and "test-key-123" not in str(e.value)


def test_gives_up_after_three_attempts():
    t = Transport(http_error(503), http_error(503), http_error(503))
    with pytest.raises(LlmUnavailable, match="HTTP 503"):
        client(t).generate("s", "p")
    assert len(t.calls) == 3


@pytest.mark.parametrize(
    "response,message",
    [
        ({"promptFeedback": {"blockReason": "SAFETY"}}, "blocked: SAFETY"),
        ({"candidates": [{"content": {"parts": []}, "finishReason": "MAX_TOKENS"}]}, "empty answer"),
    ],
)
def test_blocked_or_empty_answers_are_unavailable(response, message):
    with pytest.raises(LlmUnavailable, match=message):
        client(Transport(response)).generate("s", "p")


def test_fallback_model_answers_when_the_primary_fails():
    t = Transport(http_error(429), OK)  # quota spent on the primary: no retry, straight to the fallback
    reply = client(t, fallback_model="m2").generate("sys", "prompt")
    assert reply.model == "m2" and not reply.cached
    assert ["/m1:" in t.calls[0][0], "/m2:" in t.calls[1][0]] == [True, True]
    again = Transport(http_error(429))  # primary tried first; the fallback's answer then comes from its cache
    assert client(again, fallback_model="m2").generate("sys", "prompt").cached and len(again.calls) == 1


def test_both_models_failing_reports_both_reasons():
    t = Transport(http_error(429), http_error(400))
    with pytest.raises(LlmUnavailable, match=r"HTTP 429 from Gemini; fallback m2: HTTP 400 from Gemini"):
        client(t, fallback_model="m2").generate("sys", "prompt")


def test_corrupt_cache_and_usage_files_do_not_break_calls(tmp_path):
    t = Transport(OK)
    c = client(t)
    c.generate("sys", "prompt")
    data = tmp_path / "data"
    for f in [*(data / "llm_cache").glob("*.json"), data / "llm_usage.json"]:
        f.write_text('{"text": "half', encoding="utf-8")  # as if a run was killed mid-write
    t.responses.append(OK)
    reply = c.generate("sys", "prompt")
    assert not reply.cached and len(t.calls) == 2  # unreadable cache is a miss, not a crash
    assert client(Transport()).generate("sys", "prompt").cached  # and the rewrite is complete


def test_daily_limit_counts_attempts():
    c = client(Transport(OK, OK), daily_limit=1)
    c.generate("s", "p1")
    with pytest.raises(LlmUnavailable, match="daily limit"):
        c.generate("s", "p2")


def test_throttle_spaces_requests():
    sleeps, now = [], [100.0]
    c = GeminiClient("k", post=Transport(OK, OK), sleep=sleeps.append, clock=lambda: now[0], rpm=10)
    c.generate("s", "a")
    now[0] += 1.0
    c.generate("s", "b")
    assert sleeps == [pytest.approx(5.0)]  # 6 s interval at 10 requests/minute


def test_from_env_without_key_is_none(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert GeminiClient.from_env() is None
    monkeypatch.setenv("GEMINI_API_KEY", "  ")
    assert GeminiClient.from_env() is None


def test_error_reason_is_passed_on_with_the_key_redacted():
    import io

    body = b'{"error": {"code": 404, "message": "models/m1 is no longer available. key=test-key-123"}}'
    err = urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(body))
    with pytest.raises(LlmUnavailable) as e:
        client(Transport(err)).generate("s", "p")
    assert str(e.value) == "HTTP 404 from Gemini: models/m1 is no longer available. key=<redacted>"
