"""LLM client tests. No network: HTTP is replaced by a scripted fake session."""

import json

import pytest

from securecodeai.llm import client as client_module
from securecodeai.llm.cache import LLMCache
from securecodeai.llm.client import GeminiClient, LLMError, OllamaClient, parse_json_response
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.llm.schemas import DetectResponse, PingResponse, TriageResponse
from securecodeai.llm.settings import LLMSettings, build_client


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        self.text = text or (json.dumps(payload) if payload is not None else "")
        self.reason = "reason"

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.posts = []
        self.gets = []

    def post(self, url, json=None, headers=None, timeout=None):
        self.posts.append({"url": url, "json": json, "headers": headers})
        return self.responses.pop(0)

    def get(self, url, headers=None, params=None, timeout=None):
        self.gets.append({"url": url, "params": params})
        return self.responses.pop(0)


def gemini_reply(text, model_version="gemini-test-001", extra_parts=()):
    return FakeResponse(
        200,
        {
            "candidates": [{"content": {"parts": [*extra_parts, {"text": text}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 20, "thoughtsTokenCount": 5},
            "modelVersion": model_version,
        },
    )


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(client_module.time, "sleep", lambda seconds: None)


# --- parsing ---------------------------------------------------------------


def test_parse_plain_json():
    assert parse_json_response('{"status": "ok"}', PingResponse).status == "ok"


def test_parse_fenced_json_with_preamble():
    text = 'Sure! Here you go:\n```json\n{"status": "ok"}\n```'
    assert parse_json_response(text, PingResponse).status == "ok"


@pytest.mark.parametrize("text", ["no json here", '{"status": ', '{"other": 1}'])
def test_parse_rejects_bad_output(text):
    with pytest.raises(ValueError):
        parse_json_response(text, PingResponse)


def test_schema_normalises_sloppy_values():
    text = json.dumps(
        {
            "findings": [
                {
                    "file": "a.py",
                    "line": "7",
                    "cwe": 89,
                    "title": "t",
                    "severity": "CRITICAL",
                    "confidence": 85,
                    "explanation": "e",
                }
            ]
        }
    )
    finding = parse_json_response(text, DetectResponse).findings[0]
    assert (finding.line, finding.cwe, finding.severity, finding.confidence) == (7, "89", "critical", 0.85)
    verdict = parse_json_response(
        '{"verdicts": [{"id": 1, "verdict": "False Positive", "confidence": 0.8, "reason": "r"}]}', TriageResponse
    ).verdicts[0]
    assert (verdict.id, verdict.verdict) == ("1", "false_positive")


# --- Gemini ----------------------------------------------------------------


def test_gemini_request_format():
    session = FakeSession([gemini_reply('{"status": "ok"}')])
    client = GeminiClient(api_key="secret-key", model="gemini-test", session=session)
    assert client.complete_json("SYSTEM", "USER", PingResponse).status == "ok"

    sent = session.posts[0]
    assert sent["url"].endswith("/models/gemini-test:generateContent")
    assert sent["headers"]["x-goog-api-key"] == "secret-key"
    assert "secret-key" not in sent["url"]  # key never in the URL
    body = sent["json"]
    assert body["systemInstruction"]["parts"][0]["text"] == "SYSTEM"
    assert body["contents"][0]["parts"][0]["text"] == "USER"
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["responseSchema"]["type"] == "OBJECT"
    assert "temperature" not in body["generationConfig"]  # model default unless configured


def test_gemini_records_usage_and_skips_thought_parts():
    session = FakeSession([gemini_reply('{"status": "ok"}', extra_parts=[{"text": "thinking...", "thought": True}])])
    client = GeminiClient(api_key="k", model="m", session=session)
    client.complete_json("s", "u", PingResponse)
    usage = client.usage
    assert (usage.requests, usage.prompt_tokens, usage.output_tokens) == (1, 100, 25)
    assert usage.model_version == "gemini-test-001"


def test_gemini_retries_rate_limits():
    rate_limited = FakeResponse(429, {"error": {"message": "slow down", "details": [{"retryDelay": "2s"}]}})
    session = FakeSession([rate_limited, rate_limited, gemini_reply('{"status": "ok"}')])
    client = GeminiClient(api_key="k", model="m", session=session)
    assert client.complete_json("s", "u", PingResponse).status == "ok"
    assert len(session.posts) == 3


def test_gemini_gives_up_after_max_retries():
    responses = [FakeResponse(429, {"error": {"message": "quota"}}) for _ in range(3)]
    client = GeminiClient(api_key="k", model="m", session=FakeSession(responses), max_retries=2)
    with pytest.raises(LLMError, match="rate limit or free-tier quota"):
        client.complete_json("s", "u", PingResponse)
    assert client.usage.failures == 1


def test_gemini_falls_back_when_schema_rejected():
    bad_schema = FakeResponse(400, {"error": {"message": "Invalid value at 'generation_config.response_schema'"}})
    session = FakeSession([bad_schema, gemini_reply('{"status": "ok"}')])
    client = GeminiClient(api_key="k", model="m", session=session)
    assert client.complete_json("s", "u", PingResponse).status == "ok"
    assert "responseSchema" in session.posts[0]["json"]["generationConfig"]
    assert "responseSchema" not in session.posts[1]["json"]["generationConfig"]


def test_gemini_bad_key_message():
    response = FakeResponse(400, {"error": {"message": "API key not valid. Please pass a valid API key."}})
    client = GeminiClient(api_key="k", model="m", session=FakeSession([response]))
    with pytest.raises(LLMError, match="rejected the API key"):
        client.complete_json("s", "u", PingResponse)


def test_gemini_unknown_model_message():
    response = FakeResponse(404, {"error": {"message": "models/nope is not found"}})
    client = GeminiClient(api_key="k", model="nope", session=FakeSession([response]))
    with pytest.raises(LLMError, match="llm check"):
        client.complete_json("s", "u", PingResponse)


def test_gemini_blocked_answer():
    blocked = FakeResponse(200, {"candidates": [], "promptFeedback": {"blockReason": "SAFETY"}})
    client = GeminiClient(api_key="k", model="m", session=FakeSession([blocked]))
    with pytest.raises(LLMError, match="SAFETY"):
        client.complete_json("s", "u", PingResponse)


def test_gemini_list_models_filters_and_pages():
    page1 = FakeResponse(
        200,
        {
            "models": [
                {"name": "models/gemini-a-flash", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/embedding-x", "supportedGenerationMethods": ["embedContent"]},
            ],
            "nextPageToken": "p2",
        },
    )
    pro = {"name": "models/gemini-b-pro", "supportedGenerationMethods": ["generateContent"]}
    page2 = FakeResponse(200, {"models": [pro]})
    session = FakeSession([page1, page2])
    assert GeminiClient(api_key="k", model="m", session=session).list_models() == ["gemini-a-flash", "gemini-b-pro"]
    assert session.gets[1]["params"]["pageToken"] == "p2"


# --- shared behaviour: repair, cache ----------------------------------------


def test_repairs_invalid_json_once():
    session = FakeSession([gemini_reply("not json at all"), gemini_reply('{"status": "ok"}')])
    client = GeminiClient(api_key="k", model="m", session=session)
    assert client.complete_json("s", "u", PingResponse).status == "ok"
    assert "could not be used" in session.posts[1]["json"]["contents"][0]["parts"][0]["text"]


def test_fails_after_second_bad_reply():
    client = FakeLLMClient({"PingResponse": "still not json"})
    with pytest.raises(LLMError, match="unusable output twice"):
        client.complete_json("s", "u", PingResponse)


def test_cache_reuses_answers(tmp_path):
    cache = LLMCache(tmp_path)
    first = FakeLLMClient({"PingResponse": {"status": "ok"}}, cache=cache)
    first.complete_json("s", "u", PingResponse)
    second = FakeLLMClient({"PingResponse": {"status": "different"}}, cache=cache)
    assert second.complete_json("s", "u", PingResponse).status == "ok"  # came from disk
    assert (second.usage.requests, second.usage.cache_hits) == (0, 1)
    assert second.complete_json("s", "other prompt", PingResponse).status == "different"


def test_cache_key_depends_on_model(tmp_path):
    cache = LLMCache(tmp_path)
    FakeLLMClient({"PingResponse": {"status": "a"}}, model="m1", cache=cache).complete_json("s", "u", PingResponse)
    other = FakeLLMClient({"PingResponse": {"status": "b"}}, model="m2", cache=cache)
    assert other.complete_json("s", "u", PingResponse).status == "b"


# --- Ollama and settings ----------------------------------------------------


def test_ollama_request_format():
    reply = FakeResponse(200, {"message": {"content": '{"status": "ok"}'}, "prompt_eval_count": 10, "eval_count": 3})
    session = FakeSession([reply])
    client = OllamaClient(model="qwen", session=session)
    assert client.complete_json("s", "u", PingResponse).status == "ok"
    body = session.posts[0]["json"]
    assert session.posts[0]["url"].endswith("/api/chat")
    assert body["stream"] is False and body["format"]["type"] == "object"
    assert [m["role"] for m in body["messages"]] == ["system", "user"]


def test_settings_from_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no .env file here
    for name in ["SCAI_LLM_PROVIDER", "SCAI_LLM_MODEL", "GEMINI_API_KEY", "GOOGLE_API_KEY", "SCAI_LLM_TEMPERATURE"]:
        monkeypatch.delenv(name, raising=False)
    settings = LLMSettings.from_env()
    assert settings.provider == "gemini" and settings.resolved_model == "auto"
    client, reason = build_client(settings)
    assert client is None and "GEMINI_API_KEY" in reason

    monkeypatch.setenv("GEMINI_API_KEY", "abc")
    monkeypatch.setenv("SCAI_LLM_MODEL", "gemini-pinned")
    monkeypatch.setenv("SCAI_LLM_TEMPERATURE", "0")
    client, reason = build_client(LLMSettings.from_env())
    assert isinstance(client, GeminiClient) and reason is None
    assert (client.model, client.temperature) == ("gemini-pinned", 0.0)


def test_settings_read_dotenv_file(monkeypatch, tmp_path):
    for name in ["GEMINI_API_KEY", "GOOGLE_API_KEY", "SCAI_LLM_MODEL"]:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".env").write_text("GEMINI_API_KEY=from-dotenv\n")
    monkeypatch.chdir(tmp_path)
    assert LLMSettings.from_env().api_key == "from-dotenv"
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)  # don't leak into other tests


def test_unknown_provider():
    client, reason = build_client(LLMSettings(provider="other"))
    assert client is None and "unknown" in reason


# --- Phase 2.1: smarter retries and clearer errors ---------------------------


def test_used_up_quota_fails_fast():
    quota = FakeResponse(429, {"error": {"message": "You exceeded your current quota, please check your plan."}})
    session = FakeSession([quota, gemini_reply('{"status": "ok"}')])
    client = GeminiClient(api_key="k", model="m", session=session)
    with pytest.raises(LLMError, match="little or no free quota"):
        client.complete_json("s", "u", PingResponse)
    assert len(session.posts) == 1  # no pointless retries


def test_long_retry_hint_gives_up():
    later = FakeResponse(429, {"error": {"message": "Quota exceeded", "details": [{"retryDelay": "3600s"}]}})
    session = FakeSession([later, gemini_reply('{"status": "ok"}')])
    with pytest.raises(LLMError):
        GeminiClient(api_key="k", model="m", session=session).complete_json("s", "u", PingResponse)
    assert len(session.posts) == 1


def test_retry_wait_is_capped(monkeypatch):
    waits = []
    monkeypatch.setattr(client_module.time, "sleep", waits.append)
    busy = [FakeResponse(503, {"error": {"message": "high demand"}}) for _ in range(5)]
    client = GeminiClient(api_key="k", model="m", session=FakeSession(busy), max_retries=4, max_wait=10)
    with pytest.raises(LLMError, match="overloaded"):
        client.complete_json("s", "u", PingResponse)
    assert sum(waits) <= 10


def test_unavailable_model_shows_googles_reason():
    gone = FakeResponse(404, {"error": {"message": "This model is no longer available to new users."}})
    client = GeminiClient(api_key="k", model="old-model", session=FakeSession([gone]))
    with pytest.raises(LLMError, match="no longer available to new users"):
        client.complete_json("s", "u", PingResponse)


def test_pacing_lets_a_few_requests_through_then_waits(monkeypatch):
    """A rolling minute: 12 requests a minute may go out together; the 13th waits."""
    waits = []
    monkeypatch.setattr(client_module.time, "sleep", waits.append)
    replies = [gemini_reply('{"status": "ok"}') for _ in range(13)]
    client = GeminiClient(api_key="k", model="m", session=FakeSession(replies))
    client.min_interval = 60 / 12
    for i in range(13):
        client.complete_json("s", f"u{i}", PingResponse)
    assert len(waits) == 1 and 55 < waits[0] <= 60
