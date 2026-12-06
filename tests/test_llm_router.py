"""SCAI_LLM_MODEL=auto: a free model that still has quota answers each request."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from securecodeai.llm.client import LLMError
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.llm.router import (
    FALLBACK_ORDER,
    AutoClient,
    ModelBook,
    classify,
    default_rpm,
    next_quota_reset,
    rank_models,
)
from securecodeai.llm.schemas import PingResponse
from securecodeai.llm.settings import EXPERIMENT_MODEL, LLMSettings, bench_settings, build_client

NOW = datetime(2026, 12, 7, 6, 0, tzinfo=timezone.utc)  # 11:30 IST, before the 13:30 IST reset
PONG = {"status": "ok"}
DAILY = LLMError("Gemini rate limit or free-tier quota reached (429, daily quota): you exceeded your quota")
NO_FREE = LLMError("Gemini rate limit or free-tier quota reached (429, no free quota): limit: 0")
MISSING = LLMError("Gemini model 'gemini-9-pro' is not available (404): not found")


def auto(behaviour: dict[str, object], order: list[str], book: ModelBook | None = None) -> AutoClient:
    """An AutoClient over fake models: behaviour maps a model to its answer or an LLMError."""
    made: dict[str, FakeLLMClient] = {}

    def factory(model: str) -> FakeLLMClient:
        made[model] = FakeLLMClient({"PingResponse": behaviour.get(model, PONG), "TEXT": "code"}, model=model)
        return made[model]

    client = AutoClient(factory, provider="gemini", candidates=order, book=book, clock=lambda: NOW)
    client.made = made  # type: ignore[attr-defined]
    return client


def ask(client: AutoClient) -> PingResponse:
    return client.complete_json("system", "user", PingResponse)


def test_models_are_ranked_most_capable_first_with_best():
    names = [
        "models/gemini-3.5-flash-lite",
        "gemini-3.6-flash",
        "gemini-3.6-flash-preview-09-2026",
        "gemini-3.5-flash",
        "gemini-3.6-pro-preview",
        "gemini-2.5-flash-001",
        "gemini-3.6-flash-image",
        "gemini-3.6-flash-tts",
        "gemini-flash-latest",
        "gemma-3-27b-it",
        "text-embedding-005",
    ]
    assert rank_models(names, "best") == [
        "gemini-3.6-pro-preview",
        "gemini-3.6-flash",
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "gemini-2.5-flash-001",
    ]


def test_by_default_the_quickest_models_come_first():
    names = ["gemini-3.6-pro-preview", "gemini-3.6-flash", "gemini-3.5-flash-lite", "gemini-3.6-flash-lite-preview"]
    assert rank_models(names) == [
        "gemini-3.5-flash-lite",
        "gemini-3.6-flash-lite-preview",
        "gemini-3.6-flash",
        "gemini-3.6-pro-preview",
    ]


def test_each_kind_of_model_is_paced_to_its_free_tier_speed():
    assert default_rpm("gemini-3.5-flash-lite") == 12
    assert default_rpm("gemini-3.6-flash") == 4
    assert default_rpm("gemini-3.6-pro") == 2
    assert default_rpm("something-else") == 4


def test_quota_resets_at_midnight_pacific():
    reset = next_quota_reset(NOW)
    assert reset > NOW
    assert reset - NOW <= timedelta(hours=24)
    assert reset.astimezone(timezone(timedelta(hours=5, minutes=30))).strftime("%H:%M") == "13:30"


def test_errors_that_another_model_could_solve_are_recognised():
    assert classify(DAILY) == ("daily", "today's free quota is used up")
    assert classify(NO_FREE)[0] == "daily"
    assert classify(LLMError("Gemini rate limit or free-tier quota reached (429): slow down"))[0] == "minute"
    assert classify(MISSING)[0] == "missing"
    assert classify(LLMError("Gemini is overloaded right now (503): try later"))[0] == "busy"
    assert classify(LLMError("could not reach Gemini: ConnectionError")) is None
    assert classify(LLMError("Gemini refused the request (403): API not enabled")) is None
    assert classify(LLMError("Gemini rejected the API key. Check GEMINI_API_KEY")) is None
    assert classify(LLMError("returned unusable output twice")) is None


def test_the_best_model_answers_while_it_has_quota():
    client = auto({}, ["gemini-3.6-flash", "gemini-3.5-flash-lite"])
    assert ask(client).status == "ok"
    assert client.current == "gemini-3.6-flash"
    assert client.usage.models == {"gemini-3.6-flash": 1}
    assert client.label == "gemini:auto (gemini-3.6-flash)"


def test_a_used_up_model_hands_over_to_the_next_and_is_skipped_until_the_reset(tmp_path):
    book = ModelBook(tmp_path / "model_status.json")
    client = auto({"gemini-3.6-flash": DAILY}, ["gemini-3.6-flash", "gemini-3.5-flash-lite"], book)
    assert ask(client).status == "ok"
    assert client.current == "gemini-3.5-flash-lite"
    assert client.switches[0]["model"] == "gemini-3.6-flash"

    # A second request goes straight to the next model: the used-up one isn't asked again.
    ask(client)
    assert len(client.made["gemini-3.6-flash"].calls) == 1  # type: ignore[attr-defined]
    assert client.usage.models == {"gemini-3.5-flash-lite": 2}

    # The next run remembers it from the status file...
    later = AutoClient(lambda m: FakeLLMClient({"PingResponse": PONG}, model=m), candidates=client.candidates(),
                       book=ModelBook(tmp_path / "model_status.json"), clock=lambda: NOW)  # fmt: skip
    assert later.first_available() == "gemini-3.5-flash-lite"
    # ...until the daily reset has passed.
    later.clock = lambda: next_quota_reset(NOW) + timedelta(minutes=1)
    assert later.first_available() == "gemini-3.6-flash"


def test_models_without_free_quota_or_not_offered_are_skipped():
    client = auto(
        {"gemini-3.6-pro": NO_FREE, "gemini-9-pro": MISSING}, ["gemini-3.6-pro", "gemini-9-pro", "gemini-3.6-flash"]
    )
    ask(client)
    assert client.current == "gemini-3.6-flash"
    states = {row["model"]: row for row in client.status()}
    assert not states["gemini-3.6-pro"]["available"]
    assert states["gemini-9-pro"]["reason"] == "not offered to this API key"
    assert states["gemini-3.6-flash"]["in_use"]


def test_problems_another_model_cannot_fix_are_reported_straight_away():
    client = auto({"gemini-3.6-flash": LLMError("could not reach Gemini: ConnectionError")},
                  ["gemini-3.6-flash", "gemini-3.5-flash-lite"])  # fmt: skip
    with pytest.raises(LLMError, match="could not reach"):
        ask(client)
    assert "gemini-3.5-flash-lite" not in client.made  # type: ignore[attr-defined]


def test_when_every_model_is_out_the_error_says_when_quotas_come_back():
    client = auto({"a": DAILY, "b": DAILY}, ["a", "b"])
    with pytest.raises(LLMError, match="no free Gemini model is available.*reset"):
        ask(client)


def test_usage_adds_up_across_models_and_keeps_counts_added_by_callers():
    client = auto({"gemini-3.6-flash": DAILY}, ["gemini-3.6-flash", "gemini-3.5-flash-lite"])
    client.usage.dropped_findings += 2  # the AI reviewer does this
    ask(client)
    client.complete_text("system", "user")
    assert client.usage.requests == 2
    assert client.usage.failures == 1
    assert client.usage.dropped_findings == 2


def test_without_a_model_list_the_built_in_order_is_used():
    client = AutoClient(
        lambda m: FakeLLMClient({}, model=m), discover=lambda: (_ for _ in ()).throw(OSError("offline"))
    )
    assert client.candidates() == list(FALLBACK_ORDER)
    assert "built-in order" in (client.discovery_note or "")


def test_auto_is_the_default_and_benchmarks_keep_the_experiment_model(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SCAI_LLM_MODEL", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("SCAI_LLM_MODELS", "gemini-3.6-flash, gemini-3.5-flash-lite")
    settings = LLMSettings.from_env()
    assert settings.is_auto
    client, reason = build_client(settings)
    assert reason is None and isinstance(client, AutoClient)
    assert client.candidates() == ["gemini-3.6-flash", "gemini-3.5-flash-lite"]

    pinned, note = bench_settings()
    assert pinned.resolved_model == EXPERIMENT_MODEL and note
    chosen, note = bench_settings(model="gemini-3.6-flash")
    assert chosen.resolved_model == "gemini-3.6-flash" and note is None


def test_auto_preference_comes_from_the_environment(monkeypatch):
    from securecodeai.llm.settings import LLMSettings

    for value, expected in (("best", "best"), ("BEST", "best"), ("fast", "fast"), ("quick", "fast"), ("", "fast")):
        monkeypatch.setenv("SCAI_LLM_AUTO", value)
        assert LLMSettings.from_env().prefer == expected
