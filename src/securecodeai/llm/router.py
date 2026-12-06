"""Use the best free Gemini model that still has quota, instead of one fixed model.

Set ``SCAI_LLM_MODEL=auto`` (the default when it is unset). Then:

1. **Find the candidates.** Ask Gemini which models your key can use (one listing call,
   which costs no quota), keep the general text models, and rank them. The default,
   ``SCAI_LLM_AUTO=fast``, puts the quick ``flash-lite`` models first (a scan's AI step takes
   seconds), then ``flash``, then ``pro``, newest first within each. ``SCAI_LLM_AUTO=best``
   puts the most capable first instead (newer and bigger first; slower: "thinking" models
   can take half a minute per request). Stable beats preview either way.
   ``SCAI_LLM_MODELS=a,b,c`` replaces the ranking with your own list.
2. **Use the best one that is available.** Each request goes to the highest-ranked
   model that hasn't run out.
3. **Fall through when one runs out.** A used-up daily quota (or a model with no free
   quota at all) marks that model unavailable until quotas reset at midnight Pacific
   time; a per-minute limit or an overloaded model rests it for a couple of minutes.
   The request is then sent to the next model. What happened is remembered in
   ``.scai_cache/model_status.json``, so the next run skips models that are out today.

Each model is paced to its own free-tier speed (``SCAI_LLM_RPM`` overrides all of them).

Experiments need one fixed model, so benchmark commands never switch: they use
``EXPERIMENT_MODEL`` (the model every benchmark result was produced with) unless you
pass ``--llm-model``. See ``settings.bench_settings``.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel

from securecodeai.llm.client import GenerationResult, LLMClient, LLMError

T = TypeVar("T", bound=BaseModel)

AUTO = "auto"

# Used when the model list can't be fetched (offline, or the listing call failed).
# Names that don't exist for your key are skipped automatically (404).
FALLBACK_ORDER = (
    "gemini-3.5-flash-lite",
    "gemini-flash-lite-latest",
    "gemini-3.6-flash",
    "gemini-3.5-flash",
    "gemini-flash-latest",
)
FALLBACK_ORDER_BEST = (
    "gemini-3.6-flash",
    "gemini-3.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-flash-latest",
    "gemini-flash-lite-latest",
)
PREFERENCES = ("fast", "best")
MAX_CANDIDATES = 8

# Specialised models that can't do our job (images, speech, embeddings, ...).
_SKIP = (
    "image", "tts", "audio", "live", "embedding", "robotics", "transcribe", "omni", "veo",
    "imagen", "computer-use", "learnlm", "aqa", "gemma", "nano", "native", "-latest",
)  # fmt: skip
_NAME = re.compile(r"^gemini-(\d+)(?:\.(\d+))?-(pro|flash-lite|flash)(?:-(.*))?$")
_TIER_BONUS = {"pro": 3, "flash": 0, "flash-lite": -3}
_TIER_SPEED = {"flash-lite": 0, "flash": 1, "pro": 2}  # lower = quicker answers
# Requests per minute we pace each kind of model to (a little under the free-tier limits
# we have seen: flash-lite 15, flash 5).
_TIER_RPM = {"pro": 2, "flash": 4, "flash-lite": 12}
DEFAULT_RPM = 4

REST_MINUTE = timedelta(seconds=90)  # after a per-minute limit
REST_BUSY = timedelta(minutes=2)  # after "overloaded" / server errors
REST_MISSING = timedelta(days=1)  # model not offered to this key


def parse_model(name: str) -> tuple[int, int, str, str] | None:
    """(major, minor, tier, suffix) for names like gemini-3.6-flash-preview, else None."""
    match = _NAME.match(name)
    if not match:
        return None
    major, minor, tier, suffix = match.groups()
    return int(major), int(minor or 0), tier, suffix or ""


def model_tier(name: str) -> str | None:
    parsed = parse_model(name)
    return parsed[2] if parsed else None


def default_rpm(name: str) -> int:
    tier = model_tier(name)
    return _TIER_RPM.get(tier, DEFAULT_RPM) if tier else DEFAULT_RPM


def rank_models(names: list[str], prefer: str = "fast") -> list[str]:
    """Keeps general Gemini text models only, one name per version and tier (the plain name
    beats dated snapshots; stable beats preview beats experimental), and orders them:
    "fast" = quickest kind first (flash-lite, flash, pro), newest first within each;
    "best" = most capable first (newer and bigger first)."""
    best: dict[tuple[int, int, str], tuple[int, str]] = {}
    for raw in names:
        name = raw.removeprefix("models/")
        if any(s in name for s in _SKIP):
            continue
        parsed = parse_model(name)
        if parsed is None:
            continue
        major, minor, tier, suffix = parsed
        if not suffix:
            stability = 3
        elif re.fullmatch(r"\d{3}", suffix):
            stability = 2  # a dated snapshot of a stable model, e.g. -001
        elif "preview" in suffix:
            stability = 1
        else:
            stability = 0  # experimental and other variants
        key = (major, minor, tier)
        if key not in best or stability > best[key][0]:
            best[key] = (stability, name)

    def score(item: tuple[tuple[int, int, str], tuple[int, str]]) -> tuple[int, ...]:
        (major, minor, tier), (stability, _) = item
        if prefer == "best":
            return (major * 10 + minor + _TIER_BONUS[tier], stability)
        return (-_TIER_SPEED[tier], stability, major * 10 + minor)

    ordered = sorted(best.items(), key=score, reverse=True)
    return [name for _, (_, name) in ordered][:MAX_CANDIDATES]


def _pacific() -> timezone:
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo("America/Los_Angeles")  # type: ignore[return-value]
    except Exception:  # noqa: BLE001 - no time-zone database: PST is close enough
        return timezone(timedelta(hours=-8))


def next_quota_reset(now: datetime | None = None) -> datetime:
    """Gemini's daily quotas reset at midnight Pacific time (1:30 PM in India)."""
    now = now or datetime.now(timezone.utc)
    local = now.astimezone(_pacific())
    midnight = (local + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight.astimezone(timezone.utc)


def classify(error: LLMError) -> tuple[str, str] | None:
    """Why a model failed, if trying another model could help: (kind, short reason)."""
    text = str(error)
    lower = text.lower()
    if "(429" in text:
        if "no free quota" in lower:
            return "daily", "no free quota for this model"
        if "daily quota" in lower or "perday" in lower or "per day" in lower:
            return "daily", "today's free quota is used up"
        return "minute", "requests-per-minute limit reached"
    if "(404)" in text or "is not available" in lower:
        return "missing", "not offered to this API key"
    # 403 (key restricted, API not enabled) and a rejected key are about the key, not the
    # model: every model would fail the same way, so they are reported, not routed around.
    if "(503)" in text or "(500)" in text or "(502)" in text or "(504)" in text or "overloaded" in lower:
        return "busy", "overloaded right now"
    return None


class ModelBook:
    """Which models are resting, and until when. Saved to a small JSON file (or kept in
    memory when `path` is None) so later runs skip models that are out for the day."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}
        if path is not None and path.exists():
            try:
                self._entries = json.loads(path.read_text(encoding="utf-8")).get("models", {})
            except (OSError, ValueError):
                self._entries = {}

    def _save(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps({"models": self._entries}, indent=2), encoding="utf-8")
        except OSError:
            pass  # the status file is a convenience, never a reason to fail

    def resting_until(self, model: str, now: datetime | None = None) -> datetime | None:
        entry = self._entries.get(model)
        if not entry:
            return None
        until = datetime.fromisoformat(entry["until"])
        return until if until > (now or datetime.now(timezone.utc)) else None

    def reason(self, model: str) -> str | None:
        entry = self._entries.get(model)
        return entry.get("reason") if entry else None

    def available(self, model: str, now: datetime | None = None) -> bool:
        return self.resting_until(model, now) is None

    def rest(self, model: str, until: datetime, reason: str) -> None:
        with self._lock:
            self._entries[model] = {"until": until.isoformat(), "reason": reason}
            self._save()

    def clear(self, model: str) -> None:
        with self._lock:
            if self._entries.pop(model, None) is not None:
                self._save()


class AutoClient(LLMClient):
    """Sends each request to the best model that still has quota (see the module docstring).

    `factory(model)` builds the real client for one model (the cache, key and temperature
    are the factory's business). `usage` adds up every model's usage; `usage.models`
    says how many requests each model answered."""

    def __init__(
        self,
        factory: Callable[[str], LLMClient],
        provider: str = "gemini",
        candidates: list[str] | None = None,
        discover: Callable[[], list[str]] | None = None,
        book: ModelBook | None = None,
        rpm_override: int | None = None,
        clock: Callable[[], datetime] | None = None,
        prefer: str = "fast",
    ) -> None:
        super().__init__(AUTO)
        self.provider = provider  # type: ignore[misc]
        self.usage.provider = provider
        self._factory = factory
        self._explicit = list(candidates) if candidates else None
        self._discover = discover
        self._candidates: list[str] | None = None
        self.discovery_note: str | None = None
        self._clients: dict[str, LLMClient] = {}
        self.book = book or ModelBook(None)
        self.rpm_override = rpm_override
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.prefer = prefer if prefer in PREFERENCES else "fast"
        self.current: str | None = None
        self.switches: list[dict] = []

    # --- which models -------------------------------------------------------------------

    def candidates(self) -> list[str]:
        if self._candidates is None:
            if self._explicit:
                self._candidates = self._explicit
                self.discovery_note = "your list (SCAI_LLM_MODELS)"
            else:
                found: list[str] = []
                if self._discover is not None:
                    try:
                        found = rank_models(self._discover(), self.prefer)
                    except (LLMError, NotImplementedError, OSError, ValueError) as exc:
                        self.discovery_note = f"couldn't list models ({str(exc)[:80]}); using the built-in order"
                order = "fastest first" if self.prefer == "fast" else "most capable first"
                if found:
                    self._candidates = found
                    self.discovery_note = self.discovery_note or f"models your key can use, {order}"
                else:
                    self._candidates = list(FALLBACK_ORDER if self.prefer == "fast" else FALLBACK_ORDER_BEST)
                    self.discovery_note = self.discovery_note or "built-in order"
        return self._candidates

    def rpm_for(self, model: str) -> int:
        return self.rpm_override if self.rpm_override is not None else default_rpm(model)

    def client_for(self, model: str) -> LLMClient:
        with self._lock:
            client = self._clients.get(model)
            if client is None:
                client = self._factory(model)
                rpm = self.rpm_for(model)
                client.min_interval = 60.0 / rpm if rpm and rpm > 0 else 0.0
                self._clients[model] = client
            return client

    def first_available(self) -> str | None:
        now = self.clock()
        return next((m for m in self.candidates() if self.book.available(m, now)), None)

    def status(self) -> list[dict]:
        """Every candidate, in the order auto tries them, with whether it can be used now (for `llm check`
        and the demo page)."""
        now = self.clock()
        rows = []
        for rank, model in enumerate(self.candidates(), start=1):
            until = self.book.resting_until(model, now)
            client = self._clients.get(model)
            rows.append(
                {
                    "rank": rank,
                    "model": model,
                    "tier": model_tier(model),
                    "rpm": self.rpm_for(model),
                    "available": until is None,
                    "resting_until": until.isoformat() if until else None,
                    "reason": self.book.reason(model) if until else None,
                    "requests": client.usage.requests if client else 0,
                    "in_use": model == self.current,
                }
            )
        return rows

    @property
    def label(self) -> str:  # type: ignore[override]
        return f"{self.provider}:auto" + (f" ({self.current})" if self.current else "")

    def list_models(self) -> list[str]:
        if self._discover is None:
            raise NotImplementedError
        return self._discover()

    # --- requests -----------------------------------------------------------------------

    def _generate(self, system: str, user: str, response_model: type[BaseModel] | None) -> GenerationResult:
        raise NotImplementedError  # pragma: no cover - requests are delegated in _route

    def complete_json(self, system: str, user: str, response_model: type[T]) -> T:
        return self._route(lambda client: client.complete_json(system, user, response_model))

    def complete_text(self, system: str, user: str, cache_tag: str = "text") -> GenerationResult:
        return self._route(lambda client: client.complete_text(system, user, cache_tag))

    def _route(self, call: Callable[[LLMClient], T]) -> T:
        tried: list[tuple[str, str]] = []
        for model in self.candidates():
            now = self.clock()
            if not self.book.available(model, now):
                continue
            client = self.client_for(model)
            try:
                result = call(client)
            except LLMError as exc:
                why = classify(exc)
                if why is None:
                    self._sync()
                    raise
                kind, reason = why
                until = {
                    "daily": next_quota_reset(now),
                    "minute": now + REST_MINUTE,
                    "busy": now + REST_BUSY,
                    "missing": now + REST_MISSING,
                }[kind]
                self.book.rest(model, until, reason)
                tried.append((model, reason))
                self.switches.append({"model": model, "reason": reason, "at": now.isoformat()})
                if self.current == model:
                    self.current = None
                continue
            self.current = model
            self._sync()
            return result
        self._sync()
        resets = next_quota_reset(self.clock()).astimezone()
        detail = "; ".join(f"{m}: {r}" for m, r in tried) if tried else "every model is resting"
        quota = not tried or any("quota" in r or "limit" in r for _, r in tried)
        raise LLMError(
            f"no free Gemini model is available right now{' (429)' if quota else ''}: {detail}. "
            + (f"Daily quotas reset at {resets:%H:%M} your time (midnight Pacific)." if quota else "")
        )

    def _sync(self) -> None:
        """Add the per-model counters up into `self.usage` (kept as the same object:
        callers such as the AI reviewer add to `usage.dropped_findings` directly)."""
        with self._lock:
            clients = list(self._clients.items())
        usage = self.usage
        usage.requests = sum(c.usage.requests for _, c in clients)
        usage.cache_hits = sum(c.usage.cache_hits for _, c in clients)
        usage.prompt_tokens = sum(c.usage.prompt_tokens for _, c in clients)
        usage.output_tokens = sum(c.usage.output_tokens for _, c in clients)
        usage.failures = sum(c.usage.failures for _, c in clients)
        usage.models = {m: c.usage.requests for m, c in clients if c.usage.requests or c.usage.cache_hits}
        if self.current and self.current in self._clients:
            usage.model_version = self._clients[self.current].usage.model_version or self.current
