"""Provider clients that turn (instructions, prompt) into a validated pydantic object.

Every client shares `LLMClient.complete_json()` (and `complete_text()` for
plain answers, such as code written for the benchmark):

  1. look in the cache; if this exact request was answered before, reuse it
  2. otherwise call the provider (`_generate`), asking for JSON in a fixed shape
  3. parse and validate the JSON; if it's broken, ask the model once to repair it
  4. store the answer in the cache and update usage counters

Providers only implement `_generate()` (one HTTP call) and `list_models()`.
We call the REST APIs directly with `requests` rather than vendor SDKs, so
exactly what is sent and received is visible in this file.
"""

from __future__ import annotations

import json
import re
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from typing import ClassVar, TypeVar

import requests
from pydantic import BaseModel, ValidationError

from securecodeai import __version__
from securecodeai.llm.cache import LLMCache
from securecodeai.models import LLMUsage

T = TypeVar("T", bound=BaseModel)

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
MAX_SINGLE_WAIT = 60.0  # if the server asks us to wait longer than this, give up instead


class LLMError(RuntimeError):
    """The LLM could not produce a usable answer (network, quota, bad key, bad output)."""


def is_transient_error(text: str | None) -> bool:
    """True when the AI was briefly unavailable (no connection, overloaded, server error):
    trying again in a minute usually works, and it says nothing about the request itself."""
    text = text or ""
    return "could not reach Gemini" in text or bool(re.search(r"\(50[0234]\)|Gemini error 50[0234]\b", text))


def is_quota_error(error: BaseException) -> bool:
    """True for a 429 (per-minute or daily quota): retrying straight away won't help."""
    return "(429)" in str(error)


@dataclass
class GenerationResult:
    text: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    model_version: str | None = None
    cached: bool = False


def parse_json_response(text: str, response_model: type[T]) -> T:
    """Extract and validate JSON from a model reply.

    Handles replies wrapped in ```json fences or preceded by a sentence.
    Raises ValueError with a short reason if it can't be made to fit.
    """
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1).strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object found in the reply")
    try:
        data = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON ({exc.msg} at position {exc.pos})") from None
    try:
        return response_model.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(p) for p in first.get("loc", ()))
        raise ValueError(f"JSON does not match the expected shape: {location}: {first.get('msg')}") from None


class LLMClient(ABC):
    provider: ClassVar[str] = "base"

    def __init__(self, model: str, cache: LLMCache | None = None, temperature: float | None = None) -> None:
        self.model = model
        self.cache = cache
        self.temperature = temperature
        self.usage = LLMUsage(provider=self.provider, model=model)
        self._lock = threading.Lock()
        # Stay under a requests-per-minute limit (cache hits don't count): 60 / min_interval
        # requests may go out in any rolling minute, so a scan's two requests (review, then
        # triage) don't wait for each other; only sustained use is slowed down.
        # Set by build_client from SCAI_LLM_RPM.
        self.min_interval = 0.0
        self._recent: deque[float] = deque()

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model}"

    @abstractmethod
    def _generate(self, system: str, user: str, response_model: type[BaseModel] | None) -> GenerationResult:
        """Make one request to the provider and return the raw text reply.
        `response_model` None means a plain-text answer (no JSON mode)."""

    def list_models(self) -> list[str]:
        raise NotImplementedError

    def complete_json(self, system: str, user: str, response_model: type[T]) -> T:
        key = LLMCache.make_key(self.provider, self.model, self.temperature, response_model.__name__, system, user)
        if self.cache is not None:
            cached = self.cache.get(key)
            if cached is not None:
                try:
                    result = parse_json_response(cached, response_model)
                except ValueError:
                    pass  # unreadable cache entry: fall through and ask again
                else:
                    with self._lock:
                        self.usage.cache_hits += 1
                    return result

        reply = self._call(system, user, response_model)
        try:
            result = parse_json_response(reply.text, response_model)
        except ValueError as first_error:
            # One repair attempt: show the model what went wrong.
            repair = (
                f"{user}\n\nYour previous reply could not be used: {first_error}. "
                "Reply again with ONLY a JSON object that matches the required schema."
            )
            reply = self._call(system, repair, response_model)
            try:
                result = parse_json_response(reply.text, response_model)
            except ValueError as second_error:
                with self._lock:
                    self.usage.failures += 1
                raise LLMError(f"{self.label} returned unusable output twice: {second_error}") from None

        if self.cache is not None:
            meta = {"provider": self.provider, "model": self.model, "kind": response_model.__name__}
            self.cache.set(key, reply.text, meta)
        return result

    def complete_text(self, system: str, user: str, cache_tag: str = "text") -> GenerationResult:
        """A plain-text answer. `cache_tag` separates answers to the same prompt that must
        not be shared (e.g. sample 1 and sample 2 of the same benchmark task)."""
        key = LLMCache.make_key(self.provider, self.model, self.temperature, cache_tag, system, user)
        if self.cache is not None:
            cached = self.cache.get(key)
            if cached is not None:
                with self._lock:
                    self.usage.cache_hits += 1
                return GenerationResult(text=cached, model_version=None, cached=True)
        reply = self._call(system, user, None)
        if self.cache is not None:
            self.cache.set(key, reply.text, {"provider": self.provider, "model": self.model, "kind": cache_tag})
        return reply

    def _pace(self) -> None:
        if self.min_interval <= 0:
            return
        per_minute = max(1, round(60.0 / self.min_interval))
        with self._lock:
            now = time.monotonic()
            while self._recent and now - self._recent[0] >= 60.0:
                self._recent.popleft()
            wait = 60.0 - (now - self._recent[0]) if len(self._recent) >= per_minute else 0.0
            self._recent.append(now + max(0.0, wait))
        if wait > 0:
            time.sleep(wait)

    def _call(self, system: str, user: str, response_model: type[BaseModel] | None) -> GenerationResult:
        self._pace()
        try:
            reply = self._generate(system, user, response_model)
        except LLMError:
            with self._lock:
                self.usage.failures += 1
            raise
        with self._lock:
            self.usage.requests += 1
            self.usage.prompt_tokens += reply.prompt_tokens
            self.usage.output_tokens += reply.output_tokens
            if reply.model_version:
                self.usage.model_version = reply.model_version
        return reply


class GeminiClient(LLMClient):
    """Google Gemini via the REST `generateContent` endpoint."""

    provider = "gemini"

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str = GEMINI_BASE_URL,
        timeout: float = 180,
        max_retries: int = 4,
        max_wait: float = 90.0,
        session: requests.Session | None = None,
        cache: LLMCache | None = None,
        temperature: float | None = None,
    ) -> None:
        super().__init__(model, cache=cache, temperature=temperature)
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_wait = max_wait  # total seconds of waiting between retries for one request
        self.session = session or requests.Session()

    def _headers(self) -> dict[str, str]:
        # The key goes in a header, never in the URL, so it can't leak into logs.
        return {
            "x-goog-api-key": self.api_key,
            "Content-Type": "application/json",
            "User-Agent": f"securecodeai/{__version__}",
        }

    def _body(self, system: str, user: str, schema: dict | None, json_mode: bool = True) -> dict:
        config: dict = {"responseMimeType": "application/json"} if json_mode else {}
        if schema is not None:
            config["responseSchema"] = schema
        if self.temperature is not None:
            config["temperature"] = self.temperature
        return {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": config,
        }

    def _generate(self, system: str, user: str, response_model: type[BaseModel] | None) -> GenerationResult:
        url = f"{self.base_url}/models/{self.model}:generateContent"
        if response_model is None:
            response = self._post(url, self._body(system, user, None, json_mode=False))
            if response.status_code != 200:
                raise LLMError(self._explain_error(response))
            return self._parse(response.json())
        schema_fn = getattr(response_model, "gemini_schema", None)
        schema = schema_fn() if callable(schema_fn) else None
        response = self._post(url, self._body(system, user, schema))

        # If Gemini rejects our schema (the accepted subset varies by model),
        # retry once without it; the prompt and our validator still enforce the shape.
        if response.status_code == 400 and schema is not None and not _is_key_error(response):
            response = self._post(url, self._body(system, user, None))

        if response.status_code != 200:
            raise LLMError(self._explain_error(response))
        return self._parse(response.json())

    def _post(self, url: str, body: dict) -> requests.Response:
        waited = 0.0
        for attempt in range(self.max_retries + 1):
            try:
                response = self.session.post(url, json=body, headers=self._headers(), timeout=self.timeout)
            except requests.RequestException as exc:
                if attempt == self.max_retries:
                    raise LLMError(f"could not reach Gemini: {type(exc).__name__}") from None
                time.sleep(min(2 ** (attempt + 1), 30))
                continue
            if response.status_code not in RETRYABLE_STATUS or attempt == self.max_retries:
                return response
            delay, hinted = _retry_delay(response, attempt)
            # A used-up daily/plan quota won't come back in a few seconds: fail fast,
            # even when the server suggests a short delay (it does for daily limits too).
            if (
                response.status_code == 429
                and _is_quota_exhausted(response)
                and (not hinted or _quota_scope(response) in ("daily", "none"))
            ):
                return response
            if delay > MAX_SINGLE_WAIT or waited + delay > self.max_wait:
                return response
            time.sleep(delay)
            waited += delay
        raise LLMError("Gemini request failed after retries")  # pragma: no cover

    def _explain_error(self, response: requests.Response) -> str:
        message = _error_message(response)
        status = response.status_code
        if _is_key_error(response):
            return "Gemini rejected the API key. Check GEMINI_API_KEY in your .env file."
        if status == 403:
            return (
                f"Gemini refused the request (403): {message}. "
                "Check the key's restrictions and that the Gemini API is enabled for it."
            )
        if status == 404:
            return (
                f"Gemini model '{self.model}' is not available (404): {message}. Run "
                "`securecodeai llm check --all` to list models, then set SCAI_LLM_MODEL in your .env file."
            )
        if status == 429:
            scopes = {"daily": "429, daily quota", "minute": "429, per-minute limit", "none": "429, no free quota"}
            scope = scopes.get(_quota_scope(response) or "", "429")
            return (
                f"Gemini rate limit or free-tier quota reached ({scope}): {message}. "
                "Wait and retry, or choose another model with SCAI_LLM_MODEL "
                "(the newest models often have little or no free quota)."
            )
        if status == 503:
            return (
                f"Gemini is overloaded right now (503): {message}. Try again later, or use a less "
                "busy model (names containing 'lite' usually are)."
            )
        return f"Gemini error {status}: {message}"

    def _parse(self, data: dict) -> GenerationResult:
        candidates = data.get("candidates") or []
        if not candidates:
            reason = (data.get("promptFeedback") or {}).get("blockReason", "unknown")
            raise LLMError(f"Gemini returned no answer (blocked: {reason})")
        candidate = candidates[0]
        parts = (candidate.get("content") or {}).get("parts") or []
        # "Thinking" models may include thought parts; only the answer parts matter.
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        if not text.strip():
            raise LLMError(f"Gemini returned an empty answer (finishReason={candidate.get('finishReason')})")
        usage = data.get("usageMetadata") or {}
        return GenerationResult(
            text=text,
            prompt_tokens=int(usage.get("promptTokenCount", 0)),
            output_tokens=int(usage.get("candidatesTokenCount", 0)) + int(usage.get("thoughtsTokenCount", 0)),
            model_version=data.get("modelVersion"),
        )

    def list_models(self) -> list[str]:
        models: list[str] = []
        page_token = None
        while True:
            params = {"pageSize": 1000}
            if page_token:
                params["pageToken"] = page_token
            response = self.session.get(
                f"{self.base_url}/models", headers=self._headers(), params=params, timeout=self.timeout
            )
            if response.status_code != 200:
                raise LLMError(self._explain_error(response))
            data = response.json()
            for model in data.get("models", []):
                if "generateContent" in model.get("supportedGenerationMethods", []):
                    models.append(model.get("name", "").removeprefix("models/"))
            page_token = data.get("nextPageToken")
            if not page_token:
                return sorted(models)


class OllamaClient(LLMClient):
    """A local model served by Ollama (https://ollama.com). Free and offline, but slower."""

    provider = "ollama"

    def __init__(
        self,
        model: str,
        host: str = "http://localhost:11434",
        timeout: float = 900,
        session: requests.Session | None = None,
        cache: LLMCache | None = None,
        temperature: float | None = None,
    ) -> None:
        super().__init__(model, cache=cache, temperature=temperature)
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.session = session or requests.Session()

    def _generate(self, system: str, user: str, response_model: type[BaseModel] | None) -> GenerationResult:
        body: dict = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
        }
        if response_model is not None:
            body["format"] = response_model.model_json_schema()
        if self.temperature is not None:
            body["options"] = {"temperature": self.temperature}
        try:
            response = self.session.post(f"{self.host}/api/chat", json=body, timeout=self.timeout)
        except requests.RequestException:
            raise LLMError(f"Ollama is not reachable at {self.host}. Start it with `ollama serve`.") from None
        if response.status_code == 404:
            raise LLMError(f"Ollama model '{self.model}' is not installed. Run `ollama pull {self.model}`.")
        if response.status_code != 200:
            raise LLMError(f"Ollama error {response.status_code}: {response.text[:300]}")
        data = response.json()
        return GenerationResult(
            text=(data.get("message") or {}).get("content", ""),
            prompt_tokens=int(data.get("prompt_eval_count", 0)),
            output_tokens=int(data.get("eval_count", 0)),
            model_version=self.model,
        )

    def list_models(self) -> list[str]:
        try:
            response = self.session.get(f"{self.host}/api/tags", timeout=30)
        except requests.RequestException:
            raise LLMError(f"Ollama is not reachable at {self.host}. Start it with `ollama serve`.") from None
        return sorted(m.get("name", "") for m in response.json().get("models", []))


def _error_message(response: requests.Response) -> str:
    try:
        return str(response.json().get("error", {}).get("message", ""))[:300] or response.reason
    except ValueError:
        return response.text[:300]


def _is_key_error(response: requests.Response) -> bool:
    if response.status_code not in (400, 401):
        return False
    text = _error_message(response).lower()
    return "api key" in text or "api_key" in text


def _is_quota_exhausted(response: requests.Response) -> bool:
    text = _error_message(response).lower()
    return "exceeded your current quota" in text or ("quota" in text and "exceeded" in text)


def _quota_scope(response: requests.Response) -> str | None:
    """Which limit a 429 hit: "daily", "minute", "none" (the model has no free quota), or None."""
    try:
        text = json.dumps(response.json())
    except ValueError:
        text = response.text or ""
    if re.search(r"limit:\s*0\b", text):
        return "none"
    if "PerDay" in text or "per day" in text.lower():
        return "daily"
    if "PerMinute" in text or "per minute" in text.lower():
        return "minute"
    return None


def _retry_delay(response: requests.Response, attempt: int) -> tuple[float, bool]:
    """(seconds to wait, whether the server suggested it). Otherwise back off exponentially."""
    header = response.headers.get("Retry-After")
    if header and header.isdigit():
        return float(header), True
    try:
        for detail in response.json().get("error", {}).get("details", []):
            delay = str(detail.get("retryDelay", ""))
            if delay.endswith("s"):
                return float(delay[:-1]), True
    except (ValueError, AttributeError):
        pass
    return min(2.0 ** (attempt + 1), 30.0), False
