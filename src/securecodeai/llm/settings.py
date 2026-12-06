"""Which LLM to use, read from environment variables or a `.env` file.

Put your settings in a file called `.env` in the folder you run the tool from
(see `.env.example`). `.env` is listed in `.gitignore`, so your key is never
committed. Supported variables:

  SCAI_LLM_PROVIDER     gemini (default) or ollama
  GEMINI_API_KEY        your Gemini key (GOOGLE_API_KEY also works)
  SCAI_LLM_MODEL        model name, or "auto" (the default for Gemini): use the best free
                        model that still has quota, and move to the next one when it runs out
  SCAI_LLM_MODELS       with auto: your own ranked list, e.g. gemini-3.6-flash,gemini-3.5-flash-lite
  SCAI_LLM_AUTO         with auto: fast (default, quick flash-lite models first) or best
                        (most capable first; slower)
  OLLAMA_HOST           default http://localhost:11434
  SCAI_LLM_TEMPERATURE  optional; leave unset to use the model's default
  SCAI_LLM_CACHE_DIR    default .scai_cache/llm
  SCAI_LLM_MAX_CHARS    max characters of code per request (default 100000)
  SCAI_LLM_RPM          max requests per minute (default 12 for a fixed Gemini model, to stay
                        under the free tier's 15; with auto each model is paced to its own
                        free-tier speed; 0 = no limit)

Benchmark commands never switch models mid-run (that would mix models in one experiment):
with auto they use EXPERIMENT_MODEL unless --llm-model says otherwise (`bench_settings`).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from securecodeai.llm.cache import LLMCache
from securecodeai.llm.client import GeminiClient, LLMClient, OllamaClient
from securecodeai.llm.router import AUTO, AutoClient, ModelBook

# Gemini defaults to "auto": a free model that still has quota, quickest first (llm/router.py).
DEFAULT_MODELS = {"gemini": AUTO, "ollama": "qwen2.5-coder:7b"}
DEFAULT_RPM = {"gemini": 12, "ollama": 0}
PROVIDERS = tuple(DEFAULT_MODELS)
# The model every benchmark result in this repository was produced with. Benchmark
# commands use it when SCAI_LLM_MODEL is auto, so new runs stay comparable with old ones.
EXPERIMENT_MODEL = "gemini-3.5-flash-lite"


def load_dotenv_file() -> None:
    """Load the nearest .env file (searching upwards from the current folder)."""
    try:
        from dotenv import find_dotenv, load_dotenv
    except ImportError:  # pragma: no cover - python-dotenv is a declared dependency
        return
    path = find_dotenv(usecwd=True)
    if path:
        load_dotenv(path, override=False)


@dataclass
class LLMSettings:
    provider: str = "gemini"
    model: str | None = None
    api_key: str | None = field(default=None, repr=False)
    ollama_host: str = "http://localhost:11434"
    temperature: float | None = None
    cache_dir: Path | None = Path(".scai_cache/llm")
    max_chars: int = 100_000
    rpm: int | None = None  # None = the provider's default (DEFAULT_RPM)
    models: list[str] = field(default_factory=list)  # SCAI_LLM_MODELS: ranked list for auto
    prefer: str = "fast"  # SCAI_LLM_AUTO: fast or best

    @property
    def resolved_model(self) -> str:
        return self.model or DEFAULT_MODELS.get(self.provider, "")

    @property
    def is_auto(self) -> bool:
        return self.provider == "gemini" and self.resolved_model.strip().lower() == AUTO

    @classmethod
    def from_env(cls, **overrides: object) -> LLMSettings:
        load_dotenv_file()
        env = os.environ
        temperature = env.get("SCAI_LLM_TEMPERATURE")
        settings = cls(
            provider=env.get("SCAI_LLM_PROVIDER", "gemini").strip().lower(),
            model=env.get("SCAI_LLM_MODEL") or None,
            api_key=env.get("GEMINI_API_KEY") or env.get("GOOGLE_API_KEY") or None,
            ollama_host=env.get("OLLAMA_HOST", "http://localhost:11434"),
            temperature=float(temperature) if temperature else None,
            cache_dir=Path(env.get("SCAI_LLM_CACHE_DIR", ".scai_cache/llm")),
            max_chars=int(env.get("SCAI_LLM_MAX_CHARS", "100000")),
            rpm=int(env["SCAI_LLM_RPM"]) if env.get("SCAI_LLM_RPM") else None,
            models=[m.strip() for m in env.get("SCAI_LLM_MODELS", "").split(",") if m.strip()],
            prefer="best" if env.get("SCAI_LLM_AUTO", "").strip().lower() == "best" else "fast",
        )
        for name, value in overrides.items():
            if value is not None:
                setattr(settings, name, value)
        return settings


def bench_settings(model: str | None = None, provider: str | None = None) -> tuple[LLMSettings, str | None]:
    """Settings for a benchmark command, plus a note when auto was replaced by the
    experiment model (an experiment must not switch models halfway)."""
    settings = LLMSettings.from_env(model=model, provider=provider)
    if settings.is_auto:
        settings.model = EXPERIMENT_MODEL
        return settings, (
            f"Benchmark runs use one fixed model so results stay comparable: {EXPERIMENT_MODEL} "
            "(choose another with --llm-model)."
        )
    return settings, None


def build_client(settings: LLMSettings) -> tuple[LLMClient | None, str | None]:
    """Return (client, None) if the LLM is usable, else (None, reason for the user)."""
    client, reason = _make_client(settings)
    if client is not None and not isinstance(client, AutoClient):
        rpm = settings.rpm if settings.rpm is not None else DEFAULT_RPM.get(settings.provider, 0)
        client.min_interval = 60.0 / rpm if rpm and rpm > 0 else 0.0
    return client, reason


def _make_client(settings: LLMSettings) -> tuple[LLMClient | None, str | None]:
    cache = LLMCache(settings.cache_dir) if settings.cache_dir else None
    if settings.provider == "gemini":
        if not settings.api_key:
            return None, "no Gemini API key: add GEMINI_API_KEY=... to a .env file (see .env.example)"
        if settings.is_auto:
            return _auto_client(settings, cache), None
        return (
            GeminiClient(
                api_key=settings.api_key,
                model=settings.resolved_model,
                cache=cache,
                temperature=settings.temperature,
            ),
            None,
        )
    if settings.provider == "ollama":
        return (
            OllamaClient(
                model=settings.resolved_model,
                host=settings.ollama_host,
                cache=cache,
                temperature=settings.temperature,
            ),
            None,
        )
    return None, f"unknown SCAI_LLM_PROVIDER '{settings.provider}' (choose from {', '.join(PROVIDERS)})"


def _auto_client(settings: LLMSettings, cache: LLMCache | None) -> AutoClient:
    import requests

    session = requests.Session()  # one connection pool for every model

    def factory(model: str) -> LLMClient:
        return GeminiClient(
            api_key=settings.api_key or "", model=model, cache=cache, temperature=settings.temperature, session=session
        )

    lister = factory("models")
    book_path = settings.cache_dir.parent / "model_status.json" if settings.cache_dir else None
    return AutoClient(
        factory,
        provider="gemini",
        candidates=settings.models or None,
        discover=lister.list_models,
        book=ModelBook(book_path),
        rpm_override=settings.rpm,
        prefer=settings.prefer,
    )
