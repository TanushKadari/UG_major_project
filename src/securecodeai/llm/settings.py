"""Which LLM to use, read from environment variables or a `.env` file.

Put your settings in a file called `.env` in the folder you run the tool from
(see `.env.example`). `.env` is listed in `.gitignore`, so your key is never
committed. Supported variables:

  SCAI_LLM_PROVIDER     gemini (default) or ollama
  GEMINI_API_KEY        your Gemini key (GOOGLE_API_KEY also works)
  SCAI_LLM_MODEL        model name; defaults below
  OLLAMA_HOST           default http://localhost:11434
  SCAI_LLM_TEMPERATURE  optional; leave unset to use the model's default
  SCAI_LLM_CACHE_DIR    default .scai_cache/llm
  SCAI_LLM_MAX_CHARS    max characters of code per request (default 100000)
  SCAI_LLM_RPM          max requests per minute (default 12 for Gemini, to stay under the
                        free tier's 15; 0 = no limit)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from securecodeai.llm.cache import LLMCache
from securecodeai.llm.client import GeminiClient, LLMClient, OllamaClient

# "-latest" aliases always point at Google's newest model of that kind, so the
# default keeps working as models are renamed. For experiments, pin an exact
# model (run `securecodeai llm check` to list them) so results are reproducible.
DEFAULT_MODELS = {"gemini": "gemini-flash-latest", "ollama": "qwen2.5-coder:7b"}
DEFAULT_RPM = {"gemini": 12, "ollama": 0}
PROVIDERS = tuple(DEFAULT_MODELS)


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

    @property
    def resolved_model(self) -> str:
        return self.model or DEFAULT_MODELS.get(self.provider, "")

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
        )
        for name, value in overrides.items():
            if value is not None:
                setattr(settings, name, value)
        return settings


def build_client(settings: LLMSettings) -> tuple[LLMClient | None, str | None]:
    """Return (client, None) if the LLM is usable, else (None, reason for the user)."""
    client, reason = _make_client(settings)
    if client is not None:
        rpm = settings.rpm if settings.rpm is not None else DEFAULT_RPM.get(settings.provider, 0)
        client.min_interval = 60.0 / rpm if rpm and rpm > 0 else 0.0
    return client, reason


def _make_client(settings: LLMSettings) -> tuple[LLMClient | None, str | None]:
    cache = LLMCache(settings.cache_dir) if settings.cache_dir else None
    if settings.provider == "gemini":
        if not settings.api_key:
            return None, "no Gemini API key: add GEMINI_API_KEY=... to a .env file (see .env.example)"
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
