"""A scripted stand-in for a real LLM, used by the tests.

It goes through exactly the same parsing, caching and usage code as the real
clients; only the HTTP call is replaced by canned answers.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel

from securecodeai.llm.client import GenerationResult, LLMClient, LLMError

Responder = Callable[[str, str], Any]


class FakeLLMClient(LLMClient):
    provider = "fake"

    def __init__(self, responses: dict[str, Any | Responder], model: str = "fake-model", **kwargs: Any) -> None:
        """`responses` maps a response model name (e.g. "DetectResponse", or "TEXT" for
        plain-text requests) to either a dict / string, a callable(system, user) returning
        one, or an LLMError to raise."""
        super().__init__(model, **kwargs)
        self.responses = responses
        self.calls: list[tuple[str, str, str]] = []

    def _generate(self, system: str, user: str, response_model: type[BaseModel] | None) -> GenerationResult:
        name = response_model.__name__ if response_model is not None else "TEXT"
        self.calls.append((name, system, user))
        answer = self.responses.get(name)
        if answer is None:
            raise LLMError(f"fake client has no response for {name}")
        if callable(answer) and not isinstance(answer, type):
            answer = answer(system, user)
        if isinstance(answer, Exception):
            raise answer
        text = answer if isinstance(answer, str) else json.dumps(answer)
        return GenerationResult(
            text=text,
            prompt_tokens=(len(system) + len(user)) // 4,
            output_tokens=len(text) // 4,
            model_version=f"{self.model}-001",
        )

    def list_models(self) -> list[str]:
        return [self.model]
