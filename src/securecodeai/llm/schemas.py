"""The JSON shapes we ask the LLM to return, and how we validate them.

LLMs don't always follow instructions exactly ("Critical" instead of
"critical", confidence 90 instead of 0.9), so the validators below normalise
the common variations instead of rejecting the whole answer.

`gemini_schema()` returns the same shape in the format Gemini's
`responseSchema` expects (an OpenAPI subset with upper-case type names).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

SEVERITIES = ("critical", "high", "medium", "low")
VERDICTS = ("true_positive", "false_positive", "uncertain")


def _confidence(value: object) -> float:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.5
    if number > 1:  # the model answered as a percentage
        number /= 100
    return min(max(number, 0.0), 1.0)


class LLMFinding(BaseModel):
    file: str
    line: int
    end_line: int | None = None
    cwe: str
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    confidence: float = Field(ge=0, le=1)
    evidence: str = ""
    explanation: str
    fix: str = ""

    @field_validator("severity", mode="before")
    @classmethod
    def _severity(cls, value: object) -> str:
        text = str(value).strip().lower()
        return text if text in SEVERITIES else "medium"

    @field_validator("confidence", mode="before")
    @classmethod
    def _conf(cls, value: object) -> float:
        return _confidence(value)

    @field_validator("cwe", mode="before")
    @classmethod
    def _cwe(cls, value: object) -> str:
        return str(value)


class DetectResponse(BaseModel):
    findings: list[LLMFinding] = Field(default_factory=list)

    @staticmethod
    def gemini_schema() -> dict:
        finding = {
            "type": "OBJECT",
            "properties": {
                "file": {"type": "STRING"},
                "line": {"type": "INTEGER"},
                "end_line": {"type": "INTEGER"},
                "cwe": {"type": "STRING"},
                "title": {"type": "STRING"},
                "severity": {"type": "STRING", "enum": list(SEVERITIES)},
                "confidence": {"type": "NUMBER"},
                "evidence": {"type": "STRING"},
                "explanation": {"type": "STRING"},
                "fix": {"type": "STRING"},
            },
            "required": ["file", "line", "cwe", "title", "severity", "confidence", "evidence", "explanation", "fix"],
            "propertyOrdering": [
                "file",
                "line",
                "end_line",
                "cwe",
                "title",
                "severity",
                "confidence",
                "evidence",
                "explanation",
                "fix",
            ],  # fmt: skip
        }
        return {
            "type": "OBJECT",
            "properties": {"findings": {"type": "ARRAY", "items": finding}},
            "required": ["findings"],
        }


class TriageVerdict(BaseModel):
    id: str
    verdict: Literal["true_positive", "false_positive", "uncertain"]
    confidence: float = Field(ge=0, le=1)
    reason: str

    @field_validator("id", mode="before")
    @classmethod
    def _id(cls, value: object) -> str:
        return str(value).strip()

    @field_validator("verdict", mode="before")
    @classmethod
    def _verdict(cls, value: object) -> str:
        text = str(value).strip().lower().replace(" ", "_").replace("-", "_")
        aliases = {"tp": "true_positive", "real": "true_positive", "fp": "false_positive", "unsure": "uncertain"}
        text = aliases.get(text, text)
        return text if text in VERDICTS else "uncertain"

    @field_validator("confidence", mode="before")
    @classmethod
    def _conf(cls, value: object) -> float:
        return _confidence(value)


class TriageResponse(BaseModel):
    verdicts: list[TriageVerdict] = Field(default_factory=list)

    @staticmethod
    def gemini_schema() -> dict:
        verdict = {
            "type": "OBJECT",
            "properties": {
                "id": {"type": "STRING"},
                "verdict": {"type": "STRING", "enum": list(VERDICTS)},
                "confidence": {"type": "NUMBER"},
                "reason": {"type": "STRING"},
            },
            "required": ["id", "verdict", "confidence", "reason"],
            "propertyOrdering": ["id", "verdict", "confidence", "reason"],
        }
        return {
            "type": "OBJECT",
            "properties": {"verdicts": {"type": "ARRAY", "items": verdict}},
            "required": ["verdicts"],
        }


class PingResponse(BaseModel):
    """Tiny request used by `securecodeai llm check` to prove the key works."""

    status: str

    @staticmethod
    def gemini_schema() -> dict:
        return {"type": "OBJECT", "properties": {"status": {"type": "STRING"}}, "required": ["status"]}


class FixEdit(BaseModel):
    file: str
    search: str = ""
    replace: str = ""


class FixResponse(BaseModel):
    """A proposed fix for one issue, as search/replace edits (see fixing/edits.py)."""

    explanation: str = ""
    edits: list[FixEdit] = Field(default_factory=list)
    fixed: bool = Field(default=True, description="Does the model claim this removes the vulnerability?")

    @field_validator("fixed", mode="before")
    @classmethod
    def _fixed(cls, value: object) -> bool:
        if isinstance(value, str):
            return value.strip().lower() in ("true", "yes", "1")
        return bool(value)

    @staticmethod
    def gemini_schema() -> dict:
        edit = {
            "type": "OBJECT",
            "properties": {
                "file": {"type": "STRING"},
                "search": {"type": "STRING"},
                "replace": {"type": "STRING"},
            },
            "required": ["file", "search", "replace"],
            "propertyOrdering": ["file", "search", "replace"],
        }
        return {
            "type": "OBJECT",
            "properties": {
                "explanation": {"type": "STRING"},
                "edits": {"type": "ARRAY", "items": edit},
                "fixed": {"type": "BOOLEAN"},
            },
            "required": ["explanation", "edits", "fixed"],
            "propertyOrdering": ["explanation", "edits", "fixed"],
        }
