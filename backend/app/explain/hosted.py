"""Explanations written by a hosted model (Anthropic's Messages API).

The model receives the facts (fixed values only) and the built-in draft, and returns JSON with
a short "why" and up to four fixes. Any failure falls back to the draft, so a page never waits
on or breaks because of the model.
"""

import json
import logging
from typing import Any, Protocol

from pydantic import BaseModel, Field, ValidationError, field_validator

from app.explain.facts import Facts

log = logging.getLogger(__name__)

PROMPT_VERSION = "1"

SYSTEM = (
    "You explain security findings from DataShield, which checks which folders AI tools on a "
    "Mac can read and what sensitive data sits in them. You get the facts of one finding and a "
    "draft explanation. Rewrite the draft for a non-expert: up to three short plain sentences "
    "on why it matters for this person, then up to four fixes, each starting with a verb. Use "
    "only the facts given. Do not invent file names, paths, services or numbers. No markdown."
)

SCHEMA = {
    "type": "object",
    "properties": {
        "why": {"type": "string"},
        "fixes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["why", "fixes"],
    "additionalProperties": False,
}


class ModelAnswer(BaseModel):
    why: str = Field(min_length=10, max_length=600)
    fixes: list[str] = Field(min_length=1, max_length=4)

    @field_validator("fixes")
    @classmethod
    def _short_fixes(cls, v: list[str]) -> list[str]:
        out = [s.strip() for s in v if s.strip()]
        if not out or any(len(s) > 200 for s in out):
            raise ValueError("fixes must be short")
        return out

    @field_validator("why")
    @classmethod
    def _plain(cls, v: str) -> str:
        if "http://" in v or "https://" in v or "```" in v:
            raise ValueError("no links or code")
        return v.strip()


class MessagesClient(Protocol):
    """The part of anthropic.Anthropic this module uses (injected in tests)."""

    beta: Any


class HostedExplainer:
    def __init__(
        self, client: MessagesClient, model: str, effort: str = "low", max_tokens: int = 2000
    ):
        self.client = client
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens

    @classmethod
    def from_settings(cls, api_key: str, model: str, timeout_seconds: float) -> "HostedExplainer":
        import anthropic  # imported here so the server runs without the package when AI is off

        client = anthropic.Anthropic(api_key=api_key, timeout=timeout_seconds, max_retries=1)
        return cls(client, model)

    def write(
        self, facts: Facts, draft_why: str, draft_fixes: list[str]
    ) -> tuple[str, list[str]] | None:
        """The model's explanation, or None when it can't give a valid one."""
        user = json.dumps(
            {"facts": facts.as_dict(), "draft": {"why": draft_why, "fixes": draft_fixes}},
            sort_keys=True,
        )
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                system=SYSTEM,
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": SCHEMA},
                },
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:  # noqa: BLE001 - any API or network error means: use the draft
            log.warning("explain: model request failed (%s)", type(exc).__name__)
            return None
        if getattr(response, "stop_reason", None) != "end_turn":
            log.info(
                "explain: no usable answer (stop_reason=%s)", getattr(response, "stop_reason", None)
            )
            return None
        text = next(
            (b.text for b in reversed(response.content) if getattr(b, "type", None) == "text"),
            None,
        )
        if not text:
            return None
        try:
            answer = ModelAnswer.model_validate(json.loads(text))
        except (ValueError, ValidationError):
            log.info("explain: answer did not match the schema")
            return None
        return answer.why, answer.fixes
