"""What Kotidam needs from a language model, and the "no model" default.

The interface is deliberately tiny: text in, text out. There is no way to give
a model tools, files or network access through it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class ModelUnavailable(Exception):
    """Raised when the model cannot be used. The message tells the user what to do."""


@dataclass(frozen=True)
class ModelStatus:
    """Whether the assistant can be used right now, and why not if it cannot."""

    enabled: bool
    ready: bool
    adapter: str
    model: str
    digest: str
    detail: str


@dataclass(frozen=True)
class Completion:
    """One reply from a model."""

    text: str
    model: str
    digest: str
    # How many tokens went in and came out, when the runtime reports it.
    tokens: tuple[int | None, int | None] = (None, None)


class ModelAdapter(Protocol):
    """A source of text completions."""

    def status(self) -> ModelStatus:
        """Report readiness without generating anything."""
        ...

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> Completion:
        """Return the model's reply to one prompt, shaped by a JSON schema."""
        ...


class NullAdapter:
    """The default: no model. Every feature falls back to search."""

    def status(self) -> ModelStatus:
        return ModelStatus(
            enabled=False,
            ready=False,
            adapter="none",
            model="",
            digest="",
            detail="The AI assistant is switched off. Search works without it.",
        )

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> Completion:
        raise ModelUnavailable("The AI assistant is switched off.")
