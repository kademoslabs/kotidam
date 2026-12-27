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


class UnapprovedAdapter:
    """The assistant is switched on, but no exact model file has been approved for it."""

    def __init__(self, model: str) -> None:
        self._model = model

    def status(self) -> ModelStatus:
        return ModelStatus(
            enabled=True,
            ready=False,
            adapter="ollama",
            model=self._model,
            digest="",
            detail=(
                "The AI assistant was switched on by an earlier version of Kotidam, which did "
                "not check the model. To check and approve it run: "
                f"kotidam ai enable --model {self._model}"
            ),
        )

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> Completion:
        raise ModelUnavailable(self.status().detail)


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
