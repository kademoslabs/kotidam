"""Talk to an Ollama server running on this computer, and nowhere else.

The address is always the loopback IP; only the port can be configured. The
connection is made directly (no proxy settings are consulted, no redirect is
followed), the model must already be on disk (Kotidam never downloads one),
and cloud-hosted models offered through the local server are refused.
"""

from __future__ import annotations

import http.client
import json
import re
from typing import Any

from kotidam.ai.adapter import Completion, ModelStatus, ModelUnavailable

LOOPBACK = "127.0.0.1"
MAX_RESPONSE_BYTES = 1024 * 1024
STATUS_TIMEOUT = 3.0
GENERATE_TIMEOUT = 120.0
# The longest reply a model may write, in tokens. Every reply Kotidam accepts is far shorter.
MAX_REPLY_TOKENS = 1024
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,80}(:[A-Za-z0-9._-]{1,40})?$")


def valid_model_name(name: str) -> bool:
    """True for a plain local model name. Cloud models are not accepted."""
    return bool(_MODEL_NAME.match(name)) and not _is_cloud(name)


def _is_cloud(name: str) -> bool:
    tag = name.rsplit(":", 1)[-1] if ":" in name else ""
    return tag == "cloud" or tag.endswith("-cloud")


class OllamaAdapter:
    """Completions from one named, locally installed Ollama model."""

    def __init__(self, model: str, port: int = 11434) -> None:
        if not valid_model_name(model):
            raise ModelUnavailable(f"{model!r} is not an acceptable local model name.")
        if not 1 <= port <= 65535:
            raise ModelUnavailable("The Ollama port must be between 1 and 65535.")
        self._model = model
        self._port = port

    def _request(self, method: str, path: str, body: dict[str, Any] | None, timeout: float) -> Any:
        connection = http.client.HTTPConnection(LOOPBACK, self._port, timeout=timeout)
        try:
            payload = None if body is None else json.dumps(body).encode("utf-8")
            headers = {"Content-Type": "application/json"} if payload else {}
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if response.status != 200:
                raise ModelUnavailable(f"Ollama answered with status {response.status}.")
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ModelUnavailable("Ollama sent an unexpectedly large reply.")
            return json.loads(raw.decode("utf-8"))
        except (OSError, http.client.HTTPException) as exc:
            raise ModelUnavailable(
                f"Could not reach Ollama on {LOOPBACK}:{self._port}. Start it with "
                "'ollama serve', or switch the assistant off with 'kotidam ai disable'."
            ) from exc
        except (ValueError, RecursionError) as exc:
            raise ModelUnavailable("Ollama sent a reply that could not be read.") from exc
        finally:
            connection.close()

    def _installed(self) -> dict[str, Any] | None:
        """The local record of the configured model, or ``None`` if it is not on disk."""
        listing = self._request("GET", "/api/tags", None, STATUS_TIMEOUT)
        models = listing.get("models") if isinstance(listing, dict) else None
        for entry in models if isinstance(models, list) else []:
            if not isinstance(entry, dict):
                continue
            names = {entry.get("name"), entry.get("model")}
            if self._model in names or f"{self._model}:latest" in names:
                return entry
        return None

    def _require_local_model(self) -> str:
        entry = self._installed()
        if entry is None:
            raise ModelUnavailable(
                f"The model {self._model} is not installed. Kotidam never downloads models. "
                f"To install it yourself run: ollama pull {self._model}"
            )
        if entry.get("remote_host") or entry.get("remote_model"):
            raise ModelUnavailable(
                f"{self._model} runs on a remote service. Kotidam only uses models that run "
                "on this computer."
            )
        digest = entry.get("digest")
        return digest if isinstance(digest, str) else ""

    def status(self) -> ModelStatus:
        try:
            digest = self._require_local_model()
        except ModelUnavailable as exc:
            return ModelStatus(True, False, "ollama", self._model, "", str(exc))
        return ModelStatus(
            True, True, "ollama", self._model, digest, "The local model is installed and ready."
        )

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> Completion:
        digest = self._require_local_model()
        reply = self._request(
            "POST",
            "/api/chat",
            {
                "model": self._model,
                "stream": False,
                "format": schema,
                "options": {"temperature": 0, "seed": 0, "num_predict": MAX_REPLY_TOKENS},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            GENERATE_TIMEOUT,
        )
        message = reply.get("message") if isinstance(reply, dict) else None
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str):
            raise ModelUnavailable("Ollama sent a reply without any text.")
        counts = (reply.get("prompt_eval_count"), reply.get("eval_count"))
        used = tuple(n if isinstance(n, int) and 0 <= n < 10**9 else None for n in counts)
        return Completion(text=text, model=self._model, digest=digest, tokens=(used[0], used[1]))
