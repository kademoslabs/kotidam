"""The onboarding questionnaire and the application profile it produces.

Every question may be answered "not sure". An uncertain answer never removes
a requirement from scope; it marks the affected requirements for review.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

Answer = Literal["yes", "no", "unknown"]
SignIn = Literal["none", "passwords", "external", "passwords_and_external", "unknown"]
Rating = Literal["low", "moderate", "high", "unknown"]
AiUse = Literal["none", "uses_ai", "unknown"]


class Profile(BaseModel):
    """Answers to the onboarding questionnaire. Unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    browser_ui: Answer = "unknown"
    http_api: Answer = "unknown"
    sign_in: SignIn = "unknown"
    oauth: Answer = "unknown"
    self_contained_tokens: Answer = "unknown"
    file_handling: Answer = "unknown"
    graphql: Answer = "unknown"
    websocket: Answer = "unknown"
    webrtc: Answer = "unknown"
    native_code: Answer = "unknown"
    data_sensitivity: Rating = "unknown"
    criticality: Rating = "unknown"
    ai: AiUse = "unknown"
    ai_rag: Answer = "unknown"
    ai_agents: Answer = "unknown"
    ai_mcp: Answer = "unknown"
    ai_training: Answer = "unknown"

    def feature(self, name: str) -> Answer:
        """The yes/no/unknown value of a feature, including the derived ones."""
        if name == "web":
            return _any_of(self.browser_ui, self.http_api)
        if name == "has_sign_in":
            return _from_sign_in(
                self.sign_in, yes={"passwords", "external", "passwords_and_external"}
            )
        if name == "passwords":
            return _from_sign_in(self.sign_in, yes={"passwords", "passwords_and_external"})
        if name == "external_identity":
            return _from_sign_in(self.sign_in, yes={"external", "passwords_and_external"})
        if name == "ai":
            return {"none": "no", "uses_ai": "yes", "unknown": "unknown"}[self.ai]  # type: ignore[return-value]
        if name.startswith("ai_") and self.ai == "none":
            return "no"
        value = getattr(self, name)
        if value not in ("yes", "no", "unknown"):
            raise KeyError(name)
        return value  # type: ignore[no-any-return]


def _any_of(*answers: Answer) -> Answer:
    if "yes" in answers:
        return "yes"
    return "no" if all(a == "no" for a in answers) else "unknown"


def _from_sign_in(value: SignIn, yes: set[str]) -> Answer:
    if value == "unknown":
        return "unknown"
    return "yes" if value in yes else "no"


def suggest_level(profile: Profile) -> tuple[int, str]:
    """Suggest a verification level from data sensitivity and business criticality.

    This is a starting point with its reasoning shown. The user makes the choice.
    """
    sensitivity, criticality = profile.data_sensitivity, profile.criticality
    if "unknown" in (sensitivity, criticality):
        return 2, (
            "You were not sure how sensitive the data is or how critical the application is, "
            "so we suggest level 2, the level intended for most applications. "
            "Review this once you know more."
        )
    if sensitivity == "high" and criticality == "high":
        return 3, (
            "The application handles highly sensitive data and is critical to the business. "
            "Level 3 adds defence in depth for high-assurance systems. It is demanding; "
            "choose level 2 if that is out of reach for now, and record why."
        )
    if sensitivity == "low" and criticality == "low":
        return 1, (
            "The application handles no sensitive data and is not business critical. "
            "Level 1 covers the most important defences against common attacks."
        )
    return 2, (
        "The application handles data or functions that matter to people or the business. "
        "Level 2 is the level intended for most applications that handle sensitive data."
    )


_YES_NO = [
    {"value": "yes", "label": "Yes"},
    {"value": "no", "label": "No"},
    {"value": "unknown", "label": "Not sure"},
]


def _question(name: str, text: str, help_text: str, options: Any = None) -> dict[str, Any]:
    return {"name": name, "text": text, "help": help_text, "options": options or _YES_NO}


def questionnaire() -> list[dict[str, Any]]:
    """The questions, grouped into steps, in plain language for the onboarding wizard."""
    rating = [
        {"value": "low", "label": "Low"},
        {"value": "moderate", "label": "Moderate"},
        {"value": "high", "label": "High"},
        {"value": "unknown", "label": "Not sure"},
    ]
    return [
        {
            "title": "What it is",
            "questions": [
                _question(
                    "browser_ui",
                    "Do people use it through pages in a web browser?",
                    "Websites, web applications and admin consoles all count.",
                ),
                _question(
                    "http_api",
                    "Does it offer an API that other software calls?",
                    "For example a REST API used by a mobile app or another service.",
                ),
                _question(
                    "file_handling",
                    "Can people upload or download files?",
                    "Documents, images, imports and exports.",
                ),
                _question(
                    "native_code",
                    "Is any part written in C, C++ or another language with manual memory?",
                    "If it is all Python, JavaScript, Java, C#, Go or Rust, answer No.",
                ),
            ],
        },
        {
            "title": "Signing in",
            "questions": [
                _question(
                    "sign_in",
                    "How do people sign in?",
                    "Choose the closest match.",
                    [
                        {"value": "passwords", "label": "With a password the application checks"},
                        {
                            "value": "external",
                            "label": "Through another service (single sign-on, 'Sign in with ...')",
                        },
                        {"value": "passwords_and_external", "label": "Both"},
                        {"value": "none", "label": "Nobody signs in"},
                        {"value": "unknown", "label": "Not sure"},
                    ],
                ),
                _question(
                    "oauth",
                    "Does it use OAuth or OpenID Connect?",
                    "The technology behind most 'Sign in with ...' buttons and API access tokens.",
                ),
                _question(
                    "self_contained_tokens",
                    "Does it use self-contained tokens such as JWTs?",
                    "Tokens that carry information inside them, rather than a random session id.",
                ),
            ],
        },
        {
            "title": "Technologies",
            "questions": [
                _question("graphql", "Does it use GraphQL?", "A query language for APIs."),
                _question(
                    "websocket",
                    "Does it use WebSockets?",
                    "Long-lived two-way connections, often used for live updates.",
                ),
                _question(
                    "webrtc", "Does it use WebRTC?", "Used for in-browser audio and video calls."
                ),
            ],
        },
        {
            "title": "Data and importance",
            "questions": [
                _question(
                    "data_sensitivity",
                    "How sensitive is the most sensitive data it handles?",
                    "Low: public information. Moderate: internal or basic personal data. "
                    "High: health, financial or identity data, or credentials.",
                    rating,
                ),
                _question(
                    "criticality",
                    "How serious would it be if it were unavailable or compromised?",
                    "Low: an inconvenience. Moderate: real cost or disruption. "
                    "High: safety, legal or major financial impact.",
                    rating,
                ),
            ],
        },
        {
            "title": "Artificial intelligence",
            "questions": [
                _question(
                    "ai",
                    "Does the application use AI models?",
                    "For example a chatbot, text generation or a feature using a language model.",
                    [
                        {"value": "uses_ai", "label": "Yes"},
                        {"value": "none", "label": "No"},
                        {"value": "unknown", "label": "Not sure"},
                    ],
                ),
                _question(
                    "ai_rag",
                    "Does the AI look things up in your documents or remember past conversations?",
                    "Often called retrieval-augmented generation (RAG), embeddings or memory.",
                ),
                _question(
                    "ai_agents",
                    "Can the AI take actions, such as calling tools or other systems?",
                    "Often called agents or tool use.",
                ),
                _question(
                    "ai_mcp",
                    "Does it use the Model Context Protocol (MCP)?",
                    "A standard way of connecting AI models to tools.",
                ),
                _question(
                    "ai_training",
                    "Do you train or fine-tune models yourselves?",
                    "Answer No if you only use models that others have trained.",
                ),
            ],
        },
    ]
