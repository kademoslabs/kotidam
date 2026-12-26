"""Deterministic rules that turn a profile into applicability decisions.

A rule ties a part of a standard to one feature of the application:

* feature answered "yes"  -> the requirements are applicable;
* feature answered "no"   -> not applicable, with the reason written out;
* feature answered "unknown" -> unknown, flagged for a person to review.

The most specific rule for a requirement wins. Requirements no rule mentions
are applicable. No AI is involved, so the same answers always give the same scope.
"""

from __future__ import annotations

from dataclasses import dataclass

from kotidam.core.profile import Profile


@dataclass(frozen=True)
class Rule:
    """Requirements under ``prefixes`` apply only when ``feature`` is present."""

    id: str
    standard: str
    prefixes: tuple[str, ...]
    feature: str
    when_absent: str
    when_unsure: str
    absent_means_unknown: bool = False


@dataclass(frozen=True)
class RuleOutcome:
    """The applicability a rule (or the default) gives one requirement."""

    applicability: str
    rationale: str
    rule_id: str


RULES: tuple[Rule, ...] = (
    Rule(
        "R-ASVS-NATIVE",
        "asvs",
        ("V1.4",),
        "native_code",
        "You said no part of the application is written in a language that manages memory by hand.",
        "You were not sure whether any part is written in a language that manages memory by hand.",
    ),
    Rule(
        "R-ASVS-BROWSER",
        "asvs",
        ("V3",),
        "browser_ui",
        "You said the application has no pages used through a web browser.",
        "You were not sure whether the application is used through a web browser.",
    ),
    Rule(
        "R-ASVS-WEB",
        "asvs",
        ("V4",),
        "web",
        "You said the application has neither browser pages nor an API.",
        "You were not sure whether the application has browser pages or an API.",
    ),
    Rule(
        "R-ASVS-GRAPHQL",
        "asvs",
        ("V4.3",),
        "graphql",
        "You said the application does not use GraphQL.",
        "You were not sure whether the application uses GraphQL.",
    ),
    Rule(
        "R-ASVS-WEBSOCKET",
        "asvs",
        ("V4.4",),
        "websocket",
        "You said the application does not use WebSockets.",
        "You were not sure whether the application uses WebSockets.",
    ),
    Rule(
        "R-ASVS-FILES",
        "asvs",
        ("V5",),
        "file_handling",
        "You said people cannot upload or download files.",
        "You were not sure whether people can upload or download files.",
    ),
    Rule(
        "R-ASVS-SIGN-IN",
        "asvs",
        ("V6", "V7"),
        "has_sign_in",
        "You said nobody signs in. Requirements about signing in and sessions cannot simply be "
        "ruled out: please confirm that nothing in the application needs protecting by a sign-in.",
        "You were not sure how people sign in.",
        absent_means_unknown=True,
    ),
    Rule(
        "R-ASVS-PASSWORDS",
        "asvs",
        ("V6.2",),
        "passwords",
        "You said the application does not check passwords itself.",
        "You were not sure whether the application checks passwords itself.",
    ),
    Rule(
        "R-ASVS-EXTERNAL-IDENTITY",
        "asvs",
        ("V6.8", "V7.6"),
        "external_identity",
        "You said people do not sign in through another service.",
        "You were not sure whether people sign in through another service.",
    ),
    Rule(
        "R-ASVS-TOKENS",
        "asvs",
        ("V9",),
        "self_contained_tokens",
        "You said the application does not use self-contained tokens such as JWTs.",
        "You were not sure whether the application uses self-contained tokens such as JWTs.",
    ),
    Rule(
        "R-ASVS-OAUTH",
        "asvs",
        ("V10",),
        "oauth",
        "You said the application does not use OAuth or OpenID Connect.",
        "You were not sure whether the application uses OAuth or OpenID Connect.",
    ),
    Rule(
        "R-ASVS-WEBRTC",
        "asvs",
        ("V17",),
        "webrtc",
        "You said the application does not use WebRTC.",
        "You were not sure whether the application uses WebRTC.",
    ),
    Rule(
        "R-AISVS-AI",
        "aisvs",
        ("C",),
        "ai",
        "You said the application does not use AI models.",
        "You were not sure whether the application uses AI models.",
    ),
    Rule(
        "R-AISVS-TRAINING",
        "aisvs",
        ("C1", "C3.4", "C3.5"),
        "ai_training",
        "You said you do not train or fine-tune models yourselves.",
        "You were not sure whether you train or fine-tune models yourselves.",
    ),
    Rule(
        "R-AISVS-RAG",
        "aisvs",
        ("C8",),
        "ai_rag",
        "You said the AI does not look things up in your documents or keep a memory.",
        "You were not sure whether the AI looks things up in your documents or keeps a memory.",
    ),
    Rule(
        "R-AISVS-AGENTS",
        "aisvs",
        ("C9",),
        "ai_agents",
        "You said the AI cannot take actions or call tools.",
        "You were not sure whether the AI can take actions or call tools.",
    ),
    Rule(
        "R-AISVS-MCP",
        "aisvs",
        ("C10",),
        "ai_mcp",
        "You said the application does not use the Model Context Protocol.",
        "You were not sure whether the application uses the Model Context Protocol.",
    ),
)

DEFAULT_RULE_ID = "R-DEFAULT"
_DEFAULT = RuleOutcome("applicable", "Applies to every application at this level.", DEFAULT_RULE_ID)


def _covers(prefix: str, section_id: str) -> bool:
    """True when ``section_id`` is ``prefix`` itself or lies under it.

    ``V4`` covers ``V4.3`` but not ``V40.1``; ``C1`` covers ``C1.2`` but not ``C10.1``;
    the bare ``C`` covers every AISVS chapter.
    """
    if prefix == "C":
        return section_id.startswith("C")
    return section_id == prefix or section_id.startswith(prefix + ".")


def matching_rules(standard: str, section_id: str) -> list[Rule]:
    """Rules that cover a section, most specific first."""
    matches = [
        (max(len(p) for p in rule.prefixes if _covers(p, section_id)), rule)
        for rule in RULES
        if rule.standard == standard and any(_covers(p, section_id) for p in rule.prefixes)
    ]
    return [rule for _, rule in sorted(matches, key=lambda item: -item[0])]


def decide(profile: Profile, standard: str, section_id: str) -> RuleOutcome:
    """The applicability of every requirement in a section, for this profile.

    All covering rules are checked, most specific first. The first that says
    "not applicable" or "unknown" decides; if none does, the section applies.
    A broader rule can therefore exclude a section even when a narrower one
    would include it (no AI at all outranks "uses retrieval").
    """
    unsure: RuleOutcome | None = None
    for rule in matching_rules(standard, section_id):
        answer = profile.feature(rule.feature)
        if answer == "no":
            if rule.absent_means_unknown:
                unsure = unsure or RuleOutcome("unknown", rule.when_absent, rule.id)
                continue
            return RuleOutcome("not_applicable", rule.when_absent, rule.id)
        if answer == "unknown":
            unsure = unsure or RuleOutcome("unknown", rule.when_unsure, rule.id)
    return unsure or _DEFAULT


def standards_in_scope(profile: Profile) -> list[str]:
    """Which standards a project is assessed against.

    ASVS always applies. AISVS is added unless the user said the application
    uses no AI; "not sure" keeps it in, with its requirements marked unknown.
    """
    return ["asvs"] if profile.ai == "none" else ["asvs", "aisvs"]
