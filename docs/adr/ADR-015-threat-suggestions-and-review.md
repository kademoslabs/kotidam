# ADR-015 — Threats are suggested by fixed rules, decided by people, and re-opened when the design changes

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

A threat list that depends on an AI model is not repeatable and not available offline. A threat list that is silently "approved" after the design changes is worse than none. Users may not know security vocabulary.

## Linked research and evidence

Research items R2.2 and R2.4. Code: `src/kotidam/core/threats.py`, `src/kotidam/ai/threat_review.py`, migration `0002_designs.sql`. Tests: `tests/test_design.py`, `tests/test_design_web.py`.

## Options considered

1. **Every STRIDE category for every element.** Complete but so noisy that beginners stop reading.
2. **A model writes the threat list.** Not repeatable, not offline, can invent architecture.
3. **Fixed rules that fire on facts stated in the diagram, with an optional model adding labelled ideas.** Chosen.

## Decision

- 21 rules (14 general, 7 AI-specific). Each has a stable identifier, one STRIDE category, plain-language text, a question to ask, and the ASVS/AISVS requirements that usually address it. A threat's key is `rule:target`, so the same diagram always gives the same list.
- "Unknown" never suppresses a threat. What the diagram does not say is listed separately.
- A suggestion starts as "not decided". The other outcomes are: reduce the risk, accept the risk, or does not apply here. Every decision needs a written reason. Reducing or accepting also needs an owner, a likelihood and an impact. The database enforces this as well as the application.
- Risk is low/medium/high from likelihood × impact by a stated rubric. There is no numeric score.
- Requirements are linked by the person, many-to-many, and only to requirements that are in the project and not excluded. Planned checks record a method and the evidence expected.
- Each threat remembers a fingerprint of the part of the design it depends on. When a saved change alters that part, removes it, or makes the rule no longer apply, a decided threat is marked "needs another look" with the reason, and recorded pass/fail evidence on its linked requirements becomes "out of date". The earlier decision is kept and shown. Undoing the change clears the mark. Undecided suggestions that no longer apply are withdrawn.
- Suggested threats cannot be deleted, only decided, so a rejected suggestion stays on record with its reason. Threats a person added can be deleted.
- Optional AI review: off unless the M1 assistant is enabled. The local model receives the diagram's facts (names redacted for likely secrets) and existing titles. Its reply must match a strict schema; targets are restricted to identifiers in the diagram; text containing something shaped like a requirement number is dropped; duplicates are dropped. Accepted ideas are stored as undecided, labelled "AI suggestion · unchecked". The model cannot change the diagram, decide anything, or link requirements. Each call is recorded without the prompt or reply.

## Consequences

- The rule set is small and structural. It will miss threats that depend on business logic or deployment; the user can add their own.
- The rule-to-requirement mapping and the expected fixture output were written by one person and are unreviewed.
- A design change two steps away from a threat's target does not re-open it.

## Reversal conditions

Revisit the rule set after real use shows which suggestions are ignored or missing; revisit numeric scoring only if users need to rank more threats than three levels can separate.
