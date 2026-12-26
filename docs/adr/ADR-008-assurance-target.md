# ADR-008 — Kotidam targets ASVS level 2 with AISVS level 2, tracked in a control matrix

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Kotidam handles proprietary source code and security findings, and it includes an optional AI component. It must apply to itself the standards it helps others apply. AISVS states that verifying at level N assumes ASVS at the same level, so the two cannot be chosen independently.

## Linked research and evidence

Research items R0.4 and R0.5. Matrices: `security/controls/`. Threat model: `security/threat-model.md`.

## Options and trade-offs

- Level 1: a baseline only; too low for a tool trusted with source code.
- Level 2: the level both standards describe for applications handling sensitive business data.
- Level 3: for high-assurance systems; disproportionate for a single-user local tool at this stage.

## Decision and rationale

- The target is **ASVS 5.0.0 level 2 together with AISVS 1.01 level 2**, for the local single-user profile.
- Every requirement at that level has a recorded applicability decision with a reason. `unknown` is an allowed, visible state.
- Applicability, verification and risk acceptance are recorded separately.
- A requirement counts as verified only with a named method and evidence.
- The matrices are data files in the repository, validated in CI against the pinned standards, and changed in the same pull request as the code they describe.
- AISVS Appendix C (AI-assisted secure coding) is adopted as the basis for the project's own [AI-assisted development](../ai-assisted-development.md) rules.
- Kotidam makes no compliance or certification claim.

Starting position: of 253 ASVS requirements, 157 applicable, 84 not applicable, 12 unknown; of 167 AISVS requirements, 83 applicable, 77 not applicable, 7 unknown. One requirement is verified. The applicability decisions were made per section by the maintainer with AI assistance and are marked `proposed` until a security reviewer confirms them.

## Security, privacy, usability and licensing consequences

- Gaps are visible from the first commit instead of being discovered at release.
- Plain HTTP on loopback is recorded as an explicit exception that needs reviewer sign-off.
- A team or server profile needs its own matrix; exclusions made for the local profile do not carry over.

## Derived requirements, backlog and acceptance tests

- Security reviewer to confirm or change the proposed decisions, starting with the open items listed in `security/README.md`.
- Each milestone moves requirements to `pass` with evidence and updates the published counts.
- Row-by-row review of Appendix C.

## Revisit triggers and rollback strategy

Revisit when a team profile, tool-using AI or MCP support comes into scope, and whenever either standard publishes a new version.
