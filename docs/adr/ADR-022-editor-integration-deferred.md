# ADR-022 — No editor extension yet; the command line and standard file formats are the integration

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

The milestone plan lists an optional VS Code extension, to be built only if research shows it can be done with local authentication, project scope, no telemetry and minimal permissions, and allows it to be deferred "if it adds unacceptable privacy/UX complexity". Kotidam's page opens only through a one-time link and keeps its session in one browser tab (ADR-010).

## Linked research and evidence

Research item R5.4. No prototype was built; the decision rests on the analysis below.

## Options considered

1. **Build a VS Code extension now.**
2. **Offer the lessons and the guided path on the command line, and rely on SARIF export for showing findings in an editor.** Chosen.

## Decision

No editor extension in this milestone.

- An extension would be a second client of the local service. It needs its own way to sign in, and a session token stored where editor extensions keep secrets. That is a new trust boundary: other extensions run in the same editor process family, and the one-time-link design gives no long-lived credential today on purpose.
- It brings a second language, toolchain and release channel (a marketplace listing under a publisher account), and would be the first Kotidam component distributed outside the repository. None of that can be tested on the claimed platforms with what the project has now.
- It does not remove a step for a first-time user, which is what this milestone is for.

What exists instead:

- `kotidam learn`, `kotidam learn show <id> [--language python|typescript]` and `kotidam learn for <project>` print lessons in any terminal, including an editor's.
- `kotidam next <project>` prints where a project stands and the next step.
- `kotidam scan export <project> --format sarif` writes findings in a format that existing editor tools for SARIF can open. Kotidam does not ship or recommend a particular one.

No snippet of the user's code is sent anywhere by any of these.

## Consequences

- Findings do not appear as marks in the editor through Kotidam itself.
- No new credential, permission or distribution channel was added.

## Revisit when

Users ask for it and a design exists for a scoped, revocable local credential; the decision would then need its own threat model entries and tests before any code is written.
