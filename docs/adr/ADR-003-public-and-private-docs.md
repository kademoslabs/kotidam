# ADR-003 — Which planning documents are public

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Kotidam is a public repository. Planning began in a private working folder that is excluded from version control. Contributors need to see the direction of the project and how decisions are made, but detailed per-milestone working plans are internal.

## Linked research and evidence

None required; this is a project governance decision.

## Options and trade-offs

- Publish everything: most transparent, but exposes working plans that change often and are not written for a public audience.
- Publish nothing: no direction for contributors.
- Publish direction and decisions, keep working plans private.

## Decision and rationale

Public, under `docs/`:

- the roadmap (`docs/ROADMAP.md`);
- the templates (`docs/templates/`);
- the architecture decision records (`docs/adr/`).

Private, not in version control: detailed milestone plans and working notes.

## Security, privacy, usability and licensing consequences

Public documents must make sense on their own and must not link to private files. No private application data, customer code or sensitive findings may appear in any public document, issue or CI run.

## Derived requirements, backlog and acceptance tests

- No public document links to a private file.
- Each milestone's published outcome is described in the roadmap and release notes.

## Revisit triggers and rollback strategy

Revisit when outside contributors need milestone detail to take part. Publishing more later is easy; un-publishing is not.
