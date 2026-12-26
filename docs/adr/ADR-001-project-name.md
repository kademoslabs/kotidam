# ADR-001 — The project is named Kotidam

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

The planning documents were drafted under the working name SecDevAtlas, while the repository, README and branding already used Kotidam. Two names for one project confuse contributors and users.

## Linked research and evidence

Research item R0.1 (name clearance) is still open. No search of package registries or trademark registers has been completed for Kotidam.

## Options and trade-offs

- Keep SecDevAtlas: matches the early drafts, but not the repository or the branding.
- Use Kotidam: matches everything already published.

## Decision and rationale

The project is named Kotidam, with repository and package name `kotidam`. All planning documents use this name.

## Security, privacy, usability and licensing consequences

One consistent name for the repository, the command-line tool and the package makes installation easier to explain. A naming conflict found later would force a rename of the package and the command.

## Derived requirements, backlog and acceptance tests

- Complete R0.1 for Kotidam: GitHub namespace, PyPI, npm and relevant trademark registers.
- No planning document refers to the old working name.

## Revisit triggers and rollback strategy

Revisit if R0.1 finds a conflicting project, package or trademark. Until the first package release, a rename costs only documentation changes.
