# ADR-011 — The M1 browser UI is plain HTML, CSS and JavaScript modules with no build step

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

ADR-006 named React, TypeScript and Vite for the UI. Building that needs Node.js and several hundred npm packages on every contributor's machine and in CI, and either a build step for anyone installing from source or built files committed to the repository. The M1 UI is five screens. Easy adoption and a small supply chain are stated priorities.

## Linked research and evidence

Research item R1.5. The UI lives in `src/kotidam/web/ui/` (about 500 lines). `tests/test_web.py` checks that it references nothing external and never inserts text as HTML.

## Options considered

1. **React, TypeScript and Vite** as in ADR-006. Good for a large UI; adds a second toolchain, a second lockfile and a second audit before any feature exists.
2. **Plain ES modules served as they are.** Chosen for M1.
3. **Server-rendered HTML templates.** No script needed, but would require cookies and forms, which conflicts with ADR-010.

## Decision

The M1 UI is written as plain HTML, CSS and JavaScript modules, shipped inside the Python package and served unchanged. Pages are built with a small helper that creates elements and text nodes; no text is ever parsed as HTML. There are no npm dependencies. This supersedes the UI line of ADR-006 for M1 only.

## Consequences and risks

- `git clone`, `uv sync`, `uv run kotidam start` works with no Node.js.
- The wheel contains exactly the files in the repository; there is no generated bundle to trust.
- There is no type checking of the UI code and no component library. This will hurt as the UI grows: the threat-model diagrams of M2 are the likely breaking point.
- The UI has no automated browser test yet. That gap is recorded in the M1 exit record.

## Revisit when

M2 design work starts (diagram editing), the UI passes roughly 1,500 lines, or a second regular UI contributor joins. At that point re-evaluate ADR-006's original choice.
