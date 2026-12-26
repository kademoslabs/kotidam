# ADR-014 — Designs are a small versioned graph, edited in the browser without new dependencies

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Milestone M2 needs a diagram of an application: its parts, the data moving between them and the trust boundaries. It must be editable by someone who has never drawn a data-flow diagram, work offline, respect the strict content security policy, and be safe to import from a file.

## Linked research and evidence

Research items R2.1 and R2.3. Code: `src/kotidam/core/design.py`, `core/design_exchange.py`, `core/design_templates.py`, `web/ui/design.js`. Tests: `tests/test_design.py`, `tests/test_design_web.py`. Hostile files: `fixtures/adversarial/designs/`.

## Options considered

1. **Embed OWASP Threat Dragon.** Mature, but brings a JavaScript build chain and a file format tied to a drawing library.
2. **Use pytm models.** A model is a Python program; importing one would run untrusted code.
3. **React Flow canvas.** Good editor, but needs React and a bundler, which ADR-011 postpones.
4. **Our own small JSON graph and an SVG editor in plain JavaScript.** Chosen.

## Decision

- A design is one JSON document, `schema_version` 1: **elements** (person, service, data store, outside service, AI model), **boundaries** and **flows**. Security-relevant facts are three-valued: yes, no, unknown.
- Unknown fields are refused. Nothing in a design can name a file or an address; only identifiers inside the document are followed. Limits: 512 KiB, 100 elements, 30 boundaries, 300 flows.
- The *meaning* of a design (everything except names, notes and positions) has a SHA-256 fingerprint, so a tidy-up is distinguishable from a design change.
- Snapshots are numbered, unchangeable copies. Any two can be compared.
- Three starter designs (web application with an API, service shared by several customers, application with an AI assistant) and an empty page.
- The editor draws SVG through a helper that only sets attributes and text. Parts can be dragged or moved with arrow keys; every fact is edited through a form with plain-language questions.
- Import and export use Kotidam's own JSON. Exports include the threat review for reading; imports take the diagram only, and reviews must be made again. Markdown export is a readable summary.
- Threat Dragon and OpenAPI import are **not** built in M2.

## Consequences

- No new runtime dependency and no change to the content security policy.
- People with existing Threat Dragon models must redraw them for now.
- The editor is simple. It has undo and redo, a "Tidy up" layout and a warning before unsaved work is lost, but labels can still overlap in crowded diagrams. It is expected to be revisited with the wider UI redesign.
- A future schema change needs a converter, applied to stored designs and snapshots.

## Reversal conditions

Revisit if users ask for Threat Dragon exchange and its format is validated against real files, or if the UI moves to a component framework (ADR-006/011), at which point a library canvas may replace `design.js` without changing the stored format.
