# ADR-006 — Technology baseline and dependency budget

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Early drafts proposed an enterprise stack: PostgreSQL with a vector extension, a separate identity server, a policy engine, a task queue and several AI frameworks. A single developer should not have to install that to get security guidance. Each extra component is also something to secure, update and explain.

## Linked research and evidence

Research items R0.3 and R0.6.

- **Search spike** (`spikes/fts5/`): SQLite's built-in full-text search indexed all 627 requirements in about 36 ms into a 340 KiB file; median query time was about 0.06 ms. On 12 queries that use the standards' own vocabulary, the right requirement was in the top five every time. On 8 questions phrased in everyday language, it was in the top five 3 times. The queries were written by the project for this spike; it is a small, non-independent sample.
- **Web spike** (`spikes/local_ui/`): FastAPI served the local profile with no outbound connection. FastAPI brings in `opentelemetry-api`, an interface-only package that sends nothing without an exporter.
- **Not measured:** PostgreSQL with pgvector, any local model, CPU and GPU footprints. No model runtime was installed on the reference machine.
- Python's JSON parser accepted a file nested 50,000 levels deep, so importers must enforce their own depth limit.

## Options and trade-offs

| Concern | Simple option (chosen) | Heavier option | When the heavier option is justified |
|---|---|---|---|
| Storage | SQLite, one file | PostgreSQL | Several concurrent users |
| Search | SQLite full-text search | Vector search with an embedding model | Measured gain on everyday-language questions that query expansion cannot match |
| Sign-in | Local session | Identity server | Team profile |
| Rules | Deterministic rules in code | Policy engine | Organisation-authored policies |
| Jobs | Bounded local workers | Queue service | Measured need |
| AI | One adapter to a local runtime, off by default | Multi-agent framework | Not foreseen |
| Sessions | Opaque server-side tokens | Self-contained tokens (JWT) | Not foreseen for a single service |

## Decision and rationale

- **Backend:** Python, FastAPI, as a modular monolith. Supported Python versions: 3.12, 3.13 and 3.14, all tested in CI.
- **Frontend:** React and TypeScript, built with Vite, shipped as static files inside the Python package.
- **Storage and search:** SQLite with its built-in full-text search. No vector database and no embedding model in the baseline.
- **AI:** optional. One adapter interface; the default is "off". The first real adapter targets a local model runtime on loopback; the choice of runtime and model is left to M1 research (R1.3) because nothing could be measured in M0.
- **Sessions:** opaque tokens held by the server.
- **Dependency budget:** as set out in [the dependency register](../dependencies.md).

SQLite search is fast and exact when the user's words match the standard. Its weakness on everyday-language questions is real and is recorded, not hidden: M1 must compare synonym expansion against local embeddings before any embedding model is added.

## Security, privacy, usability and licensing consequences

- One process and one data file: fewer open ports, fewer credentials, simpler backup and deletion.
- No database server or model is needed to start.
- User search text is never interpreted as query syntax (tested).
- Opaque sessions make ASVS chapter V9 (self-contained tokens) not applicable.
- `opentelemetry-api` must never be joined by an exporter package; the egress tests guard this.

## Derived requirements, backlog and acceptance tests

- M1: R1.3 measures lexical search with synonym expansion against local embeddings on at least 30 independently labelled questions.
- M1: importers enforce size, depth and time limits themselves.
- M1: an import-layering check so the core never depends on the web framework, database driver or model.

## Revisit triggers and rollback strategy

Revisit storage for a team profile; revisit search if R1.3 shows embeddings are needed; revisit FastAPI if its dependency set grows a network-capable component. The core's independence from these choices keeps each swap contained.
