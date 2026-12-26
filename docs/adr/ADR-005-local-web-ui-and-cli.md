# ADR-005 — A browser UI served from loopback, plus a CLI

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Kotidam must be easy to start and must need no account, domain or cloud service. It also needs diagrams and dashboards, which are awkward in a terminal. A service on `127.0.0.1` is reachable by any web page in the user's browser, so "local" does not mean "safe".

## Linked research and evidence

Research item R0.3. Spike: `spikes/local_ui/`, with 40 tests.

- The page opens on `http://127.0.0.1:8787` with no account and no public DNS name.
- Requests with an unexpected `Host` are refused (8 variants tested); cross-origin writes are refused (6 variants).
- The server refuses to start on `0.0.0.0` or any non-loopback address, and was not reachable through the machine's network address.
- No outbound connection was attempted while serving, and the UI works inside a network namespace that has no network at all.
- Not prototyped: a desktop wrapper. Not tested: Windows, macOS, real browsers other than through HTTP clients.

## Options and trade-offs

| Option | Install effort | Diagrams and dashboards | Security surface |
|---|---|---|---|
| CLI only | Lowest | Poor | Smallest |
| Local web UI plus CLI | Low: one package, UI files shipped inside it | Good | Browser boundary must be defended |
| Desktop wrapper (Electron, Tauri) | Higher: per-platform installers, signing, updates | Good | Adds a browser engine and an update channel |

## Decision and rationale

Kotidam provides a browser UI served by the local service on the same origin as its API, and a CLI that uses the same service and data. A desktop wrapper is deferred until adoption research shows it is needed.

The spike showed that the browser boundary can be defended with a small number of testable controls, and this option gives the richest interface for the least installation effort.

## Security, privacy, usability and licensing consequences

- The local security profile is mandatory: loopback-only bind, exact `Host` allowlist, `Origin` check and CSRF token on writes, strict Content-Security-Policy, no CORS, no API documentation endpoints.
- Plain HTTP on loopback is a documented exception to the TLS requirements (see `security/controls/asvs-5.0.0.yaml`, `V12.1`).
- The built UI is shipped inside the Python package, so users do not need Node.js.

## Derived requirements, backlog and acceptance tests

- Carry the spike's negative tests into the product in M1 and keep them in CI.
- M1: session bootstrap, CSRF token, cookie attributes on a loopback origin (R1.4).
- M1: a build check that the UI bundle contains no external URL.

## Revisit triggers and rollback strategy

Revisit if pilot users cannot complete the install-and-open step unaided, or if a browser changes how loopback origins are treated. A desktop wrapper could reuse the same service unchanged.
