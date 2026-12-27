# ADR-026 — Kotidam stays a single-person, local tool; team use and active scanning are later work with their own gates

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

The milestone plan lists a private team profile and integrations that test running systems (DAST, API and cloud scanning) as conditional: to be built only if separately approved and independently validated, and "not required to label the workstation product stable". It also says a team server must not be made "by changing loopback binding alone".

## Linked research and evidence

Research items R6.4 and R6.5. No prototype was built for either; the decision rests on the analysis below and on the existing threat model.

## Options considered

1. **Add a "listen on the network" setting.** Trivial to build and unsafe: see below.
2. **Build a team profile now.**
3. **Keep the local profile only, and say what a team profile would need.** Chosen.

## Decision

**Team use: not built.**

Kotidam's protections assume one person on one computer:

- sign-in is a one-time code printed in that person's terminal, not an account;
- there is one user, so there are no roles, and "owner" of a risk is a typed name;
- traffic is plain HTTP, acceptable only because it never leaves the machine;
- data is one SQLite file protected by the operating system's file permissions;
- scans read a folder on the same machine.

Opening the listening address would expose all of this to a network with none of the controls a shared service needs. So:

- Kotidam refuses any address that is not loopback. There is no setting to change this, and a test checks the refusal.
- A team profile would be a separate deployment with its own threat model and control matrix, and at least: real accounts and authentication, roles, authorisation checked per project for every route and every search, trusted TLS, sessions suited to a network, a database built for concurrent users, an audit trail tied to verified identities, and tests that one team's data cannot reach another's.
- None of that will be enabled piecemeal.

Until then, teams can share a project's state as an assurance record (ADR-024) reviewed in their own repository, and move whole installations with backup and restore.

**Testing running systems: not built.**

- Everything Kotidam runs today reads files in a private copy with the network off. A tool that sends requests to a running application or a cloud account can do damage, and can be pointed at something its user has no right to test.
- Such an integration needs, before any code: proof of authorisation for each target, limits on scope enforced by the tool and not by good intentions, a sandbox that allows exactly the intended connections, and independent review.
- Results from such tools can already be imported as SARIF.

**Also not built**, for the reasons in their own records or because no one has asked: a restricted MCP server, native installers, more standards.

## Consequences

- Kotidam is not suitable as a shared team server, and the documents say so.
- Two people cannot work on the same project at once.
- The stable release, when it comes, is of the workstation product only.

## Revisit when

A team with a concrete need is willing to help test a team profile, and a second maintainer can review it. Each item above then gets its own research, threat model and acceptance tests.
