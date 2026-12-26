# ADR-009 — Supported platforms and reference machine

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Claims about platforms must match what has been tested. Isolation, file permissions and network behaviour differ between operating systems, and those are exactly the things Kotidam's security depends on.

## Linked research and evidence

All M0 spikes and tests ran on one machine:

| Reference machine A | |
|---|---|
| Operating system | Linux x86-64 (kernel 6.6) running under WSL2 on Windows |
| Processor | Intel Core i9-12900KF, 24 logical processors |
| Memory | 16 GB available to Linux |
| Graphics | NVIDIA GeForce RTX 4070 SUPER, 12 GB |
| Python | 3.14.11 managed by uv 0.14.0; tests also pass on 3.12 and 3.13 |
| SQLite | 3.55.0 with FTS5 |

Unprivileged network namespaces work on this machine and are used for the egress test.

## Options and trade-offs

Claiming broad support early helps adoption but would be untested. Claiming only what is tested is slower but honest.

## Decision and rationale

| Platform | Status |
|---|---|
| Linux x86-64 | Reference platform. So far tested only under WSL2 |
| Windows through WSL2 | Works for everything in M0; to be confirmed as supported in M1 |
| Linux on bare metal or a virtual machine | Expected to work; untested |
| macOS (Apple silicon) | Untested. Not claimed |
| Windows without WSL2 | Untested. Not claimed |

Performance figures are always reported with the machine they were measured on. Reference machine A is well above a typical laptop, so its timings must not be presented as typical.

## Security, privacy, usability and licensing consequences

- Features that depend on operating-system isolation (scanner runs, egress enforcement) are enabled only on platforms where the isolation has been tested. Elsewhere they fall back to importing existing results.
- CI runs on CircleCI Ubuntu virtual machines, which gives a second Linux environment.

## Derived requirements, backlog and acceptance tests

- M1: run the suite on a bare Linux machine or VM and on a modest laptop; record timings.
- M1: decide whether macOS is in scope and test it before claiming it.
- Add a lower-specification reference machine for performance targets.

## Revisit triggers and rollback strategy

Revisit whenever a platform is added, and whenever a platform-specific isolation mechanism changes.
