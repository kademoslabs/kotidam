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
| macOS (Apple silicon) | Supported for everything except running scanners (import only). Test suite and first start confirmed on one Mac; see the update below |
| Windows without WSL2 | Supported for everything except running scanners (import only, or use WSL2). Test suite and first start confirmed on one Windows machine; see the update below |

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

## Update, cross-platform pass (after M3)

The code was reviewed for assumptions that hold only on Linux, and changed where they were found:

- **Line endings.** `.gitattributes` stops Git rewriting line endings on checkout. Without it, a Windows checkout changes the bytes of the pinned standards and migrations, and their checksum verification fails.
- **Private data folder on Windows.** Windows has no owner-only permission bits. Kotidam does not read or change Windows access lists; it requires the data folder to be inside the user's own profile folder, which Windows keeps private, and refuses a folder elsewhere. This is weaker evidence than the check on Linux and macOS, and is stated as such.
- **Port check on Windows.** The "is this port free" test no longer uses an option that, on Windows, lets a program bind a port already in use.
- **Output encoding.** The command line prints UTF-8 on every system, so an export sent to a file on Windows does not stop on characters the older Windows encoding cannot represent.
- **`kotidam stop` on Windows** ends the server at once instead of asking it to finish. SQLite is designed to survive that; leftover run files are removed by the stop command.
- **Running scanners** stays Linux-only ([ADR-016](ADR-016-scanner-sandbox-and-tool-broker.md)). Elsewhere the Checks page says why and importing works.

Results of the first runs on real machines (the steps are in [development setup](../development-setup.md#testing-on-macos-and-windows)):

| Machine | Automated tests | By hand |
|---|---|---|
| Mac, Apple silicon (MacBook Pro 16-inch, 2023), Python 3.14.11 | 348 passed, 28 skipped, 0 failed | `kotidam start` created the data folder and database, the browser opened, the sample project and a design were displayed |
| Windows 11, without WSL2, Python 3.14.11 | First run: 341 passed, 33 skipped, 2 failed. Both failures were test expectations (a Windows exit code and path separators), fixed in the next commit | The browser opened and the sample project and a design were displayed (operator's report) |

Every skip is a Linux-only feature (the scanner sandbox, the no-network journey), a permission-bit test that does not apply, or the optional browser tests.

Not yet confirmed on either machine: importing a results file on the Checks page, `kotidam stop` followed by a restart, and the optional real-browser tests. One machine of each kind was tried.
