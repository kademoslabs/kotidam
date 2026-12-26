# ADR-004 — Python through uv, in a project virtual environment

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Development machines ship different Python versions, and some are past end of life (the first development machine has Python 3.10, which stopped receiving security fixes in October 2026). Installing packages into the system Python is hard to reproduce and can break the operating system's own tools.

## Linked research and evidence

- Python support status checked on 26 December 2026: 3.14 receives bug fixes until October 2027 and security fixes until October 2030.
- uv: <https://docs.astral.sh/uv/>, release 0.14.0 at the time of writing.

## Options and trade-offs

- System Python with pip: nothing to install, but version and packages differ per machine.
- pyenv with venv and pip-tools: works, but three tools and slower installs.
- uv: one tool that installs Python itself, creates the virtual environment and locks dependencies.

## Decision and rationale

- Python is installed and managed by **uv**. The system Python is never used.
- The development version is pinned in `.python-version` (currently 3.14).
- All work happens in a project virtual environment at `.venv/`, which is excluded from version control.
- Nothing is installed into the system or user Python.

Setup steps are in [development setup](../development-setup.md).

## Security, privacy, usability and licensing consequences

- Every contributor runs the same interpreter version, so results are reproducible.
- A supported interpreter receives security fixes.
- The uv installer is downloaded from a version-pinned URL and read before it is run.
- uv downloads Python builds from the network during setup. This is a development-time step and does not affect the runtime rule of no outbound connections.

## Derived requirements, backlog and acceptance tests

- `.venv/` is ignored by git.
- CI uses the same pinned Python version.
- Supported Python versions for end users are 3.12, 3.13 and 3.14, tested in CI (see ADR-006). Dependencies are locked with hashes in `uv.lock`.

## Revisit triggers and rollback strategy

Revisit when the pinned version leaves bug-fix support, or if uv becomes unmaintained. The fallback is the standard `venv` module with a pinned requirements file.
