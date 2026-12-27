# Dependency and licence register

Every dependency needs a reason to exist. This register records what each one is for, its licence and whether it talks to the network. It is reviewed before each release against `uv.lock`.

Last reviewed: 27 December 2026. `uv audit` reported no known vulnerabilities in the locked set.

## Dependency budget

- A runtime dependency is added only when writing the code ourselves would be riskier or clearly more work than maintaining the dependency.
- Each addition is reviewed for licence, maintenance, transitive dependencies, telemetry and update checks.
- Versions are locked in `uv.lock` with hashes. Updates arrive through reviewed pull requests after a seven-day cool-down.
- **Remediation time frames** for a dependency with a publicly known vulnerability that affects Kotidam: critical or high within 7 days, medium within 30 days, low at the next release.

## Runtime (shipped with the package)

| Package | Purpose | Licence | Network behaviour |
|---|---|---|---|
| PyYAML | Read the control matrix files, using the safe loader only | MIT | None |
| FastAPI (with Starlette, Pydantic, pydantic_core, annotated-types, annotated-doc, typing-inspection) | Web framework for the local API; Pydantic validates every request body and import file | MIT; BSD-3-Clause (Starlette) | Listens only where told to. No outbound connection observed in the egress tests |
| opentelemetry-api | Pulled in by FastAPI. Defines tracing interfaces only; with no exporter installed it records and sends nothing | Apache-2.0 | None observed. **To watch:** an exporter package must never be added |
| uvicorn (with click, h11) | Runs the web application | BSD-3-Clause; MIT (h11) | Listens on the loopback address given |

## Development only (never shipped)

| Package | Purpose | Licence | Network behaviour |
|---|---|---|---|
| ruff | Formatting and linting, including security lint rules | MIT | None |
| mypy (with mypy_extensions, pathspec, librt, ast_serialize, typing_extensions) | Static type checking | MIT; MPL-2.0 (pathspec); PSF-2.0 (typing_extensions) | None |
| pytest (with pluggy, iniconfig, packaging, Pygments) | Test runner | MIT; Apache-2.0 or BSD-2-Clause (packaging); BSD-2-Clause (Pygments) | None |
| types-PyYAML | Type information for PyYAML | Apache-2.0 | None |
| httpx (with httpcore, anyio, certifi, idna) | Test client | BSD-3-Clause; MIT (anyio); MPL-2.0 (certifi) | Used in-process by tests only |
| hatchling | Builds the package | MIT | None |

The browser UI has **no** JavaScript dependencies (see ADR-011).

Optional, for the browser tests only (the `browser` group; never installed for users, never shipped): Playwright (Apache-2.0), which downloads browser builds when a developer asks it to, and axe-playwright-python (MIT), which carries the axe-core accessibility checker (MPL-2.0).

## External tools (not Python dependencies)

| Tool | Version | Purpose | Licence | Notes |
|---|---|---|---|---|
| uv | 0.14.0 | Python and dependency management | Apache-2.0 or MIT | Network use at install time only. In CI it is downloaded and verified by SHA-256 |
| Ollama | user-installed, optional | Runs a local language model if the user switches the assistant on | MIT | Never installed, started or updated by Kotidam. Contacted on `127.0.0.1` only; Kotidam never asks it to download a model. See "Models" below |
| Gitleaks | 8.30.1 | Secret scanning in CI; optional scanner for users | MIT | Downloaded in CI and verified by SHA-256. For users: never installed by Kotidam; run in the sandbox if present |
| Semgrep CE | 1.166.0 tested, user-installed, optional | Optional scanner for users | LGPL-2.1 | Never installed by Kotidam. Run as a separate program in the sandbox with Kotidam's own rules (`rules/semgrep`, Apache-2.0); no registry rules are shipped or fetched |
| Trivy | 0.52.2 tested, user-installed, optional | Optional inventory and vulnerability scanner for users | Apache-2.0 | Never installed by Kotidam; its database is never downloaded by Kotidam |
| util-linux (`unshare`, `mount`, `pivot_root`, `setpriv`, `prlimit`) | provided by the operating system | Builds the scanner sandbox on Linux | GPL-2.0 and others | Run as separate programs. Without them, scanning is import-only |
| CircleCI | hosted service | Runs the CI pipeline in `.circleci/config.yml` | Proprietary service | Uses no orbs. Linux, macOS and Windows machines. The workflow for branches uses no secrets; only the two publishing jobs of the tag-triggered release workflow read one restricted context. The machine image tag `ubuntu-2404:current` is not pinned to a dated release |
| GitHub CLI (`gh`) | 2.108.0, pinned and checksum-verified in CI | Creates the draft GitHub release in the `github-release` job | MIT | Downloaded only in that one job, which runs after a person approves. Not used by Kotidam or shipped with it |

## Shipped inside the self-contained packages only

The packages for Linux, macOS and Windows carry a Python so that nothing else needs installing ([ADR-028](adr/ADR-028-distribution.md)). `pip` installs do not include any of this.

| Part | Version | Source | Licence | Notes |
|---|---|---|---|---|
| CPython | The newest 3.13 patch release uv offers when the package is built; recorded in the package's `README.txt` | The python-build-standalone project, installed by uv | PSF-2.0 | Its test suite, graphical toolkit and pip are left out. It does not update itself: a security fix arrives with a new Kotidam package |
| Libraries inside that Python | As built into it | python-build-standalone | OpenSSL (Apache-2.0), SQLite (public domain), zlib, bzip2, XZ (0BSD), Zstandard (BSD-3-Clause), libffi (MIT), Expat (MIT), mpdecimal (BSD-2-Clause), ncurses, libedit | Listed in each package's `THIRD-PARTY-NOTICES.txt`. Kotidam uses OpenSSL only for hashing; it opens no outbound connection |

The exact Python patch version is not pinned by the lock file. Two builds on the same day match byte for byte; a rebuild after uv offers a newer patch release will not.

## Standards content

| Content | Version | Licence |
|---|---|---|
| OWASP ASVS | 5.0.0 | CC BY-SA 4.0 |
| OWASP AISVS | 1.01 | CC BY-SA 4.0 |

See [`standards/README.md`](../standards/README.md).

## Candidates reviewed but not yet adopted

Licences as declared on each project's repository on 26 December 2026. None of these is bundled or redistributed. Each needs its own review before adoption.

| Project | Possible use | Licence | Note |
|---|---|---|---|
| Semgrep CE (engine) | Static analysis, M3 | LGPL-2.1 | Invoked as a separate program, not linked |
| Semgrep community rules | Rule packs, M3 | Custom rules licence | **Redistribution terms must be reviewed before any rule is bundled** |
| Trivy | Dependency scanning and SBOM, M3 | Apache-2.0 | Vulnerability database is downloaded separately |
| Gitleaks | Secret detection, M3 | MIT | |
| Ollama | Local model runtime, M1 | MIT | Model weights each carry their own licence |
| llama.cpp | Alternative local model runtime | MIT | |
| OWASP Threat Dragon | Threat modelling reference, M2 | Apache-2.0 | |
| OWASP pytm | Threat modelling as code, M2 | Not machine-detected; check the repository | |
| DefectDojo | Finding import and deduplication reference, M3–M4 | BSD-3-Clause | |
| OWASP SecurityRAT | Requirements automation reference | Not machine-detected; check the repository | Last pushed August 2025 |
| OWASP Secure Coding Dojo | Education content reference, M5 | Apache-2.0 | |
| OWASP Cheat Sheet Series | Education content, M5 | CC BY-SA 4.0 | Same share-alike handling as the standards |

## Models

Kotidam ships no AI model and downloads none. If you switch the assistant on, the model is one you installed in Ollama.

- **Where to get one.** Install models only from the [Ollama library](https://ollama.com/library) or from the organisation that published the model. Kotidam cannot tell where a model came from.
- **What Kotidam accepts.** Models that Ollama reports as GGUF or safetensors. These formats hold numbers, not program code. Anything else is refused.
- **What Kotidam checks.** That the model answers nine test questions acceptably before it is switched on, and, before every call, that the model file is still the one you approved (by the digest Ollama reports). It does not check a signature, because Ollama models carry none, and it does not scan the file.
- **What the project has tested.** [`security/ai-bom.cdx.json`](../security/ai-bom.cdx.json) lists each model with its digest, licence and result. At present that is one model, and it failed.
- **Running Ollama confined.** Kotidam does not start or confine Ollama. If you want the model isolated from the rest of your computer, run Ollama in a container with no outbound network and publish its port to the loopback address only, for example `docker run --network <an internal network> -p 127.0.0.1:11434:11434 ...` with the model folder mounted read-only once the model is installed. Kotidam needs nothing else from it.

The reasons are in [ADR-030](adr/ADR-030-model-approval-and-input-screening.md).
