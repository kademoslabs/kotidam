# Architecture

**Status:** baseline agreed in milestone M0. Milestone M1 has built the parts listed under [What exists today](#what-exists-today); everything else is design. Decisions are recorded in the [ADRs](adr/README.md); threats in the [threat model](../security/threat-model.md).

## What Kotidam is

A security workbench that runs entirely on the developer's own computer. A local service provides a browser interface and a command-line tool. The user follows one path:

**Start → Plan → Design → Check → Fix → Learn → Review**

There is no account, no cloud service and no public web address.

## Design principles, in priority order

1. **Security by design.** Kotidam is built to OWASP ASVS 5.0.0 and AISVS 1.01, level 2, and tracks its own conformance in `security/controls/`.
2. **Privacy by design.** Nothing leaves the machine at runtime. This is tested, not promised.
3. **Simplicity by design.** One install command, one process, one data folder. Complexity is added only when it solves a demonstrated problem.
4. **Education by design.** Explanations are part of every step.
5. **AI as an enabler.** Every core workflow works with no AI model. A model can suggest; it cannot decide.
6. **Scanning as verification.** Scanner output is evidence to be reviewed, never proof of compliance.

## Components

```mermaid
flowchart TB
    subgraph user["The user's computer"]
        browser["Browser UI"]
        cli["Command-line tool"]
        subgraph service["Kotidam service (one process, loopback only)"]
            api["Local web boundary<br/>Host and Origin checks, session token"]
            core["Core<br/>projects, requirements, decisions, evidence"]
            catalogue["Standards catalogue<br/>pinned and checksummed"]
            policy["Deterministic rules<br/>applicability, gates, approvals"]
            aiadapter["AI adapter<br/>off by default"]
            broker["Tool broker (from M3)<br/>fixed manifests"]
        end
        db[("SQLite database<br/>and evidence files")]
        model["Local model runtime<br/>(optional, separate process)"]
        runner["Isolated scanner runs<br/>(from M3, no network)"]
    end
    browser -->|HTTP on 127.0.0.1| api
    cli --> api
    api --> core
    core --> catalogue
    core --> policy
    core --> db
    core --> aiadapter
    aiadapter -->|loopback only| model
    core --> broker
    broker --> runner
```

| Component | Responsibility | Must never |
|---|---|---|
| Local web boundary | Accept requests only from the user's own browser and CLI | Listen on a non-loopback address; answer an unknown `Host`; accept a cross-origin write |
| Core | Hold the data model and enforce project scope on every operation | Depend on the web framework, the database driver or the model |
| Standards catalogue | Serve requirement text exactly as published | Parse a file whose checksum does not match; accept an identifier it cannot resolve |
| Deterministic rules | Decide applicability defaults, approvals and release gates | Take a decision from model output |
| AI adapter | Send minimal, redacted context to a local model and validate the reply | Connect anywhere but loopback; fall back to a remote service; give the model tools |
| Tool broker | Run approved scanners with fixed arguments in isolation | Run a command chosen by the model or the user's free text; give a scanner network access |
| Storage | Keep data in one folder owned by the user | Be reachable over the network |

The service is a **modular monolith**: one program, with internal modules that depend on each other in one direction only. It can be split later if isolation or scale requires it.

## Data classification

| Class | Examples | Handling |
|---|---|---|
| **Secret** | Credentials found in scanned code; Kotidam's own install and session secrets | Never logged, never sent to a model, never exported. Redacted before storage where possible. Stored owner-only |
| **Confidential** | The user's source code, architecture, findings, threat models, triage decisions | Stays on the machine. Shared between components only as far as each needs. Project-scoped |
| **Internal** | Audit events, model-run records | Stays on the machine. Contains no secrets. Model-run records are deleted with the project; audit events are kept until the data folder is deleted |
| **Public** | Standards text, lessons, Kotidam's own code and fixtures | No restriction beyond licence terms |

## Privacy modes

| Mode | Status | Network |
|---|---|---|
| **Local runtime** | The only mode in scope until 1.0 | No outbound connection. Inbound on loopback only |
| **Update and import** | Not built. Installing and updating is done by the user's package tool, outside Kotidam; imports read local files only | None from Kotidam |
| **Air-gapped** | Later; claimed only once tested on a disconnected machine | None. Content arrives as verified offline bundles |
| **Private team server** | Not in scope before 1.0. Needs its own threat model | Trusted TLS and real authentication. Never enabled by changing the bind address |

## Trust boundaries

1. **Browser ↔ service.** Any web page open in the user's browser can try to send requests to `127.0.0.1`. The service trusts a request only if the `Host` and `Origin` are its own and the request carries a valid session token in a header that a browser never adds by itself ([ADR-010](adr/ADR-010-sign-in-and-sessions.md)).
2. **Other local users and processes ↔ service and data.** The data folder is owner-only; the session secret is never placed in a URL, log or process argument.
3. **Imported content ↔ core.** Standards packs, diagrams, scan results and repository files are untrusted input: size-limited, schema-checked and never allowed to trigger a network fetch.
4. **Core ↔ AI model.** Everything sent to the model is minimised and redacted. Everything returned is untrusted text until it passes schema and identifier checks. The model has no tools.
5. **Core ↔ scanners (M3).** Scanners are third-party programs run on untrusted code. They get a read-only copy, no network, no credentials and resource limits.
6. **The machine ↔ the internet.** Closed at runtime. Opened only by the explicit update command.
7. **Upstream sources ↔ the repository.** Standards, dependencies and models are pinned and verified before use.

## Roles

The local profile has one human user. Roles still matter because they separate what a person decides from what software may propose.

| Role | Can do |
|---|---|
| Developer (the local user) | Everything in their projects: record decisions, approve or reject suggestions, export, delete |
| AI model | Propose text and classifications for the user to review. Nothing else |
| Scanner | Produce findings for the user to review. Nothing else |
| Reviewer, security champion, auditor | Distinct people in a future team profile; in the local profile the user records which role they act in |

## Capability matrix

| Capability | Browser UI | CLI | AI model | Scanner |
|---|:---:|:---:|:---:|:---:|
| Read project data | Yes, with session | Yes, as the OS user | Only the minimised context it is sent | Only its read-only snapshot |
| Change project data | Yes, with a session token and the application's own Origin | Yes | No | No |
| Approve, suppress or accept risk | Yes (human action) | Yes (human action) | No | No |
| Run a program | No | Only fixed, approved tools | No | No |
| Open a network connection | No | Only the explicit update command | No | No |
| Read files outside the project | No | No | No | No |

## Core records

Project, Snapshot, StandardVersion, Requirement, ApplicabilityDecision, Threat, Control, Verification, Evidence, ScanRun, Finding, TriageDecision, Lesson, Policy, AuditEvent, ModelRun.

Rules that hold across all of them:

- Every record belongs to exactly one project and carries a stable identifier.
- Requirement identifiers are fully qualified by standard and version (`asvs:5.0.0:V1.2.5`).
- Applicability, verification and risk acceptance are three separate facts.
- Evidence is tied to a snapshot and becomes stale when what it relied on changes.
- A missing scan is not a passing scan. An unassessed requirement is not a verified one.
- AI suggestions are stored separately from human decisions.

## Technology baseline

| Layer | Choice | Decision |
|---|---|---|
| Interface | Browser UI served by the local service, plus a CLI | [ADR-005](adr/ADR-005-local-web-ui-and-cli.md) |
| Backend | Python, FastAPI, modular monolith | [ADR-006](adr/ADR-006-technology-baseline.md) |
| Storage and search | SQLite with built-in full-text search | [ADR-006](adr/ADR-006-technology-baseline.md) |
| AI | Optional adapter to a local model runtime | [ADR-006](adr/ADR-006-technology-baseline.md) |
| Standards | Pinned, checksummed, fully qualified identifiers | [ADR-007](adr/ADR-007-standards-pinning-and-identifiers.md) |
| Assurance target | ASVS level 2 with AISVS level 2 | [ADR-008](adr/ADR-008-assurance-target.md) |
| Platforms | Linux x86-64 first | [ADR-009](adr/ADR-009-supported-platforms.md) |

## What exists today

Built in milestones M1 to M6, all inside one Python package (`src/kotidam`), plus one release script:

| Part | Where | What it does |
|---|---|---|
| Command line | `cli.py`, `runtime.py` | `start`, `open`, `stop`, `doctor`, `init`, `projects`, `next`, `learn`, `gate`, `evidence`, `export`, `import`, `design`, `scan`, `backup`, `restore`, `pack`, `ai`, `uninstall` |
| Data folder | `paths.py` | One owner-only folder; refuses to use files other users can read |
| Storage | `storage/` | SQLite with forward-only, checksummed migrations; backup and restore |
| Standards | `standards/`, `core/catalogue_store.py` | Verifies the pinned files and imports them once; a published version is never rewritten |
| Projects and rules | `core/profile.py`, `core/rules.py`, `core/projects.py` | Questionnaire, deterministic applicability rules, decisions, verification, audit events |
| Search | `core/search.py` | Keyword search over requirements with everyday-word synonyms |
| Guidance packs | `core/guidance.py`, `guidance/` | Plain-language help shown beside, never instead of, the standard's text |
| Export and import | `core/exchange.py` | Markdown and JSON; imports are validated as untrusted input |
| Web application | `web/` | Loopback-only API and UI with the local security profile and one-time sign-in |
| AI assistant | `ai/` | Optional explanation by a local model, checked against the catalogue |
| Designs | `core/design.py`, `core/design_templates.py`, `core/design_exchange.py`, `web/ui/design.js` | Versioned data-flow diagrams, snapshots and comparison, safe import and export; see [ADR-014](adr/ADR-014-design-diagram-format-and-editor.md) |
| Threats | `core/threats.py`, `ai/threat_review.py` | Rule-based suggestions, human decisions, links to requirements and planned checks, re-opening on design change, optional labelled AI ideas; see [ADR-015](adr/ADR-015-threat-suggestions-and-review.md) |
| Scan results | `core/scan_formats.py`, `core/findings.py`, `web/ui/checks.js` | Bounded readers for SARIF and CycloneDX, deduplicated findings, honest scan states, inventory, requirement links, export; see [ADR-017](adr/ADR-017-findings-and-imported-results.md) |
| Scanner runner | `runner/`, `core/sources.py`, `rules/` | Fixed adapters for Gitleaks, Semgrep and Trivy, run on a private copy in an unprivileged sandbox with no network (Linux); see [ADR-016](adr/ADR-016-scanner-sandbox-and-tool-broker.md) |
| Decisions about findings | `core/triage.py`, `core/evidence.py`, `core/remediation.py`, `guidance/remediation/` | Review states with required reasons, flags when a decision's basis changes, duplicate suggestions that a person accepts, a live evidence view that stores no code, fixed how-to-fix notes; see [ADR-018](adr/ADR-018-finding-decisions.md) |
| Finding explanation | `ai/finding_explainer.py`, `triage_eval.py`, `evals/triage/` | Optional explanation of one finding by the local model; it cannot decide. Evaluation of duplicates and replies; see [ADR-019](adr/ADR-019-evidence-view-and-ai-explanation.md) |
| Lessons and guided path | `core/lessons.py`, `core/pathway.py`, `guidance/lessons/`, `web/ui/learn.js` | Fixed lessons and exercises with a quiz; lessons suggested from stored facts, never from source code; four project stages and one next step |
| Lesson tutor (not shipped) | `ai/tutor.py`, `tutor_eval.py`, `evals/tutor/` | Kept only to repeat the measurement; it missed its release bar and nothing reaches it |
| Interface | `web/ui/app.css`, `theme.js`, `shell.js`, `help.js` | One stylesheet on named colour tokens, light and dark themes chosen by the person, shared navigation, offline help |

The React and TypeScript front end named in the technology baseline is deferred; see [ADR-011](adr/ADR-011-ui-without-a-build-step.md). Sessions use a header token rather than the cookie described earlier in this document; see [ADR-010](adr/ADR-010-sign-in-and-sessions.md).
| Release check | `core/gate.py`, `web/ui/review.js` | Reads the project's facts and a policy and answers pass, fail or incomplete by fixed rules; reads no AI output; see [ADR-023](adr/ADR-023-release-gate.md) |
| Assurance record | `core/assurance.py` | One checksummed file of scope, standards, decisions, scans, findings and open items, with secrets removed from free text; the gate can run from it with no database; see [ADR-024](adr/ADR-024-assurance-record.md) |
| Release tooling | `scripts/release.py` | Repeatable build, checksums, list of parts, licence notices, offline bundle, and an install test with no network; see [ADR-025](adr/ADR-025-release-integrity-and-offline-install.md) |
