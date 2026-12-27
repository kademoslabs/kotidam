# Kotidam — development milestone plan

**Version:** 0.1 | **Date:** 26 December 2026 | **Status:** the plan as first written, kept for reference

> **Where the project stands (27 December 2026, version 0.6.0).** Milestones M0 to M6 have been built for the local, single-person product. Some choices differ from this plan, each with a decision record: for example the interface is plain HTML and JavaScript, not React ([ADR-011](adr/ADR-011-ui-without-a-build-step.md)); the lesson tutor and editor extension were left out ([ADR-020](adr/ADR-020-lessons-recommendations-and-tutor.md), [ADR-022](adr/ADR-022-editor-integration-deferred.md)); team use and active scanning are deferred ([ADR-026](adr/ADR-026-local-only-deployment.md)).
>
> **Version 1.0.0 was released without the following, which this plan required before 1.0** and which are now the first goals after it ([ADR-031](adr/ADR-031-what-version-1-promises.md)): an independent security review, a second maintainer, a pilot with developers outside the project, and signed releases. See [MAINTAINERS.md](../MAINTAINERS.md) and [What works where](capabilities.md) for the current, tested state. Where this plan and those pages differ, those pages are right.

## Project identity and scope

Kotidam (repository `kotidam`) is an open-source, local-first AI AppSec platform for secure development, ASVS/AISVS requirements, threat modelling, security scanning, evidence-based vulnerability triage, contextual education and continuous assurance. Tagline: Build securely. Learn continuously. Keep your data private.

The existing AppSec Forge project [S1] creates a naming collision; avoid that name. Name clearance for Kotidam has not been completed: check the GitHub organisation/repo namespace, PyPI/npm, UK IPO and other relevant trademark registries in M0 before relying on the name. The GitHub repository exists; no domain has been created. Original code is Apache-2.0. ASVS/AISVS content is CC BY-SA 4.0 [S2–S4], and Kotidam's own plain-language guidance derived from those standards is also CC BY-SA 4.0 (see [ADR-002](adr/ADR-002-licensing.md)). Keep content licences and attribution separate, document adaptations, and review third-party rules, datasets, model weights and redistribution rights before bundling. Do not imply OWASP affiliation.

## Product contract

- One guided project workflow: **Start project → Plan → Design → Check → Fix → Learn → Review**. Show a single next action, with optional expert details; no requirement to understand AI agents, containers or compliance jargon.
- A browser UI on `http://127.0.0.1:8787` and a CLI share one service and data model. No registered domain, cloud account, external LLM API or public website required. Public GitHub hosts source and docs, not user data. Local HTTP is a proposed loopback-only mode; assess local TLS needs separately. Internal team mode requires authenticated trusted TLS, not the local HTTP profile [S5–S8].
- A local single-user installation first; private team mode and verified air-gapped distribution later. A native desktop wrapper, IDE extensions beyond VS Code, cloud connectors and broad scanner coverage are optional follow-ons, not MVP dependencies.
- No runtime external network access by default, no analytics, no remote fallback, no third-party fonts/scripts. Separate explicit update/import operation from project runtime. Local components receive only authorised project-specific minimum context; no raw secrets in AI context. This is a target until tested, not a current privacy guarantee.
- AI optional: core requirements, diagrams, imports, reviews, education and exports work without a model. AI proposes; deterministic policies and humans decide. No unrestricted shell, model-directed arbitrary tool execution, automated suppression or automatic code commits.
- Support only authorised assessment targets; active DAST and cloud access later and opt-in. The initial scanner surface is static analysis and local result import.
- Apply the platform's own ASVS and AISVS controls, threat model, dependency review, secure release process and privacy tests at every milestone, not only at release.

## Architecture decision to validate in M0–M1

| Layer | Proposed local baseline | When to expand |
|---|---|---|
| UI | React + TypeScript + Vite, static bundle served same-origin | Desktop wrapper only if adoption research justifies it |
| API/CLI | Python + FastAPI, Typer or equivalent, modular monolith | Separate services only for proven isolation/scale needs |
| Persistence | SQLite with migrations and FTS5; evidence files in protected data directory | PostgreSQL/pgvector for measured retrieval or multi-user need |
| AI | Local Ollama adapter; evaluate llama.cpp; optional local embeddings | Model/provider adapters after evaluation |
| Jobs | Persistent bounded job state; separate workers | Queue service only if measured need |
| Tool execution | Separate constrained runner; rootless container or stronger sandbox depending OS | Enterprise microVMs if justified |
| Install | One documented launcher, then offline bundle; optional Compose developer path | Supported native installers after testing |

SQLite and FTS5 deliberately replace PostgreSQL/pgvector for the first workstation prototype, not a permanent restriction. Compare semantic retrieval against lexical retrieval before adding embeddings. Do not bundle an unverified model or claim all operating systems work. First reference platform: Linux x86-64; validate Windows/WSL2 and macOS arm64 packaging before advertising support. Use local OS user isolation and a per-install authenticated session; no exposed raw model, database or runner APIs. Never mount the host container socket in the web app. An isolated runner is not automatically a strong sandbox: verify host boundaries on each supported OS.

Core records: Project, Snapshot (commit or immutable digest), StandardVersion, Requirement, ApplicabilityDecision, Threat, Control, Verification, Evidence, ScanRun, Finding, TriageDecision, Lesson, Policy, AuditEvent, ModelRun. Stable identifiers, explicit project scope, versioned schemas and provenance are mandatory. Links form an assurance graph; no graph database needed initially. Requirement applicability is separate from verification and from risk acceptance. Evidence becomes stale when relevant inputs change. An absent scan is not a passing scan.

## Milestone sequence

| ID | Phase / target tag | Dependency | Outcome |
|---|---|---|---|
| M0 | Discovery / 0.0.1 | None | Research, scope, name and architecture decisions |
| M1 | Foundation / 0.1.0 | M0 | Local UI, CLI, requirements catalogue and optional AI |
| M2 | Secure design / 0.2.0 | M1 | Living threat model and verification planning |
| M3 | Verification / 0.3.0 | M2 | Safe scanning and results ingestion |
| M4 | Triage / 0.4.0 | M3 | Evidence-based review and remediation workflow |
| M5 | Enablement / 0.5.0 | M4 | Contextual academy, IDE and simple onboarding |
| M6 | Assurance / 1.0.0 | M5 | Release gates, portable evidence and validated deployment profiles |

M0 is intentionally added before the six original phases. M1–M5 are alpha releases; M4 is the earliest end-to-end pilot, M5 the developer MVP, M6 the first stable release subject to gates. Contextual explanations and usability testing begin in M1, not M5. Milestone numbers, release tags and metrics are proposals, not commitments. Do not schedule dates until M0 establishes capacity, dependencies and feasibility. Independent research spikes can overlap; production feature work requires the relevant research gate.

## Mandatory research-to-delivery loop (every milestone)

1. Open a research issue with question, decision owner, primary sources, constraints, assumptions, alternatives and measurable acceptance criteria. Review existing projects before writing replacement code.
2. Record exact versions, URLs, retrieval dates, licences and supported operating systems. Use synthetic fixtures only for public CI, research and AI-assisted development. No customer code or sensitive results in GitHub issues or external assistants.
3. Run a small reproducible spike for uncertain claims. Keep inputs, scripts, measurements, failure cases and resource use; a vendor claim alone is not proof.
4. Convert findings into an ADR (architecture decision record), explicit requirements, updated platform threat model and testable backlog. Reject unsuitable dependencies. Research gate: maintainer approval before feature implementation; unresolved high-risk questions block the affected work.
5. Implement thin vertical slices with tests, documentation and local-first default settings. Link issues and PRs to the research record and requirement IDs. Review AI-generated changes as untrusted contributions.
6. Run the milestone exit tests and shared quality gates. Record evidence, remaining risks, scope omissions and decision owner. A failed hard gate blocks tagging; reduce scope rather than silently waive it.

## Shared definition of done (all releases)

- [ ] All milestone acceptance tests pass on declared supported platforms; results and reproducible commands retained.
- [ ] Own threat model and versioned ASVS/AISVS applicability/verification matrix updated; unverified controls explicitly listed. No certification or compliance claim from coverage alone.
- [ ] No unresolved critical/high release-blocking platform security issues; documented lower-risk exceptions have owner, expiry and remediation plan. Privacy boundary failures cannot be waived for a local-only release.
- [ ] Unit, integration, UI and negative security tests pass; dependency and secrets scans reviewed; build provenance and dependency/licence inventory maintained.
- [ ] Default runtime egress tests pass for UI, API, model, runner and dependencies including DNS; blocked attempt recorded as a defect unless intentional and documented. Test actual enforcement, not just telemetry flags. Update mode tested separately.
- [ ] Project isolation, invalid inputs, path scope, model failure and offline behaviour exercised where relevant; no raw secrets or tokens in logs or sample artefacts.
- [ ] README, quickstart, troubleshooting, uninstall/data deletion, upgrade and known limitations reflect actual behaviour. A fresh user can complete the milestone's main workflow without maintainer help.
- [ ] Maintainer review and security review recorded; small project may use peer review for sensitive changes, but no self-approved release exceptions.

## Release metrics and evidence

Baseline in M0, refine only with written rationale: target at least 4 of 5 pilot users completing the primary workflow without help; median first useful result under 10 minutes after dependencies are present; separately report full install time including model downloads. Use a named reference machine and fixed synthetic project, log latency, RAM, disk and failure rate. Report model and scanner version and coverage limits. No silent fallbacks. AI benchmark thresholds in M4/M5 are provisional, not established quality. Use held-out labelled fixtures and retain abstentions in denominators. Report sample size and uncertainty; do not represent benchmarks as real-world guarantees. No individual developer rankings or punitive finding-count metrics.

## Source register (initial desk research, 26 December 2026)

- S1 — [AppSec Forge](https://www.appsecforge.com/): existing overlapping project.
- S2 — [ASVS stable releases](https://github.com/OWASP/ASVS/releases): v5.0.0 baseline; prefer tagged artefacts, not bleeding edge.
- S3 — [AISVS stable releases](https://github.com/OWASP/AISVS/releases): GitHub marks v1.01 latest; pin source tag, not unversioned IDs. Verify release and artefact again at implementation.
- S4 — [ASVS repository](https://github.com/OWASP/ASVS) and [AISVS repository](https://github.com/OWASP/AISVS): CC BY-SA 4.0 and identifier conventions; AISVS supplements ASVS, not a replacement.
- S5 — [MDN secure contexts](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Secure_Contexts): loopback browser context is not transport encryption or authentication.
- S6 — [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/): explicit loopback binding; versions before 28 have a documented L2 exposure caveat.
- S7 — [OWASP CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) and [DNS rebinding guidance](https://wstg.owasp.org/latest/15-Client-side/19-DNS_Rebinding/): local web protections.
- S8 — [OWASP Threat Dragon](https://owasp.org/projects/threat-dragon): desktop/local/self-hosted precedent and integration candidate.
- S9 — [Ollama FAQ](https://docs.ollama.com/faq): local-only option and default loopback bind; independently enforce egress.
- S10 — [Semgrep metrics](https://docs.semgrep.dev/metrics): local rules and metrics off; check rule licensing separately.
- S11 — [Trivy restricted-network guide](https://trivy.dev/docs/latest/advanced/air-gap/): offline database, policies and ecosystem network dependencies.
- S12 — [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) and [CycloneDX specification](https://github.com/CycloneDX/specification): interoperable scan and inventory data.
- S13 — [DefectDojo documentation](https://docs.defectdojo.com/): reuse evaluation for import, deduplication and triage.
- S14 — [OWASP AI agent security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html): untrusted context, tool boundaries and evaluation.
- S15 — [OWASP Secure Coding Dojo](https://owasp.github.io/www-project-secure-coding-dojo/) and [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/): education sources; review content licensing.
- S16 — [NIST SSDF](https://csrc.nist.gov/Pubs/sp/800/218/Final) and [OWASP SAMM](https://owaspsamm.org/): secure development and programme maturity.
- S17 — [GitHub creating a repository](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository) and [Open Source Guides](https://opensource.guide/starting-a-project/): repository and community setup.

These sources support initial planning, not completed spikes, dependency audits, trademark clearance or verified installation. Research references such as S1–S17 in planning and decision records refer to this register. Revalidate before implementation.
