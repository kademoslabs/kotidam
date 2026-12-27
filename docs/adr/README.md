# Architecture decision records

Each significant decision about Kotidam is recorded here as a short, numbered document, so that anyone can see what was decided, why, and what would make us revisit it.

- Start a new record from [the ADR template](../templates/adr.md).
- Number records in sequence and never reuse a number.
- Do not rewrite an accepted record. Write a new one and mark the old one as superseded.

| ADR | Decision | Status |
|---|---|---|
| [ADR-001](ADR-001-project-name.md) | The project is named Kotidam | Accepted |
| [ADR-002](ADR-002-licensing.md) | Apache-2.0 for code, CC BY-SA 4.0 for guidance content | Accepted |
| [ADR-003](ADR-003-public-and-private-docs.md) | Which planning documents are public | Accepted |
| [ADR-004](ADR-004-python-toolchain.md) | Python through uv, in a project virtual environment | Accepted |
| [ADR-005](ADR-005-local-web-ui-and-cli.md) | A browser UI served from loopback, plus a CLI | Accepted |
| [ADR-006](ADR-006-technology-baseline.md) | Technology baseline and dependency budget | Accepted |
| [ADR-007](ADR-007-standards-pinning-and-identifiers.md) | Standards are pinned, checksummed and fully qualified | Accepted |
| [ADR-008](ADR-008-assurance-target.md) | ASVS level 2 with AISVS level 2, tracked in a control matrix | Accepted |
| [ADR-009](ADR-009-supported-platforms.md) | Supported platforms and reference machine | Accepted |
| [ADR-010](ADR-010-sign-in-and-sessions.md) | One-time sign-in link and header-carried sessions, no cookies | Accepted |
| [ADR-011](ADR-011-ui-without-a-build-step.md) | The M1 UI has no build step (supersedes part of ADR-006 for M1) | Accepted |
| [ADR-012](ADR-012-deterministic-applicability-rules.md) | Applicability is decided by fixed rules; uncertainty stays visible | Accepted |
| [ADR-013](ADR-013-optional-local-ai-assistant.md) | The AI assistant is optional, local, tool-less and checked | Accepted |
| [ADR-014](ADR-014-design-diagram-format-and-editor.md) | Designs are a small versioned graph, edited without new dependencies | Accepted |
| [ADR-015](ADR-015-threat-suggestions-and-review.md) | Threats are suggested by fixed rules, decided by people, re-opened on change | Accepted |
| [ADR-016](ADR-016-scanner-sandbox-and-tool-broker.md) | Scanners run from a fixed list, on a private copy, in a sandbox with no network | Accepted |
| [ADR-017](ADR-017-findings-and-imported-results.md) | Scanner results are untrusted input, stored as bounded findings, never proof | Accepted |
| [ADR-018](ADR-018-finding-decisions.md) | People decide about findings with a reason; decisions come back when facts change; nothing is merged automatically | Accepted |
| [ADR-019](ADR-019-evidence-view-and-ai-explanation.md) | The evidence view keeps no code; the AI may explain a finding and may not judge it | Accepted |
| [ADR-020](ADR-020-lessons-recommendations-and-tutor.md) | Lessons are fixed text chosen by fixed rules; the AI tutor was measured and is not shipped | Accepted |
| [ADR-021](ADR-021-interface-and-themes.md) | One stylesheet built on named tokens, with a light and a dark theme the person chooses | Accepted |
| [ADR-022](ADR-022-editor-integration-deferred.md) | No editor extension yet; the command line and standard file formats are the integration | Accepted |
| [ADR-023](ADR-023-release-gate.md) | The release gate is a fixed set of rules with three outcomes, and reads no AI output | Accepted |
| [ADR-024](ADR-024-assurance-record.md) | The assurance record is one checksummed file of facts, not a score and not a signature | Accepted |
| [ADR-025](ADR-025-release-integrity-and-offline-install.md) | Releases are repeatable and checksummed, with a list of parts and an offline bundle; not yet signed | Accepted |
| [ADR-026](ADR-026-local-only-deployment.md) | Kotidam stays a single-person, local tool; team use and active scanning are later work | Accepted |
| [ADR-027](ADR-027-brand-in-the-interface.md) | The interface carries the project's own mark and colours (extends ADR-021) | Accepted |
| [ADR-028](ADR-028-distribution.md) | Distributed through the Python Package Index and as self-contained packages for three systems | Accepted |
| [ADR-029](ADR-029-security-log-and-recorded-exceptions.md) | Security events in the audit trail, visible sessions, and exceptions written down | Accepted |
| [ADR-030](ADR-030-model-approval-and-input-screening.md) | One approved model file, a check it must pass, and screening of what is sent to it | Accepted |
| [ADR-031](ADR-031-what-version-1-promises.md) | What version 1.0 promises (stable data, commands and files) and what it does not (an independent review) | Accepted |

"Accepted" means accepted by the maintainer. Review by a second person is still pending for every record.
