# What works where

This page lists what Kotidam can do, where each capability has been tested, and its limits. It is updated with every release. Where something is untested, it says so.

Version described: **1.0.0**, 27 December 2026.

## Systems

| System | Status |
|---|---|
| Linux x86-64, including WSL2 | **Reference system.** Every change runs the full test suite here on Python 3.12, 3.13 and 3.14, including the tests with the network removed, the scanner sandbox and the real browser |
| macOS (Apple silicon) | Supported for everything except running scanners. The test suite runs here on every change with one Python version, and the self-contained package is built and used. No browser tests |
| Windows (x86-64, Windows Server 2022 in CI) | Supported for everything except running scanners. The test suite runs here on every change with one Python version, and the self-contained package is built and used. No browser tests |
| macOS on Intel, Linux on ARM | Untested. No self-contained package; `pip` should work |
| Anything else | Untested |

Browsers: automated tests drive Chromium, Firefox and WebKit (the engine of Safari) on Linux, and run axe-core's WCAG 2.2 A and AA rules on every page in both themes. Safari itself, and browsers on macOS and Windows, are untested. The real Dark Reader extension was checked once by hand in Chromium and left the pages alone. No screen reader has been used.

## Capabilities

"Tested" means covered by automated tests that run on every change on the reference system.

| Capability | State | Limits |
|---|---|---|
| Local web application, one-time sign-in, sessions | Tested | One person, one computer. Plain HTTP on the loopback address only; it refuses to listen anywhere else |
| No connection to the internet while running | Tested with a connection recorder and inside an empty network namespace | Applies to Kotidam. A scanner or model you install is a separate program |
| OWASP ASVS 5.0.0 and AISVS 1.01 catalogue | Tested; files checksummed | English only. Other standards are not included |
| Questionnaire and applicability rules | Tested | The rules are the project's own reading of the standards, reviewed by one person |
| Recording what is met, with evidence | Tested | Kotidam records a pointer to your evidence. It does not check the evidence |
| Search in plain words | Tested | Keyword search with synonyms. No semantic search |
| Design diagrams and threat suggestions | Tested, including in a real browser | Suggestions come from 21 fixed rules; they are prompts for thought, not a complete analysis |
| Importing scan results (SARIF 2.1.0, CycloneDX JSON) | Tested, including hostile and damaged files | Files up to 20 MB |
| Running Gitleaks, Semgrep and Trivy in a sandbox | Tested on Linux with the real tools where installed | **Linux only.** You install the scanners. Semgrep runs Kotidam's own four Python rules only |
| Decisions about findings, and re-opening them | Tested | A finding that moves to another line appears as new; Kotidam suggests the earlier one, and you confirm |
| Lessons, exercises and quizzes | Tested | Python and TypeScript examples only. Written and reviewed by one person |
| Release check (`kotidam gate`, Review page) | Tested against a table of situations | Checks the record, not the code. One policy per run |
| Assurance record with checksum | Tested, including damaged and edited files | A checksum, not a signature |
| Backup, restore, update with a safety copy, going back | Tested | Data changes go forward only; going back means restoring the copy |
| Repeatable release build, list of parts, licence notices | Tested: two builds compared in CI | Not signed |
| `pip install kotidam` | The wheel is built, installed and used in CI | Dependencies are resolved by `pip` at install time, so they may be newer than the tested set |
| Self-contained packages (Linux x86-64, macOS arm64, Windows x86-64) | Built twice and compared, then unpacked and used, on each system in CI | **Not signed**: macOS and Windows warn. The Python inside updates only with a new package |
| Installing with no internet | Tested on Linux x86-64 for Python 3.12, 3.13, 3.14 | Bundles for macOS and Windows are not built or tested |
| Optional AI assistant (explains requirements, suggests threats, explains a finding) | Tested with a stand-in model; measured with `gemma4:e2b` | Off by default. Local models only. It cannot decide or change anything. Small models make mistakes |
| A model is checked before the assistant is switched on, and only that exact model file is used afterwards | Tested with a stand-in model; run for real against `gemma4:e2b` on one Linux machine | The check is nine questions. The one model tested **failed** it once in eight runs ([list of tested models](../security/ai-bom.cdx.json)). You can still switch on a model that failed; this is recorded |
| Text that reads like an instruction to an AI model is not sent to it | Tested | Fixed rules in English. A reworded instruction passes them; the reply is still checked |
| Light and dark themes | Tested: contrast computed, choice remembered | Not checked with a recolouring extension installed |

## Not available

| | |
|---|---|
| Shared or team use, accounts, roles, single sign-on | Not built. Kotidam must not be exposed to a network by changing its address; that would remove protections it relies on. See [ADR-026](adr/ADR-026-local-only-deployment.md) |
| Scanning running applications, APIs or cloud accounts | Not built. See [ADR-026](adr/ADR-026-local-only-deployment.md) |
| AI tutor for the lessons | Built, measured and left out. See [ADR-020](adr/ADR-020-lessons-recommendations-and-tutor.md) |
| Editor extension | Not built. See [ADR-022](adr/ADR-022-editor-integration-deferred.md) |
| Signed releases, native installers | Not done. See [ADR-028](adr/ADR-028-distribution.md) |
| Certification or a compliance statement of any kind | Kotidam does not and will not issue one |

## How the project keeps this honest

- A capability is listed as tested only when a test for it runs on every change.
- Kotidam's own security position, with every requirement not yet verified, is in [security/](../security/README.md).
- No independent security review has taken place. Version 1.0 promises stable data, commands and files ([ADR-031](adr/ADR-031-what-version-1-promises.md)); it does not promise that someone outside the project has checked the security.
