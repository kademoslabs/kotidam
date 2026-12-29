# Threat model

**Version:** 0.1 (milestone M0) · **Scope:** the local single-user profile · **Status:** proposed, awaiting independent review

This model is updated whenever a trust boundary, data flow or component changes. Architecture terms are defined in [the architecture document](../docs/architecture.md).

## What we protect

| Asset | Why it matters |
|---|---|
| The user's source code, findings and threat models | Proprietary, and a map of where the user's software is weak |
| Secrets found in scanned code | Directly exploitable |
| The integrity of security decisions | A wrong "verified" or a silent suppression leaves a real weakness in production |
| The integrity of the standards catalogue | A changed or invented requirement misleads every project |
| The privacy promise | Users choose Kotidam because nothing leaves their machine |
| The user's machine | Kotidam runs third-party scanners and parses hostile files |

## Who might attack

| Actor | Capability |
|---|---|
| **A malicious website** open in the user's browser | Can send requests to `127.0.0.1` and try DNS rebinding; cannot read responses across origins unless we let it |
| **A hostile repository or file** the user analyses | Controls source code, comments, file names, scan results and documents, including text aimed at an AI model |
| **Another local user or process** | Can connect to loopback ports and read world-readable files |
| **A compromised dependency, model, scanner, rule pack or update** | Runs with Kotidam's privileges, or feeds it false data |
| **A hostile contributor** | Submits a malicious change or abuses CI |
| **The AI model itself** | Not malicious, but unreliable and steerable by any text it reads |

Out of scope for this profile: an attacker who already controls the user's operating-system account, and network attackers against a server deployment (there is none).

## Data flows

```mermaid
flowchart LR
    web["Other websites<br/>(untrusted)"] -. "forged requests" .-> api
    browser["User's browser"] -->|"1. HTTP, loopback"| api["Kotidam service"]
    cli["CLI"] -->|"2. local call"| api
    files["Imported files and repositories<br/>(untrusted)"] -->|"3. parse"| api
    api -->|"4. read and write"| db[("Data folder")]
    api -->|"5. minimised context"| model["Local model<br/>(optional)"]
    model -->|"6. untrusted text"| api
    api -->|"7. fixed command"| scanner["Scanner<br/>(M3, isolated)"]
    scanner -->|"8. untrusted results"| api
    upstream["Upstream releases"] -->|"9. explicit update only"| api
    api -. "no route at runtime" .-x internet["Internet"]
```

## Threats and controls

STRIDE categories: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

Status: **Spiked** = shown to work in an M0 research spike with tests; **Built** = in the product with tests; **Planned** = required by the named milestone.

### Local web boundary

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-01 | A website uses DNS rebinding to make the browser treat Kotidam as its own origin and read project data | S, I | Answer only exact `Host` values; refuse the rest | — (OWASP testing guidance on DNS rebinding) | Built |
| T-02 | A website submits a forged write request (CSRF) | T | Require the application's own `Origin` on every write; the session token travels in a header a browser never adds by itself; no cookies, no CORS | `asvs:5.0.0:V3.5.1`, `V3.5.3`, `V3.4.2` | Built |
| T-03 | The service is reachable from the network after a configuration mistake | I, E | Refuse to start on a non-loopback address; never offer a "listen on all interfaces" switch | — (basis of the exception to `asvs:5.0.0:V12.2.1`) | Built |
| T-04 | Another local process or user connects to the port | S, I | Session required for every request; one-time code exchanged for a session token held in the browser tab and sent in a header (no cookie); the code travels in the URL fragment, which is never sent to the server, and is kept out of process arguments | `asvs:5.0.0:V7.2.1`, `V6.5.1`, `V14.2.1` | Built |
| T-05 | Hostile text (a finding, a file name, model output) runs as script in the UI | T, E | Strict Content-Security-Policy with no inline code; output encoding; markdown rendered through a safe subset | `asvs:5.0.0:V3.4.3`, `V1.2.1`, `V3.2.2` | Built (UI builds pages from text nodes only); real-browser test open |
| T-06 | The page loads fonts, scripts or images from elsewhere and leaks usage | I | Self-contained UI bundle; policy forbids remote sources; build check for external URLs | `asvs:5.0.0:V14.2.3` | Built |
| T-07 | Interactive API documentation or debug mode exposes internals | I | Documentation endpoints and debug mode disabled | `asvs:5.0.0:V13.4.2`, `V13.4.5` | Built |

### Files and storage

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-10 | An import reads or writes outside the project folder (path traversal, symbolic links) | I, T | Resolve every path and check it is inside the project root; refuse links that leave it | `asvs:5.0.0:V5.3.2` | Partly built: M1 reads only files the user names on the command line; project folder import is M2 |
| T-11 | A huge or deeply nested file exhausts memory or CPU | D | Limits on size, depth and time, enforced by Kotidam and not left to the parser | `asvs:5.0.0:V5.2.1`, `V15.2.2` | Built for M1 inputs (size caps, strict schemas, depth failures caught); scanner inputs M3 |
| T-12 | An imported file makes Kotidam fetch a URL (remote schema, external reference) | I | Parsers never resolve remote references | `asvs:5.0.0:V1.3.6`, `V13.2.4` | Planned M3; fixture ready |
| T-13 | SQL injection through project data or search text | T, I | Parameterised queries only; search text is never interpreted as query syntax | `asvs:5.0.0:V1.2.4` | Built |
| T-14 | Another local user reads the database or secrets | I | Owner-only data folder and files; start-up refuses weaker permissions | `asvs:5.0.0:V13.3.2`, `V14.2.4` | Built |
| T-15 | Secrets end up in logs, exports or sample files | I | Structured logging with redaction; tests search output for secret-shaped text | `asvs:5.0.0:V16.2.5` | Built: no request content, secret or error message is logged; the security log holds kinds and counts only; tested (0.8) |
| T-16 | Unsafe deserialisation of YAML or other formats | E | Safe loaders only; no pickle | `asvs:5.0.0:V1.5.2` | Built for YAML |

### Standards and supply chain

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-20 | Standards content is altered, or a development build is imported by mistake | T | Pin by tag; verify SHA-256 of every file; refuse missing, changed or extra files; assert published requirement counts | `asvs:5.0.0:V11.4.1` | Built |
| T-21 | A requirement identifier is invented, ambiguous or from the wrong version | T | Fully qualified identifiers; strict parsing; every identifier resolved against the catalogue; removed requirements kept as tombstones | — | Built |
| T-22 | A malicious or vulnerable dependency | T, E | Small dependency budget; lockfile with hashes; audit in CI; update cool-down; register of purpose, licence and network behaviour | `asvs:5.0.0:V15.1.2`, `V15.2.1` | Built |
| T-23 | CI is abused to steal secrets or publish a tampered release | T, E | The pipeline holds no secrets, contexts or deploy keys; secrets are not passed to builds of fork pull requests; no third-party pipeline components (orbs); tools are downloaded at pinned versions and verified by checksum | `aisvs:1.01:AC.12.1`, `AC.12.3` | Built; not yet run on CircleCI |
| T-24 | A secret is committed | I | Secret scan of full history in CI; fixtures use one documented fake value | — | Built |
| T-25 | A model, scanner, rule pack or update is tampered with | T, E | Verify by digest or signature before use; approved list; never download at runtime | `aisvs:1.01:C6.1.2`, `C6.1.3`, `C3.1.3` | Built for the model (0.9): the user approves one model file, its digest is compared before every call, a change is refused and recorded, and only data-only formats are accepted ([ADR-030](../docs/adr/ADR-030-model-approval-and-input-screening.md)). **Not possible today: a signature check, since Ollama models carry none.** Kotidam trusts the digest and format Ollama reports |

### AI boundary

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-30 | Text in a repository, document or scan result instructs the model (indirect prompt injection) | T, E | Treat all such text as data; give the model no tools and no authority, so a successful injection can change only a suggestion that a human reviews | `aisvs:1.01:C2.1.3`, `C2.1.6`, `C9.3.5` | Built for the M1 assistant (no tools, no authority, replies validated) |
| T-31 | The model invents a requirement identifier or a source | T | Resolve every emitted identifier against the catalogue and reject the whole answer on failure. Citations are written by the model and checked to be among the requirements retrieved for the question | `aisvs:1.01:C7.4.2`, `C7.1.1` | Identifier checks built. **Citations do not come from retrieval metadata, as AISVS C7.4.2 asks** |
| T-32 | The model's suggestion is taken as a decision (auto-suppression, auto-verification) | E, R | Suggestions and human decisions are separate records; no code path lets a suggestion change a status or a gate | `aisvs:1.01:C9.5.3`, `C9.2.1`, `C7.1.3` | Built for M1 (model output is never written to decision tables) |
| T-33 | Secrets or another project's data reach the model | I | Redact before sending; filter retrieval by project in the query itself | `aisvs:1.01:C8.2.1`, `C5.2.2`, `C9.5.4` | Built (redaction; retrieval limited to the project's standards and level) |
| T-34 | The AI path silently uses a remote service | I | Adapter accepts loopback endpoints only; no remote fallback exists in the code | `asvs:5.0.0:V13.2.4` | Built |
| T-35 | Model output rendered in the UI triggers a request or runs script | I, E | Rendered as text or a safe markdown subset; policy blocks remote loads | `aisvs:1.01:C7.3.3` | Built (rendered as text only) |
| T-36 | Model output is written into trusted knowledge and poisons later answers | T | Model output is never written to the standards or guidance. AI threat suggestions are stored, labelled as unchecked, and are not shown to the model again | `aisvs:1.01:C8.2.3` | Built (0.9); tested |
| T-37 | Runaway generation or repeated calls exhaust the machine | D | Token, time and concurrency limits; an off-switch | `aisvs:1.01:C9.1.2`, `C9.6.1` | Built (0.8): time, size and reply-length limits, at most two calls at once, an off-switch. The off-switch is a command and does not stop a call in progress |
| T-38 | A feature works only with a model, so users are pushed to enable AI | — | Every core workflow has a test that runs with AI off | — | Built |

### Scanner execution and results

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-40 | A scanner, or code it analyses, reads host files or credentials | I, E | Read-only snapshot; no host credentials; no container socket; isolation verified per operating system | `aisvs:1.01:C9.3.1` | Built for Linux (M3): private copy, empty file tree, no capabilities. Tested in `tests/test_runner.py`. Other systems: import only |
| T-41 | A scanner sends code or telemetry out | I | No network for scanner runs, enforced by the operating system, not by a scanner setting | `aisvs:1.01:C9.1.1` | Built (M3): empty network namespace; tested |
| T-42 | Command injection through scanner arguments | E | Fixed manifests; typed arguments passed as a list; no shell | `asvs:5.0.0:V1.2.5` | Built (M3); tested |
| T-43 | A failed, partial or missing scan is shown as clean | T, R | Distinct states for success, partial, failed, cancelled and stale | — | Built (M3); tested for every ending, including a missing database |
| T-45 | A results file is oversized, damaged, or names addresses and paths to fetch | D, I | Size and count limits; nothing fetched or opened; out-of-project paths dropped | `asvs:5.0.0:V5.2.1` | Built (M3); tested |
| T-46 | A secret found by a scanner is copied into Kotidam's records, logs or exports | I | Scanners asked to redact; snippets never stored; all stored text filtered | — | Built (M3); tested. The filter is pattern-based and cannot recognise every secret |
| T-47 | A scanner outlives its scan or leaves a copy of the code behind | D, I | Time limit, cancel, kill-on-parent-exit; copy deleted after every scan | — | Built (M3); tested |
| T-48 | A link placed in the source folder leads the copy outside it | I | Links are never followed; files opened with no-follow | — | Built (M3); tested |
| T-49 | A kernel flaw lets a scanner escape the sandbox | E | None beyond keeping the system updated; no seccomp filter | — | Accepted risk, documented in ADR-016 |
| T-44 | Hostile scanner output (markup, false paths, embedded instructions) | T | Schema validation; treated as untrusted in the UI and in model context | `aisvs:1.01:C9.3.2` | Built (M3): shown as text only, tested in a real browser. Findings are not sent to the model yet |

### Deciding about findings

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-56 | A finding is dismissed without a reason and stays hidden for good | R, T | Fixed states; reason always required; evidence for a false alarm or fix; owner and end date for an accepted risk; the same rules as database constraints; append-only history (ADR-018) | `asvs:5.0.0:V16.3.3` | Built (M4); tested |
| T-57 | A dismissal outlives the facts it was based on | T | Decisions record scan, code fingerprint, tool version, severity and file fingerprint; flagged on expiry, reappearance, higher severity, file change, or a fix a later scan contradicts | — | Built (M4); tested. File change is known only for scans Kotidam ran |
| T-58 | An accepted risk, or an unconfirmed fix, is reported as resolved | R | Separate states in page, counts and exports; a fix is confirmed only by a later finished Kotidam scan; SARIF suppression only for a standing false alarm | — | Built (M4); tested |
| T-59 | Two different problems are merged and one is never reviewed | T | No automatic merging; duplicates marked by a person, never chained, reversible; every sighting kept | — | Built (M4); 25 labelled cases, none merged. Fixtures written by the author |
| T-60 | A path in a hostile results file makes the evidence view show a file outside the project, or a secret | I | Relative paths only, resolved inside the source folder, no final link followed, size and text checks; lines filtered and cut; nothing shown for secret findings; nothing stored (ADR-019) | `asvs:5.0.0:V5.3.2` | Built (M4); tested. The secret filter is pattern-based |
| T-61 | Text in code or a scanner message makes the AI dismiss, downgrade or suppress a finding | T, E | The AI can only explain: explanations are stored apart and nothing reads them to decide; strict reply shape; invented citations refused (ADR-019) | `aisvs:1.01:C9.3.2` | Built (M4); tested with hostile text and a local model. A phrase filter for verdicts is best effort and missed all 12 reworded cases |
| T-62 | Source code shown for an explanation leaves the computer | I | Local model only, off by default; at most eleven filtered lines; none for secret findings | — | Built (M4); tested with the outbound-connection recorder |

### Lessons and the interface

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-63 | A lesson teaches something wrong or unsafe | T | Lessons are fixed files written by the project; requirement text is quoted from the pinned catalogue, never restated; every reference must resolve; Python examples are parsed and one is run | — | Built (M5); tested. **Content not reviewed by a second person** |
| T-64 | A damaged or planted lesson file runs code or breaks the page | T, E | Safe YAML loader, 64 KiB limit, strict shape with unknown fields refused; lessons come only from the installation, never from an upload; shown as text | `asvs:5.0.0:V1.5.2` | Built (M5); tested |
| T-65 | An AI tutor gives unsafe advice that looks as if it came from the lesson | T | The tutor is not shipped: it repeated a planted false lesson on 1 of 34 held-out questions. No route, page or command reaches it | — | Built (M5); a test keeps it unreachable |
| T-66 | Choosing a lesson sends the user's code somewhere, or reads it at all | I | Recommendations use only stored finding, threat and requirement facts | — | Built (M5); tested by making the code readers fail |
| T-67 | Quiz results are used to rank or expose a person | I | One latest score per lesson, on this computer, with no name; not exported; erasable | — | Built (M5); tested |
| T-68 | The theme choice becomes a way to store or leak data in the browser | I | Local storage holds only the word `light` or `dark`; session token stays in tab memory | — | Built (M5); tested in a real browser |
| T-69 | Other software recolours the page until warnings or states cannot be read | T | Own light and dark themes with measured contrast; `darkreader-lock`; colour scheme declared to the browser; states carry words, not colour alone | — | Built (M5); contrast tested. **Not verified with a recolouring extension installed** |

### Release check, records and releases

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-70 | Missing information is read as "nothing wrong", and an unscanned or undecided project passes | T, R | Three outcomes; anything absent, unfinished or out of date is "incomplete" with its own exit code, never a pass ([ADR-023](../docs/adr/ADR-023-release-gate.md)) | — | Built (M6); tested against a table of situations |
| T-71 | A mistyped or hostile policy file quietly weakens the check, or harms the program reading it | T, D | Safe YAML loader, 64 KiB limit, strict shape; unknown settings, wrong types and unknown check names are refused and the check does not run | `asvs:5.0.0:V2.2.1` | Built (M6); tested |
| T-72 | An exception becomes a permanent, invisible waiver | R, E | Each exception needs a reason, an owner and an end date at most a year ahead; it is shown as "excepted" with what it hides, never as a pass; it stops applying after its date | — | Built (M6); tested |
| T-73 | Text from a model, a scanner message or source code changes the result of the check | T, E | The check reads only decisions made by people and records of scans; it does not import the AI code or read the tables holding model output | `aisvs:1.01:C9.2.1` | Built (M6); tested by planting a model's verdict beside an open finding |
| T-74 | A requirement is excluded from a project to get past a policy that requires it | T | A required requirement that is excluded fails the check, by name | — | Built (M6); tested |
| T-75 | An assurance record is edited, or damaged, and then relied on | T | SHA-256 checksum over a canonical form; a file that does not match is refused. **This detects accident, not intent**: whoever can edit the file can recompute the checksum. In a pipeline the control is review of the commit that adds the record | — | Built (M6); tested. **No signature** |
| T-76 | An old record is used to pass a check on newer code | T, R | Records carry their date; the policy sets a maximum age (30 days by default), after which the result is "incomplete"; dates are judged on the day of the check. **The check cannot tell whether code changed since the export** | — | Built (M6); tested. Residual risk accepted and documented |
| T-77 | A record shared outside the team carries a secret someone typed into a reason or note | I | Free text passes through the secret patterns before export; the record says how many pieces were removed; source code and AI text are never included | — | Built (M6); tested. Patterns catch common shapes only |
| T-78 | A release file is swapped for another | T | Repeatable builds, so anyone can rebuild a commit and compare; `SHA256SUMS` and `release.json`; verification refuses unlisted files and paths outside the folder. **Checksums do not show who made a release** | `asvs:5.0.0:V15.1.2` | Built (M6); tested. **Releases are not signed; none is published** |
| T-79 | An offline bundle installs something other than the locked dependencies, or needs the network after all | T | The bundle installs with `--no-index --require-hashes` from its own folder; tested inside an empty network namespace, followed by the whole first-use journey | — | Built (M6); tested on Linux x86-64 only |
| T-80 | An update damages data, or an older program corrupts newer data | T, D | Forward-only, checksummed data changes; a copy is kept before each; an older program refuses newer data without writing | — | Built (M1, M3); upgrade and going back tested in M6 |
| T-81 | Someone makes Kotidam a team server by making it listen on the network | S, I, E | No such setting exists; any address that is not loopback is refused ([ADR-026](../docs/adr/ADR-026-local-only-deployment.md)) | `asvs:5.0.0:V13.4.5` | Built (M1); tested |

| T-82 | The publishing token is stolen and someone uploads a false Kotidam to the Package Index | S, T | The token is in a restricted CircleCI context that only the two publishing jobs read; those run only for a version tag and only after a person approves; the workflow for branches and pull requests has no secrets; secrets are not passed to forked pull requests; the token is limited to this one project ([ADR-028](../docs/adr/ADR-028-distribution.md)) | — | Built (0.7); the workflow's shape is tested. **A long-lived secret remains; the index's secret-free publishing does not support this CI** |
| T-83 | A self-contained package carries a Python or library with a known flaw, and nobody updates it | T, E | Kotidam listens on loopback only and makes no outbound connections, which limits exposure; maintainers watch Python security releases and publish a new version; the package's README and the install guide say that it does not update itself | — | Process only. **Not automated** |
| T-84 | The user's own environment (`PYTHONPATH`, a personal site folder) makes the packaged Kotidam run other code | T, E | The launcher starts Python in isolated mode | — | Built (0.7); tested |
| T-85 | A package leaks details of the computer that built it | I | The build refuses to write a package if any file contains the build folder, the builder's home folder or the source folder | — | Built (0.7); it stopped the first build attempt |
| T-86 | Unsigned packages teach users to click through operating-system warnings | S | Checksums and repeatable builds; the guide tells users to check the checksum first and offers `pip` as the route with no warning. **This does not solve the problem; signing does** | — | Open |
| T-87 | Two requests arrive together and both start a scan for one project | D | A database rule allows one running scan per project | `asvs:5.0.0:V2.3.4` | Built (0.8); tested |
| T-88 | Hostile text in a project name or scanner message becomes live markup in the readable assurance record | T | All such text is escaped before it enters the Markdown file | `asvs:5.0.0:V1.2.1` | Built (0.8); tested |
| T-89 | A client claims to be behind an HTTPS proxy and the server believes it | S | Forwarded headers are never trusted; nothing sits in front of Kotidam | `asvs:5.0.0:V4.1.3` | Built (0.8); tested against a real server |
| T-90 | Someone on the computer guesses sign-in codes, or a page keeps sending forged requests, and nothing records it | R | Security log in the audit trail, limited to 30 refusals a minute | `asvs:5.0.0:V16.3.1`, `V16.3.2` | Built (0.8); tested |
| T-91 | A session stays open in a forgotten tab | S | Sessions are listed in Help and can be ended; signing in again ends the tab's earlier session; the page signs out at the idle limit | `asvs:5.0.0:V7.2.4`, `V7.5.2` | Built (0.8); tested |
| T-92 | The audit trail is edited to hide a change | R, T | Database rules refuse updates and deletes. **A program that can write the database file can remove the rules** | `asvs:5.0.0:V16.4.2` | Partly built (0.8) |
| T-93 | Text hidden in invisible characters, or a chat marker, changes how a model reads project material | T | Text is made plain before it enters a prompt: look-alikes folded, invisible characters dropped, markers removed. Instructions in plain words: see T-95 | `aisvs:1.01:C2.1.1`, `C2.1.2`, `C2.1.7` | Built (0.8); tested |
| T-94 | Another program on the computer answers in the model's place, or reads what Kotidam sends it | S, I | None. Ollama has no authentication. Harm is limited by redaction, reply checks and the assistant being off by default | `asvs:5.0.0:V13.2.1` | **Accepted without a control** ([ADR-029](../docs/adr/ADR-029-security-log-and-recorded-exceptions.md)); awaiting review |
| T-95 | An instruction written in ordinary words, in a question, a scanner message, a code comment or a design, steers the model | T | Fixed rules read the text before a model call; on a match nothing is sent, the person is told and the call is recorded as blocked. Replies are still checked. **A reworded instruction, or one in another language, passes the rules** | `aisvs:1.01:C2.1.3`, `C11.4.1`, `C11.4.2`, `C12.2.1` | Built (0.9); tested. Partial by nature |
| T-96 | A model that is easily steered, or that ignores the reply format, is switched on | T | Nine test questions before the assistant is switched on; a failure stands for that model file; an override is explicit, recorded and shown. **The one model tested failed once in eight runs** | `aisvs:1.01:C3.2.1`, `C6.1.4`, `C11.1.2`, `C11.1.6` | Built (0.9); tested. Thresholds set from one model |
| T-97 | The model is updated or swapped under the same name and behaves differently from the one checked | T | See T-25: the digest is compared before every call | `aisvs:1.01:C6.1.3`, `C12.5.3` | Built (0.9); tested |
| T-98 | A reply repeats Kotidam's instructions, or a prompt too long for the model is silently cut so that the instructions or the material are lost | I, T | A reply repeating eight words of the instructions is discarded; a prompt over the budget is refused, not shortened | `aisvs:1.01:C7.3.2`, `C2.1.4` | Built (0.9); tested. The budget is counted in characters, not the model's tokens |
| T-99 | The computer's clock is set back, so an older scan looks like the newest and a scan of changed code looks current | T | Scans are ordered by when they were recorded, not by clock time | | Built (1.0.1); tested |
| T-100 | A finding is marked as a duplicate of an undecided one, and so stops blocking a release | T | A duplicate stands where the finding it duplicates stands; undecided if that one is | | Built (1.0.1); tested |
| T-101 | The release check is piped to a program that stops reading, or crashes, and the exit code reads as passed or blocked | T | The check runs to its end and returns its real code; any unexpected error is exit code 2 | | Built (1.0.1); tested |
| T-102 | A backup file changed outside Kotidam switches the AI assistant on, or carries triggers that drop audit entries | T, E | Restore refuses a file whose tables and triggers are not exactly Kotidam's; AI settings are never restored; the restore is written to the audit trail | | Built (1.0.1); tested. Rows in the file are still taken as they are |
| T-103 | A restore or backup fails partway (full disk) and the data is lost or a later start is blocked | D | The new data is built beside the old and swapped in whole; a failed copy leaves no file | | Built (1.0.1); tested with a simulated failure, not a full disk |
| T-104 | Text built to make secret removal slow freezes the server when a result file is imported | D | The patterns are bounded and no longer rescan long runs | | Built (1.0.1); tested. The import still runs on the server's main loop |
| T-105 | A scanned repository carries a scanner's own ignore or settings file, or comments telling it to skip a line, and silences it; the scan is recorded as clean | T | The scanner is not shown its own settings files from the project; skip comments are not honoured; explicit settings paths point at nothing; the scan says which files were set aside | | Built (1.0.1); tested with the real Semgrep, Trivy and Gitleaks. Covers the files and comments known for the tested versions; a new version may read others |
| T-106 | The sandbox shares the host's inter-process memory and session keyring with the scanner | I, T | The sandbox has its own IPC and host-name namespaces and starts with a new, empty session keyring; if the keyring cannot be replaced, nothing is run | | Built (1.0.1); tested on x86-64. The keyring step knows x86-64, ARM64 and RISC-V; on other processors scanners are not run |
| T-107 | A scanner is shown more of the computer than its own files because of how it was installed (a Python inside the home folder, or among the user's other packages) | I | Semgrep is shown only itself, the packages it needs and its Python; a scan that would show the home folder or Kotidam's data does not start | | Built (1.0.1); tested with Semgrep installed both ways |
| T-108 | A scanner rewrites its own vulnerability database so that later scans miss things, and hides the change by resetting size and time | T | The whole data folder is fingerprinted around each scan; a result from a run that changed it is not used; growth of the folder stops the scan | | Built (1.0.1); tested. Detected, not prevented: Trivy needs the folder writable |
| T-109 | Something changes the project folder while it is being copied, so that the copy follows a link out of the project | I | Every folder and file is opened through the folder it was listed in, never through a link | | Built (1.0.1); tested, including 300 runs against a racing writer |
| T-110 | A scanner starts processes without end, or fills the disk with many files under the per-file limit | D | At most 1024 processes and threads; 512 MB of results in total; the scan is stopped beyond that | | Built (1.0.1); tested. Memory is still not limited |
| T-111 | A scan is deleted, and the decisions made about findings only it reported go with it unnoticed | T, R | A scan whose findings carry decisions cannot be removed; the audit entry counts the findings removed | | Built (1.0.1); tested |
| T-112 | The code is changed after the scan, and the release check still calls the scan current | T | The check fingerprints the source folder and compares it with what each scan looked at | | Built (1.0.1); tested. Linux and macOS, live projects only; a record says what was true at export |
| T-113 | An empty or unrelated result file is imported so that "the code has been scanned" holds | T | Each imported result is pointed out in the check; `scans.accept_imported: false` makes it "cannot say yet"; future-dated scans are not fresh | | Built (1.0.1); tested. Imports count by default |
| T-114 | The project is pointed at another folder and scanned, so earlier findings stop being reported | T, R | The audit entry names both folders; the check says the folder changed and when | | Built (1.0.1); tested. Shown, not prevented |
| T-115 | A project export is edited so that hand-made exclusions look like decisions of Kotidam's rules, or so that nothing applies | T, R | "By a rule" is kept only where the rules agree; times are checked; a project to which nothing applies cannot pass | | Built (1.0.1); tested |
| T-116 | An assurance record is padded with text outside its checksum, uses repeated names, or has a readable part that disagrees with its facts | T | Such records are refused by `verify` and `gate --record` | | Built (1.0.1); tested. A checksum, not a signature: a consistent edit is not caught |
| T-117 | A policy file names a setting twice so that the weaker one silently wins | T | Repeated settings are refused | | Built (1.0.1); tested |
| T-118 | A package is changed or mixed up between the machine that built it and the release folder | T | A checksum written at build time is compared when packages are collected; empty or mismatched manifests do not verify | | Built (1.0.1); tested. Does not cover a build machine that was taken over |

### Accountability

| ID | Threat | STRIDE | Control | Requirements | Status |
|---|---|---|---|---|---|
| T-50 | A decision cannot be traced to who made it, when and on what evidence | R | Audit events for approvals, suppressions and risk acceptance, tied to snapshots | `asvs:5.0.0:V16.3.3` | Built for M1 decisions (audit events); approvals M4 |
| T-52 | A design changes and an earlier threat decision silently stays approved | R, T | Each decision stores a fingerprint of the design it depends on; a change marks it "needs another look" and marks linked evidence out of date (ADR-015) | — | Built (M2) |
| T-53 | A hostile design file makes Kotidam fetch something, or smuggles in approved reviews | T, I | Strict schema with unknown fields refused, size and count limits, no references followed, reviews never imported | `asvs:5.0.0:V2.2.1` | Built (M2) |
| T-54 | An AI model invents parts of the architecture or marks a threat as dealt with | T, R | Targets restricted to identifiers in the diagram; replies schema-checked; suggestions stored undecided and labelled; model cannot decide, link or edit | `aisvs:1.01:C7.1.1` | Built (M2) |
| T-55 | Unsaved design work is lost by navigating away, so a reviewed design is not the one stored | R | The page asks before leaving with unsaved changes; exports, snapshots and AI review are disabled until saved | — | Built (M2) |
| T-51 | The project claims more than it has verified | R | Control matrices list unverified requirements; release wording rules forbid compliance claims | — | Built |

## Assumptions

- The user's operating-system account is not compromised.
- The browser enforces the same-origin policy and Content-Security-Policy.
- Loopback traffic is not visible to other machines.
- Unprivileged isolation is available on the platforms we claim to support for scanning; where it is not, scanning is import-only.

## How the controls are tested

| Property | Test today |
|---|---|
| Unknown `Host` refused, cross-origin writes refused, security headers on every response | `spikes/local_ui/test_app.py` |
| Refusal to listen off loopback | `spikes/local_ui/test_app.py` |
| No outbound connection while serving | In-process connection recorder, and a run inside an empty network namespace, both in `spikes/local_ui/test_app.py` |
| Standards integrity, counts and identifier rules | `tests/test_standards.py` |
| Control matrix consistency | `tests/test_controls.py` |
| Search text cannot inject query syntax | `spikes/fts5/test_search.py` |
| Fixtures are synthetic and complete | `tests/test_fixtures.py` |
| A sandboxed scanner cannot read the home folder, write to the project copy, see other processes, keep privileges or reach any network | `tests/test_runner.py` |
| Time limit, cancel and internal errors end the scan, kill its children and delete the copy | `tests/test_runner.py`, `tests/test_scan_web.py` |
| Failed, cancelled, incomplete and out-of-date scans are never presented as a clean result | `tests/test_scans.py`, `tests/test_runner.py` |
| Hostile, oversized and damaged results files are refused or defused; nothing is fetched | `tests/test_scans.py`, `tests/test_scan_web.py`, `tests/test_browser.py` |
| A decision without its reason, evidence, owner or end date is refused by the application and by the database | `tests/test_triage.py`, `tests/test_scan_web.py`, `tests/test_browser.py` |
| Decisions are flagged again on expiry, reappearance, higher severity, file change and a contradicted fix; accepted and fixed stay distinct in exports | `tests/test_triage.py`, `tests/test_runner.py` (pilot with the real Semgrep) |
| Different problems are never merged | `evals/triage/duplicates.json` through `tests/test_triage.py` |
| The evidence view cannot read outside the source folder and never shows a secret finding's code | `tests/test_triage.py` |
| An AI reply cannot change a decision; malformed replies and invented citations are refused | `tests/test_triage.py`, `evals/triage/explanations.json` |
| Lesson files are strictly checked, cite only real requirements, hold no web address or secret-shaped value, and cannot run code | `tests/test_lessons.py` |
| Lesson recommendations never read source code; the tutor is unreachable | `tests/test_lessons.py` |
| Lessons, quiz and guided path work with no network at all | `tests/test_cli.py` (journey inside an empty network namespace) |
| Text contrast in both themes; theme choice, keyboard focus and page titles | `tests/test_web.py`, `tests/test_browser.py` |
| The release check never passes on missing, unfinished or out-of-date information; exceptions expire and stay visible; AI output cannot move it | `tests/test_gate.py` |
| Hostile and mistyped policy files are refused | `tests/test_gate.py` |
| An edited, damaged, oversized or wrong-format assurance record is refused; secrets are removed from its free text; it is identical after backup and restore | `tests/test_gate.py` |
| Release checksums catch a changed, missing or extra file; builds and the list of parts are repeatable | `tests/test_release.py`, and two builds compared in CI |
| The offline bundle installs and runs with no network | `scripts/release.py check-offline`, in CI |
| An update keeps a restorable copy; an older program refuses newer data | `tests/test_release.py` |
| Every test named as evidence in the control matrices exists | `tests/test_controls.py` |
| Package archives are repeatable and keep nothing of the build machine; the launcher ignores the user's Python settings; unsafe archive paths are refused | `tests/test_release.py`, and the `package` CI job on three systems |
| Only the approved, tag-only publishing jobs can read a secret | `tests/test_release.py` |
| Sessions listed and ended, sign-in replaces a session, security log entries and their limit, unexpected errors logged without their message, audit trail refuses changes, one running scan, model-call limit, prompt text made plain, token counts, escaped assurance record, reply types | `tests/test_hardening.py` |
| Forwarded headers are ignored by the real server | `tests/journey.py` |
| The model check passes a well-behaved model and fails a misbehaving one; a failed model is not switched on without an explicit override; a failure stands; a changed, unidentified or wrongly stored model file is refused; text that reads like an instruction is not sent; ordinary questions and the standards are not mistaken for instructions; replies repeating instructions are discarded; long prompts are refused; AI suggestions are not fed back; usage is counted; the list of tested models is complete | `tests/test_governance.py`, `tests/test_triage.py` |
| The pages pass automated accessibility rules in both themes, in Chromium, Firefox and WebKit | `tests/test_browser.py` (CI) |

## Open questions

1. No second reviewer has examined this model.
2. Sign-in is built and tested ([ADR-010](../docs/adr/ADR-010-sign-in-and-sessions.md)). It has one factor, and whether that is acceptable at ASVS level 2 for a local tool has not been decided by a reviewer.
3. Scanner isolation uses unprivileged Linux namespaces ([ADR-016](../docs/adr/ADR-016-scanner-sandbox-and-tool-broker.md)). It has not been reviewed by a second person or tested against a deliberate escape attempt beyond the cases in `tests/test_runner.py`.
4. Kotidam does not encrypt data at rest and relies on the operating system ([ADR-029](../docs/adr/ADR-029-security-log-and-recorded-exceptions.md)). A reviewer has not accepted this.
5. Windows and macOS run the test suite in CI from version 0.7; before that each had been tried on one machine. On Windows the data folder's privacy rests on its being inside the user's profile folder; Kotidam does not inspect Windows access lists ([ADR-009](../docs/adr/ADR-009-supported-platforms.md)).
6. The rules for decisions about findings (ADR-018) and the evidence view (ADR-019) have not been reviewed by a second person. "Owner" of an accepted risk is a typed name, not a verified identity. The labelled fixtures behind the duplicate and AI measurements were written by the author of the code.
8. The release check's rules, the assurance record and the release tooling (ADR-023 to ADR-025) have not been reviewed by a second person. Releases are not signed. The offline bundle has been installed only inside a network namespace on Linux x86-64, not on a physically separate machine.
11. The model check and the screening rules (ADR-030) were designed, and their thresholds chosen, by the maintainer with AI assistance, from one model on one machine. That model failed. No model has yet passed on a real machine, and no pilot user has tried another.
10. The 0.8 self-assessment against ASVS and AISVS was carried out by the project itself, with AI assistance. It found and fixed defects, and it left requirements failing: see [`controls/`](controls/). It is not a substitute for the review in the next point.
9. **No independent security review of Kotidam has taken place.** Version 1.0 was released without one and says so ([ADR-031](../docs/adr/ADR-031-what-version-1-promises.md)).
7. The lessons were written and checked by one person. The interface passes automated accessibility checks and was checked once with the Dark Reader extension (0.8), but has not been used with a screen reader or by anyone other than the author. The lesson tutor failed its release bar with the one model tried; other models were not tried.
