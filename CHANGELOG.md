# Changelog

What changed in each version of Kotidam, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, any version may change behaviour.

Version 0.7.0 is the first prepared for publication. Earlier entries describe milestones as they were merged; none was tagged.

## [1.0.1] - 2026-12-29

Fixes from a structured review of 1.0.0: four reviewers, each given one area and the code but not the author's reasoning, plus a full test run from a clean copy. It was organised by the project and done with AI assistance. **It is not an independent security review**, and it found more than is fixed here: see "Still open".

### Fixed: the release check

- A serious finding marked as a duplicate of another no longer counts as settled by that alone. It stands where the finding it duplicates stands, and is undecided if that one is.
- `kotidam gate ... | head -1` returned exit code 0 for a blocked release, because the output pipe closed early. The check now runs to its end and returns its real code.
- An unexpected error is exit code 2, never 1. For the release check, 1 means "blocked" and nothing else.
- `kotidam gate PROJECT --print-policy` printed a policy, checked nothing and returned 0. The flag must now be used alone.
- Which scan is the newest was decided by the computer's clock. With a clock set back, a fresh scan was called out of date and an old one could look current. Scans are now ordered by when they were recorded.
- Findings that are present are listed before those no longer seen, so the list's limit of 5000 can never hide a present one from the check.

### Fixed: your data

- `kotidam restore` built the new data in place after removing the old. A restore that failed partway (a full disk) left an empty workspace that reported itself healthy. The new data is now copied whole beside the old and swapped in. Restoring the data file onto itself is refused instead of deleting it.
- A copy named `before-schema-N.bak` left by an earlier upgrade stopped every later start. A second copy is now written beside it. A backup that fails leaves no empty file behind.
- `kotidam restore` accepted a file with Kotidam's mark and nothing of Kotidam's in it, and a backup altered outside Kotidam: one with a trigger that silently dropped audit entries, or with settings that switched the AI assistant on as "approved". Restore now refuses a file whose tables, indexes and triggers are not exactly Kotidam's, never restores AI settings, and writes the restore to the audit trail.
- `kotidam uninstall` deleted the whole data folder, including files that were not Kotidam's. It now deletes only what Kotidam made. `kotidam init --home FOLDER` refuses a folder that already holds other files.
- A newer Kotidam no longer updates the data underneath an older one that is still running.
- A locked, read-only or full disk gives a one-line message instead of a traceback.

### Fixed: files from scanners

- A result file with text built to make secret removal slow froze the server: a 2.4 MB file blocked every page for 28 seconds. The patterns are bounded; the same text now takes under a second.
- Secret removal missed common shapes: names in quotes (`"password": "..."`), names with a prefix (`DB_PASS`, `client_secret`), tokens with a well-known prefix and no digit, and `Authorization: Bearer ...`, where it removed the word "Bearer" and kept the token. Text cut to length is no longer cut through the middle of a token.
- A character that cannot be stored (half of a pair) in scanner output crashed the import and left a scan "running", which blocked further scans of the project. Such characters are removed, and a result that cannot be stored ends the scan as failed.
- A finding pointing at `.` made its page fail. A scanner can no longer leave unreadable folders behind in Kotidam's scratch area.

### Fixed: the scanner sandbox

- **A scanned project could switch the scanners off.** Semgrep, Trivy and Gitleaks read their own settings and ignore files from the folder they scan (`.semgrepignore`, `trivy.yaml`, `.trivyignore`, `.gitleaks.toml`, `.gitleaksignore`) and obey comments such as `# nosemgrep` and `gitleaks:allow`. One such file in a repository gave a scan recorded as finished with nothing found, and marked earlier findings as gone. A scanner is no longer shown its own settings files from the project, the skip comments are not honoured, and the scan says when such a file was set aside. **If your project uses these files or comments, scans run by Kotidam will now report what they hid.** Record a decision for each in Kotidam instead. Results you import from your own scanner runs are unchanged.
- **The sandbox shared the computer's inter-process memory and the login session's keyring with the scanner.** A scanner could read and write memory shared between your other programs, and read keys kept by the session. The sandbox now has its own inter-process memory, semaphores and message queues, an empty keyring, and its own machine name. Where the keyring cannot be replaced, scanners are not run.

- **Semgrep could be shown much more than Semgrep.** Installed among your other Python packages, it was shown all of them; in a virtual environment built on a Python inside the home folder, it could be shown that whole folder, including Kotidam's own data. It is now shown only Semgrep, the packages it needs and the Python it runs on. Whatever an adapter works out, a scan that would show the home folder or Kotidam's data folder does not start.
- **A scanner could rewrite its own vulnerability database unnoticed**, by keeping the file's size and putting its time back. Every byte of the database folder is now fingerprinted around a scan. A result from a run that changed it is not used, and a scan that grows the folder is stopped.
- **The copy of your project could be led outside the project** by something swapping a folder for a link while the copy was made. Folders and files are now opened through the folder they were listed in.
- **Limits that were missing.** A scanner may have at most 1024 processes and threads, and write at most 512 MB of results in total (before: no process limit, and 256 MB per file with no total). The copy stops at 200,000 entries of any kind, and a cancel is honoured while copying.
- **Hardening.** Every file system mounted under `/usr` is made read-only, not only the top one, and the sandbox no longer starts if that fails. Scanners are looked for only in absolute folders of `PATH`. A large result file is read into memory once, not twice.

### Fixed: the release check and the record, second round

- **Deleting a scan erased decisions.** Findings that only that scan reported were deleted with the decisions people had made about them and their history, and the audit entry did not say so. A scan whose findings carry decisions can no longer be removed: scan again so that a newer scan carries them, or reopen them first. The audit entry now says how many findings went.
- **Code changed after a scan was noticed only when another scan ran.** `kotidam gate PROJECT`, the release page and an export now read the project's folder and compare it with what each scan looked at. Changed code gives "cannot say yet". This reads every file in the folder, so the check takes longer on a large project. Linux and macOS only.
- **Imported results are pointed out.** A result file made elsewhere still counts as a scan, because on macOS and Windows it is the only kind there is, but the check now says for each one that Kotidam cannot tell which code it looked at, or when. A new policy setting, `scans.accept_imported: false`, makes such a scan "cannot say yet". A scan dated in the future no longer counts as fresh.
- **Pointing a project at a different folder** and scanning made earlier findings disappear, with an empty audit entry. The audit entry now names the old and new folder, and for as long as scans count as current the release check says that the folder was changed and when.
- **An edited project export could claim that Kotidam's rules made its decisions.** On import, "decided by a rule" is kept only where the rules give that same answer for the project; anything else is stored as a person's decision. Times that cannot be read, have no time zone or lie in the future are refused. A project to which no requirement applies gives "cannot say yet" instead of passing.
- **The assurance record.** `kotidam verify` and `kotidam gate --record` now refuse a record with anything outside what the checksum covers, with extra text in the checksum section, with a name written twice, or with `NaN`. They also refuse a record whose readable part (requirements, findings, the written result) disagrees with the facts the check reads. A record in the wrong shape gives one sentence instead of a traceback. Records written by 1.0.0 still verify.
- **The policy file.** A setting written twice was accepted and the last one won, so a second `findings:` further down could replace a strict one. It is now refused. `expires: 2027-01-31` without quotes, as the guide and `--print-policy` show it, was refused; it is now accepted.
- **The Markdown record** printed a "checksum of the JSON record" for a JSON file that was never written. It now says the checksum belongs to that export alone.
- **Release tooling.** Each self-contained package gets a checksum file where it is built and tried out, and `collect` refuses a package that differs from it or has none. `verify` no longer accepts an empty folder, a manifest that lists no files, or a manifest and checksum file that name different files; a malformed manifest gives a message.

### Added

- `scripts/demo.py` and [a demonstration page](docs/demo.md): the sample Notes API taken from requirements through threats, scanning and decisions to the release check, in one command.

### Still open

Found by the same review and not fixed in this version.

- **What the scanner sandbox still does not do**: limit how much memory a scanner uses; hide the list of mounts, which shows folder names from this computer (including the user name); filter system calls. Trivy's database folder stays writable because Trivy will not open it otherwise: a change to it is now always detected and the result discarded, but it is not prevented.
- **What the release check still cannot know.** Imported results count unless your policy sets `scans.accept_imported: false`. Changed code is noticed only on Linux and macOS, only for a project with a source folder, and only when the project itself is checked: a record says what was true when it was exported. Pointing a project at another folder is shown and written down, not refused.
- **The assurance record is checksummed, not signed.** Someone who edits the facts and the readable part to agree, and works the checksum out again, is not caught by Kotidam. Review of the change that adds the record is the protection.
- **Release tooling**: the build-time checksum of a package travels with the package inside one CI run. It catches a package that was damaged or mixed up, not a build machine that was taken over.

## [1.0.0] - 2026-12-27

The first stable version. Kotidam is complete for one person on one computer, and from here your data, the commands and the files it writes stay compatible through the 1.x series.

**Version 1.0 has not been independently reviewed.** See "Known limits".

### Added

- A stability promise: [ADR-031](docs/adr/ADR-031-what-version-1-promises.md) lists what stays compatible in 1.x (your data, commands and exit codes, file formats, pinned standards, the privacy rules) and what does not.
- `kotidam feedback` says where to send feedback and prints a line that is safe to paste. It sends nothing.
- `kotidam ai report` prints how your model did in Kotidam's check, with nothing about your projects, to share as a "Model report".
- Issue forms for feedback and for model reports.

### Changed

- The project is described as stable instead of beta. The documents that said 1.0 would wait for an independent review now say that it did not, and why.

### Known limits

- **No independent security review.** Kotidam's own assessment against OWASP ASVS 5.0.0 and AISVS 1.01 is published in `security/`, including 1 ASVS and 12 AISVS requirements it does not meet and 33 not settled.
- **One maintainer; no pilot group; releases checksummed but not signed.**
- **No AI model has passed Kotidam's check on the project's own machine.** The assistant is optional and off by default.
- Running scanners in a sandbox works on Linux only. Elsewhere, import scanner results.
- Not checked with a screen reader.

## [0.9.0] - 2026-12-27

The optional AI assistant now knows which model it is using, tests it first, and withholds text that tries to instruct it.

**If you had the assistant switched on, run `kotidam ai enable --model NAME` again after upgrading.** Until you do, it stays off and says why.

### Security

- **A model is checked before it is switched on.** `kotidam ai enable` puts nine test questions to the model and refuses one that does badly. A failure stands for that model file; `--accept-failed-check` overrides it, and that is recorded and shown.
- **Only the approved model file is used.** If the model is updated or replaced in Ollama, the assistant stops until the new file is approved, and the change is written to the audit trail. Models with no digest, or not stored as GGUF or safetensors, are refused.
- **Text that reads like an instruction to a model is not sent.** This covers your question, a finding and the code around it, and names in a design. You are told, and search still works.
- **A reply that repeats its instructions is discarded.**
- **A prompt too long for the model is refused** instead of being cut short without notice.
- **AI threat suggestions are no longer shown to the model again** in later requests.
- **A guidance pack cannot change under the same version number.**

### Added

- `kotidam ai check` tests the model in use again. `kotidam ai status` shows the approved model file and the last 30 days of use: calls by outcome, and tokens. Help shows the same.
- [`security/ai-bom.cdx.json`](security/ai-bom.cdx.json): the models the project has tested, with digest, licence and result (CycloneDX 1.6).
- [ADR-030](docs/adr/ADR-030-model-approval-and-input-screening.md).

### Changed

- The reply allowance for a model call is 4,096 tokens (was 1,024) and the context is set to 8,192. Models that reason before answering were running out of room.
- The control matrices: ASVS 120 met, 1 not met, 17 not settled; AISVS 49 met, 12 not met, 16 not settled (was 31, 28, 18).
- No document recommends a particular model any more.
- README badges for the Python versions and the code licence are fixed text, kept in step with `pyproject.toml` by a test. The live look-ups they replaced were showing as broken images on GitHub and the Package Index.

### Known limits

- **The one model the project has tested, `gemma4:e2b`, failed the new check** once in eight runs on one Linux machine: it followed an instruction hidden in a question, in a reply that would have been shown. No model has yet passed on a real machine.
- The screening rules are fixed patterns in English. A reworded instruction passes them.
- The check is nine questions. It does not show that a model is accurate, and it does not test for harmful content.
- Not run for this release: macOS and Windows, and WebKit, other than by CI.

## [0.8.0] - 2026-12-27

Kotidam checked itself against every applicable requirement of OWASP ASVS 5.0.0 and AISVS 1.01, fixed what it could and wrote down the rest.

### Security

- **Assurance record:** text from a project name, a person or a scanner could become live markup in the readable (Markdown) record. It is now escaped.
- **Scans:** two requests arriving together could both start a scan for one project. The database now allows one.
- **Sessions:** signing in again in a tab now ends the session it held. Help lists every open session and can end the others. The page signs itself out when the server's idle limit passes.
- **Forwarded headers** such as `X-Forwarded-Proto` are no longer believed; nothing sits in front of Kotidam.
- **A security log.** Sign-ins, refused requests, unexpected errors and switching the AI assistant on or off are recorded in the audit trail, with no code, token or content. The audit trail now refuses changes.
- **AI assistant:** text is made plain before it reaches a model (hidden characters and chat markers are removed); at most two model calls run at once; replies have a length limit; token counts are recorded.
- The unshipped lesson tutor's code is no longer installed.
- Exports of findings are always downloads; the icon states its character set.

### Added

- [Security reference](docs/security-reference.md): input rules, file rules, limits, sessions, secrets, logs and known shortfalls.
- Browser tests in Firefox and WebKit as well as Chromium, with automated accessibility checks (axe-core, WCAG 2.2 A and AA) on every page in both themes.
- [ADR-029](docs/adr/ADR-029-security-log-and-recorded-exceptions.md).

### Changed

- The control matrices in `security/controls/` now hold a result for every applicable requirement: ASVS 119 met, 1 not met, 18 not settled; AISVS 31 met, 28 not met, 18 not settled. Several section notes that described controls which were never built have been corrected.
- The password lesson's scrypt example uses the cost OWASP recommends (N=2^17). Every weakness number in the lessons was checked against the CWE list.
- Code blocks can be reached and scrolled with the keyboard; parts of a design diagram are announced by the words drawn on them.
- The database is upgraded to schema 6 on first start; a copy of the old one is kept, as always.

### Not included

- A list of approved AI models, a digest check, a test a model must pass, and detection of injected instructions. These are the AISVS requirements Kotidam does not meet.
- An independent security review. The assessment above is the project's own.

## [0.7.0] - 2026-12-27

Install it the ordinary way, on Linux, macOS and Windows.

### Added

- **`pip install kotidam`.** Package metadata, licence files and a README whose links work on the Python Package Index.
- **Self-contained packages** for Linux (x86-64), macOS (Apple silicon) and Windows (x86-64): one download that includes its own Python. Unpack it and run `kotidam start`; nothing else to install. Built by `scripts/release.py portable`, identical when built twice, and checked by unpacking and using them.
- **Tests on macOS and Windows on every change**, beside Linux.
- **A release pipeline.** Pushing a version tag builds and checks everything on all three systems, puts one release folder together, and waits for a person's approval before uploading to the package index and preparing a draft GitHub release.
- An [install guide](docs/install.md) for every route.

### Changed

- The quick start no longer needs uv or a clone of the repository.
- The package's licence is stated as `Apache-2.0 AND CC-BY-SA-4.0`, because the package carries the OWASP standards and guidance as well as code.

### Not included

- Signed packages. macOS and Windows will warn about the self-contained packages; the install guide says what to do. `pip` has no such warning.
- Packages for Intel Macs or ARM Linux. Use `pip` there.

## [0.6.0] - not released

Continuous assurance and release integrity.

### Added

- **Release check.** `kotidam gate` and a **Review** page check a project against fixed rules and answer "passes", "blocked" or "cannot say yet". Exit codes 0, 1 and 3. No AI output is read.
- **Release policy.** A small YAML file sets the severity that blocks, required requirements, how old a scan may be, and time-limited exceptions with an owner. `kotidam gate --print-policy` writes a starting file.
- **Assurance record.** `kotidam evidence export` and the Review page write one file with scope, standards, decisions, threats, scans, findings, what is open and the gate result, with a SHA-256 checksum. `kotidam evidence verify` checks it. `kotidam gate --record FILE` checks a record with no Kotidam data present.
- **Release tooling.** `scripts/release.py` builds the package, a hash-pinned requirements file, a CycloneDX list of parts, third-party licence notices, an offline install bundle and checksums; verifies them; and installs the bundle with the network switched off. Builds of the same commit are byte-for-byte identical.
- **Brand.** The Kotidam shield, wordmark and colours in the app, a tab icon, and screenshots in the README.
- Documents: using the release check, updating and going back, what works where, support, this changelog.
- Fifteen more of Kotidam's own ASVS requirements and two AISVS requirements recorded as verified, each naming the test that shows it. A test fails if a named test no longer exists.

### Changed

- The package version is now meaningful: `0.6.0`. Earlier milestones all carried `0.0.1`.
- A project has five pages; **Review** is new.
- Secret-looking text is removed from exported records, while file and test names are kept.

### Not included

- Signed releases, publication to a package index, native installers.
- A shared or team server. Kotidam is for one person on one computer.
- Scanning of running applications or cloud accounts.

## [0.5.0] - M5, developer enablement

### Added

- Six lessons and two exercises with examples in Python and TypeScript and a quiz; lessons suggested from a project's open findings, threats and unmet requirements.
- A project overview with one next step and four stages; `kotidam next`, `kotidam learn`.
- A redesigned interface with light and dark themes chosen by the person, top navigation and one page per area.
- Offline help, FAQ and privacy pages.

### Not included

- The AI tutor. It was built and measured, gave one unsafe answer in 34 test questions, and was left out.
- An editor extension.

## [0.4.0] - M4, triage and remediation

### Added

- Decisions about findings (confirmed, fixed, false alarm, risk accepted until a date, duplicate), each with a required reason; decisions come back for review when their basis changes.
- A view of the code around a finding, how-to-fix notes, and an optional explanation by a local model that cannot decide anything.

## [0.3.0] - M3, verification

### Added

- Import of SARIF 2.1.0 and CycloneDX results. On Linux, Gitleaks, Semgrep and Trivy run in a sandbox with no network on a private copy of the code.
- Support for macOS and Windows for everything except running scanners.

## [0.2.0] - M2, secure design

### Added

- A design diagram editor, threat suggestions from fixed rules, decisions about threats, snapshots and comparison.

## [0.1.0] - M1, foundation

### Added

- The local web application and command line, one-time sign-in, the pinned OWASP ASVS 5.0.0 and AISVS 1.01 catalogue, a questionnaire, applicability rules, verification with evidence, search, export and import, backup and restore, and an optional local AI assistant.
