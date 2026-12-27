# Changelog

What changed in each version of Kotidam, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, any version may change behaviour.

Version 0.7.0 is the first prepared for publication. Earlier entries describe milestones as they were merged; none was tagged.

## [0.7.0] - unreleased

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
