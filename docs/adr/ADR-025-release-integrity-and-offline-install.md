# ADR-025 — Releases are repeatable and checksummed, with a list of parts and an offline bundle; they are not yet signed

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

The milestone plan asks for signed or checksummed release and offline manifests, a list of parts (SBOM), licence notices, a documented update and rollback procedure, and a clean install, upgrade and restore without internet; and says that if an offline bundle is not validated, the project may claim only offline running, not air-gapped installation. CI runs on CircleCI. There is one maintainer and no release has been published.

## Linked research and evidence

Research items R6.2 and R6.3. Code: `scripts/release.py`. Tests: `tests/test_release.py`; the CircleCI step "Build a release, check it is repeatable, and install it with no network". Documents: `docs/upgrading.md`, `docs/release-checklist.md`.

## Options considered

1. **Sign releases now** (Sigstore, or a maintainer key). A signature is only as good as the identity behind it and the care of its key. With one maintainer, no published release and no agreed key custody, a signature would add ceremony before it added assurance.
2. **Publish checksums and make the build repeatable.** Chosen for now.
3. **Ship installers per system.** More convenient, and three more things to build, test and trust. Deferred.

## Decision

**One script, three commands.** `scripts/release.py build`, `verify` and `check-offline`.

**What a release contains.** The wheel and source archive; `requirements.txt` with every dependency at its locked version and hash; a CycloneDX 1.5 list of parts generated from the lock file, with the bundled OWASP standards added as data components with their licence and a hash; third-party licence notices assembled from each dependency's own package; an offline bundle; `release.json`; `SHA256SUMS`.

**Repeatable.** The commit time is used as the time of every file. The archive writer fixes owners, modes and order. The list of parts has its timestamp and serial number replaced by values derived from the commit and the content. Building the same commit twice gives identical bytes, and CI compares two builds on every run.

**Checksums in the standard form.** `SHA256SUMS` is read by `sha256sum --check` and `shasum -a 256 --check`. `release.json` repeats each checksum with the version, commit, tools, and standards fingerprints. `verify` checks both, refuses files that are not listed and lines that point outside the folder.

**Offline bundle.** For one Python version and one system: Kotidam's wheel, every dependency as a wheel, the hash-pinned requirements, licences, its own checksums and `INSTALL.txt`. Installing needs only that Python with its standard `venv` and `pip`: no uv, no index.

**Offline install is tested, not asserted.** `check-offline` unpacks the bundle and, inside an empty network namespace where no connection can be made, creates the environment, installs with `--no-index --require-hashes`, then creates the sample project, runs `doctor`, prints a lesson, exports an assurance record, runs the gate on it, and runs the whole first-use journey (sign in, project, design, threats, quiz, review) against the installed copy.

**Update and rollback.** Kotidam never updates itself. Data changes go forward only; before one, Kotidam keeps a copy of the data as it was. An older version refuses newer data without touching it. Going back means returning the program and restoring that copy. Tests cover each of these.

**Separate things stay separate.** Scanners, their vulnerability databases and AI models are not in a release. Kotidam never fetches them. Each scan records the scanner's version and the version of its rules or database.

**Not signed.** Releases carry checksums only. The documents say so wherever checksums are mentioned.

## Consequences

- A checksum shows that a file matches the manifest beside it. It shows nothing about who produced the manifest. Until releases are signed, trust rests on fetching both from the project's repository.
- **The offline claim is limited to what was run**: Linux x86-64, Python 3.12, 3.13 and 3.14, in a network namespace on a connected machine. Not a physically separate computer; not macOS or Windows; and Python itself must already be there.
- The build needs the internet once, to fetch dependencies, each checked against its locked hash. It uses pip for that step, because uv cannot fetch wheels into a folder without installing them; pip is not shipped.
- The list of parts covers Python packages and the standards. It does not describe the Python interpreter or the operating system.
- Nothing is published yet: no tag, no package index, no release page.

## Revisit when

A second maintainer exists and key custody can be agreed, or the hosting platform's build attestations become usable from this project's CI: then sign. When users ask for macOS or Windows offline bundles: build and test them before claiming them.
