# ADR-007 — Standards are pinned, checksummed and referenced by fully qualified identifiers

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Kotidam's value rests on quoting security requirements exactly and never inventing one. Checked against upstream on 26 December 2026:

- **ASVS 5.0.0**: stable tag `v5.0.0_release`; 345 requirements in 17 chapters (level 1: 70, level 2: 183, level 3: 92). The upstream release tagged `latest` is a development build whose files are also named 5.0.0.
- **AISVS 1.01**: tag `v1.01` (there is no "1.0.1"); 213 active requirements in 12 chapters (57, 110, 46), one removed requirement kept as a placeholder (`C10.2.6`), and 69 further requirements in Appendix C. It is published as a PDF and markdown only, with no machine-readable file.
- The same number, such as `1.2.5`, exists in both standards.
- AISVS 1.01 changed the level and wording of some requirements from 1.0.
- Both standards are CC BY-SA 4.0.

## Linked research and evidence

Research item R0.5. Code: `src/kotidam/standards/`. Tests: `tests/test_standards.py`.

## Options and trade-offs

- Download at install time: always current, but breaks offline use and lets upstream changes alter results silently.
- Copy and reformat into our own file: convenient, but creates an adaptation that could drift from the original.
- Keep byte-for-byte copies with checksums and parse them on load (chosen).

## Decision and rationale

1. Unmodified upstream files are kept under `standards/<name>/<version>/`.
2. `standards/manifest.json` records the source, tag and SHA-256 digest of every file. Nothing is parsed unless every file matches and no unlisted file is present.
3. AISVS is parsed from its markdown tables by a strict parser that raises on any row it does not understand.
4. Tests assert the published counts. A different number fails the build.
5. Identifiers are always fully qualified: `asvs:5.0.0:V1.2.5`, `aisvs:1.01:C9.4.3`. Bare identifiers are rejected.
6. Citations follow each standard's own format: `v5.0.0-1.2.5` and `v1.01-C9.4.3`.
7. Removed requirements are kept as tombstones: they resolve, are marked removed and cannot be assessed.
8. A new version is added beside the old one. An assessment always refers to one version and is never rewritten by an update.

## Security, privacy, usability and licensing consequences

- A tampered or accidentally updated standard is detected before use.
- An AI-suggested identifier that does not resolve can be rejected mechanically.
- Works offline.
- The standards directory carries its own licence notice and is kept apart from Apache-2.0 code.

## Derived requirements, backlog and acceptance tests

- M1: import into the database from these files; unchanged imports are idempotent.
- M1: store original text separately from Kotidam's plain-language guidance.
- When upstream publishes a new version: add it, map changes, mark affected assessments for review.

## Revisit triggers and rollback strategy

Revisit if AISVS publishes a machine-readable release (prefer it to our parser) or if either standard changes its licence.
