# ADR-024 — The assurance record is one checksummed file of facts, not a score and not a signature

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

A project's security state is spread over requirements, designs, threats, scans and findings, each with its own export. The milestone plan asks for an evidence view and export with scope, standards versions, verification, reviewed threats, scan coverage, unresolved risks, snapshots, dates and reviewer provenance; with sensitive evidence redacted, exclusions and unknowns explicit, and integrity and restore tests. It forbids presenting coverage as compliance or as a maturity level.

## Linked research and evidence

Research item R6.2. Code: `src/kotidam/core/assurance.py`, `src/kotidam/ai/redaction.py` (`redact_record`). Tests: `tests/test_gate.py`.

## Options considered

1. **A signed bundle.** A signature would show who produced the record. Kotidam has one local user and no identity or key for them; inventing a key stored beside the data it signs would prove nothing. Rejected for now.
2. **An archive of the existing exports.** Complete, but four formats and no single place that says what is open.
3. **One JSON file with a checksum, plus a readable copy.** Chosen.

## Decision

- Format `kotidam-assurance`, schema 1. One JSON document with `content` and an `integrity` block holding the SHA-256 of the content in a fixed canonical form.
- The content holds: when and by which version it was written; what the application is and its target level; the standards with the fingerprints of their source files; every requirement with its applicability, reason, who or what decided and when, and its status, method, evidence and date; each design with its fingerprint, snapshots and threats (decision, reason, owner, likelihood, impact, date, whether it needs another look, whether a model first suggested it); every scan with tool version, coverage, limits and how it ended; every finding with its decision; a summary of what is unresolved; the facts the gate reads; the policy; and the gate's result.
- **Unknowns and exclusions are listed, not hidden**: requirements still to be decided, every requirement recorded as not applying with its reason and whether a rule or a person decided, undecided threats, findings without a settled decision, accepted risks with owner and end date, fixes not yet confirmed.
- **Not included**: source code, AI explanations, the audit trail.
- **Redaction.** Free text that people typed (reasons, evidence, notes) passes through the same secret patterns used before text reaches a model, with one difference: long tokens that look like file paths or test names are kept, because evidence consists largely of those. The record states how many pieces were removed. Identifiers, paths and fingerprints are not altered.
- **Wording.** The record states that it is not a statement of compliance or a certificate, that counts are not a measure of maturity, that Kotidam does not check the evidence people point to, and that owners' names are as typed.
- **A readable copy** in Markdown is generated from the same record. The JSON is the one to keep.
- **Verification.** `kotidam evidence verify` recomputes the checksum and refuses a file that does not match, that is too large (32 MB), that is not this format, or that lacks the facts.
- **Restore.** The same project gives an identical record after backup and restore, given the same timestamp; a test checks this.
- Each export is written to the audit trail.
- **Amended in 1.0.1.** Reading a record is stricter: nothing outside `content` except the format, version and a checksum section with exactly the text Kotidam writes; no repeated names; no `NaN`; and the readable part must say what the facts say. This catches padding and careless edits. It does not make the checksum a signature: an edit that keeps both parts in agreement and recomputes the checksum is still accepted. The Markdown version no longer describes its checksum as that of a JSON file.

## Consequences

- **The checksum detects accident, not intent.** Anyone who can edit the file can recompute it. The record is evidence of what Kotidam held, to the degree that the reader trusts where the file came from.
- **Reviewer provenance is weak.** Kotidam records when each decision was made and the owner's name as typed. It cannot say who typed it.
- Redaction catches common shapes only. A record should be read before it is shared outside the team.
- A record cannot be imported back into Kotidam. Moving a whole project between installations still uses backup and restore.
- The record of a large project is a few hundred kilobytes.

## Revisit when

A real identity for the person exists (a team profile, or a signing key they already hold); a consumer needs a standard interchange format; or records need to be importable.
