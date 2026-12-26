# Kotidam's own security assurance

Kotidam applies to itself the standards it helps others apply. This directory holds the evidence.

| File | What it is |
|---|---|
| [`threat-model.md`](threat-model.md) | What could go wrong, and the control that answers each threat |
| [`controls/asvs-5.0.0.yaml`](controls/asvs-5.0.0.yaml) | Applicability and verification of each OWASP ASVS 5.0.0 requirement, level 2 |
| [`controls/aisvs-1.01.yaml`](controls/aisvs-1.01.yaml) | The same for OWASP AISVS 1.01, level 2 |

## How the control matrices work

For every requirement at the target level, the matrix records two separate things:

1. **Applicability** — `applicable`, `not_applicable` or `unknown`, always with a written reason. `unknown` means the question is still open; it is never treated as "does not apply".
2. **Verification** — `not_assessed`, `pass`, `fail` or `stale`. A `pass` needs a method (automated test, manual review or design evidence) and a pointer to the evidence. A requirement with no entry is `not_assessed`.

Decisions are made per section, with overrides for individual requirements where a section is mixed.

Check the matrices against the pinned standards:

```bash
uv run python -m kotidam.controls
```

The check fails if the standards files have changed, if a section has no decision, if an identifier does not exist or has been removed upstream, if an exclusion has no reason, or if a pass has no evidence. It runs in CI.

## Current position (26 December 2026)

Scope: the local single-user profile. Status: **proposed, not yet reviewed by a second person.**

| Standard | Level 2 requirements | Applicable | Not applicable | Unknown | Verified |
|---|---:|---:|---:|---:|---:|
| ASVS 5.0.0 | 253 | 155 | 92 | 6 | 12 |
| AISVS 1.01 | 167 | 83 | 77 | 7 | 3 |

Few requirements are verified yet. Milestone M1 verified the first ones that its code and tests can prove; each milestone moves more from `not_assessed` to `pass` with evidence. A requirement without recorded evidence is never counted as met.

**This is not a compliance claim.** Kotidam is not certified against any standard and is not affiliated with OWASP.

## Decisions that need a security reviewer

- **Plain HTTP on loopback** (`V12.1`, `V12.2`, `V3.4.1`): recorded as a documented exception for the local profile.
- **No multi-factor authentication** (`V6.3.3`): open. Is possession of an owner-only local secret acceptable for a single-user loopback tool?
- **Secure cookies without TLS** (`V3.3.1`, `V3.3.3`): open until browser behaviour is tested in M1.
- **Encryption at rest** (`V11.3`) and **secret storage** (`V13.3.1`): open.
- **Content classification and anomaly detection for a local model** (`C2.2`, `C7.3.1`, `C11.4`): open.
