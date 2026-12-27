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

## Current position (27 December 2026)

Scope: the local single-user profile. Status: **proposed, not yet reviewed by a second person.**

| Standard | Level 2 requirements | Applicable | Not applicable | Awaiting a reviewer's decision | Met, with evidence | Not met | Not settled |
|---|---:|---:|---:|---:|---:|---:|---:|
| ASVS 5.0.0 | 253 | 138 | 112 | 3 | 120 | 1 | 17 |
| AISVS 1.01 | 167 | 77 | 86 | 4 | 49 | 12 | 16 |

**Every applicable requirement has been assessed** against its exact text, for version 0.8, and the results were updated for 0.9 where the product changed. In 0.8 the AISVS line read 31 met, 28 not met, 18 not settled.

- **Who assessed.** The project itself, with AI assistance: six separate read-only reviews of the code, then fixes, then the results recorded here. This is a self-assessment. It is not an audit, and no independent person has checked it.
- **Not met.** The one ASVS failure is the unauthenticated link to the local AI model. The 12 AISVS failures are things Kotidam cannot do for a model the user installs, or has chosen not to do: no signature on a model, no sandbox around it, no scan of it, no knowledge of its safety training, no confidence score, citations chosen by the model, questions not stored, no character allow-list, no detection of unusual use, and an unsigned list of tested models. Each is written down as an exception in [ADR-030](../docs/adr/ADR-030-model-approval-and-input-screening.md), and none has been accepted by a reviewer. They concern the optional AI assistant, which is off by default.
- **What 0.9 changed.** A model must pass a check before it is switched on, only that exact model file is used afterwards, and text that reads like an instruction is not sent to it. The one model the project has tested [failed the check](ai-bom.cdx.json).
- **Not settled.** Partly met, or met with no test or document to prove it. Each entry says what is missing.
- **Awaiting a decision.** Judgements this project should not make for itself, such as whether one sign-in factor is acceptable for a local tool.
- **What changed because of the assessment** is in the [changelog](../CHANGELOG.md) under 0.8.0 and 0.9.0, and the known shortfalls are listed in the [security reference](../docs/security-reference.md).

A requirement without recorded evidence is never counted as met.

- A result is recorded only where a named test, or a named document, demonstrably covers what the requirement says.
- A test fails if any test named as evidence no longer exists.
- No requirement is recorded as failing. That is a statement about what has been examined, not a finding that nothing fails.
- Completing this assessment with a second person was planned before version 1.0. It has not happened; 1.0 was released without it ([ADR-031](../docs/adr/ADR-031-what-version-1-promises.md)) and it remains the first goal.

**This is not a compliance claim.** Kotidam is not certified against any standard and is not affiliated with OWASP.

## Decisions that need a security reviewer

- **Plain HTTP on loopback** (`V12.1`, `V12.2`, `V3.4.1`): recorded as a documented exception for the local profile.
- **No multi-factor authentication** (`V6.3.3`): open. Is possession of an owner-only local secret acceptable for a single-user loopback tool?
- **Secure cookies without TLS** (`V3.3.1`, `V3.3.3`): open until browser behaviour is tested in M1.
- **Encryption at rest** (`V11.3`) and **secret storage** (`V13.3.1`): open.
- **Content classification and anomaly detection for a local model** (`C2.2`, `C7.3.1`, `C11.4`): open.
