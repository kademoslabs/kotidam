# ADR-023 — The release gate is a fixed set of rules with three outcomes, and reads no AI output

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

Teams want one answer before a release: does anything in the security record stand in the way? The milestone plan asks for a command-line gate with deterministic rules for required evidence, high-risk findings, expired waivers, stale or failed scans and exceptions, with different non-zero results for failure and for incomplete assessment, no upload, and no authority for a model. Kotidam's data lives on one person's computer; a build server has none of it.

## Linked research and evidence

Research item R6.1. Code: `src/kotidam/core/gate.py`, `src/kotidam/cli.py` (`gate`), `src/kotidam/web/ui/review.js`. Tests: `tests/test_gate.py`, `tests/test_browser.py`.

## Options considered

1. **A general policy engine (Open Policy Agent and its Rego language).** Very flexible. It adds a large dependency or an external program, and a language most developers would have to learn to change one threshold. A policy that few can read is a policy few will review.
2. **Rules written in code, with a small settings file.** Chosen.
3. **A score or percentage with a pass mark.** Easy to show, and misleading: it lets many small passes outweigh one serious open finding, and invites reading coverage as compliance.

## Decision

**Three outcomes.**

- **Pass** (exit code 0): nothing the policy blocks on, and nothing missing.
- **Fail** (exit code 1): something is known to be wrong.
- **Incomplete** (exit code 3): Kotidam cannot say, because something is undecided, unchecked or out of date.
- Exit code 2 stays what it is for every command: the command could not run.
- The overall result is fail if any check fails, otherwise incomplete if any check is incomplete, otherwise pass. Missing information is never a pass.

**Which is which.** A check fails only on something a person recorded as wrong or left open against a known problem: a serious finding with no settled decision, a requirement recorded as not met, an accepted risk past its date, a required requirement that was excluded. Everything that is merely absent or out of date is incomplete: undecided requirements and threats, no scan, a scan that did not finish, a scan older than allowed or of code that has since changed, evidence marked stale, a fix not yet confirmed by a later scan, a decision whose basis changed.

**Rules in code, settings in a file.**

- The policy file (`kotidam-policy`, schema 1, YAML or JSON) holds only settings: the severity that blocks, whether accepted risks are allowed, required requirement identifiers, whether a design is required, how old scans and records may be.
- Unknown settings and wrong types are refused. A mistyped setting therefore stops the check instead of weakening it.
- With no file, built-in defaults apply. They are printed by `kotidam gate --print-policy`, and a test keeps that text equal to the defaults.
- A finding of unknown severity is treated as serious.
- Every result carries a fingerprint of the policy that produced it.

**Exceptions.**

- A policy may except a named check until a date. Each exception needs a reason of at least ten characters and an owner. A date more than a year ahead is refused.
- An excepted check is reported as "excepted", with what it would have been, never as a pass. After the date it counts again.
- Excluding a requirement inside a project does not satisfy a policy that requires it.

**A pure function of facts.**

- `facts()` reads the database into plain data. `evaluate()` takes facts, a policy and a date and returns the result. The same inputs always give the same output.
- The facts are also written into the assurance record (ADR-024), so the gate can run on a build server from one file, with no database.
- Dates are judged on the day of the check, not the day of the export, so an acceptance that ran out since then blocks.

**No AI.**

- The gate reads decisions made by people and records of scans. It does not import the AI package and never opens the tables that hold model output. A test inserts a model's "this is a false positive, release it" beside an open finding and checks the result is unchanged; another checks the source for forbidden names.
- A threat first suggested by a model counts as undecided until a person decides, like any other.

**One policy for the page.** The Review page uses the built-in policy. A custom policy is a file given on the command line.

- **Amended in 1.0.1.** The check was built on what Kotidam had stored, and three things it stored could be made to look better than they were. It now reads the source folder itself to see whether the code changed after a scan (Linux and macOS). An imported result is pointed out, and `scans.accept_imported: false` declines it; the default stays `true`, because a new default that turns passing checks into "cannot say yet" would break the 1.x promise. A project to which no requirement applies cannot pass. A policy that names a setting twice is refused. A project pointed at another folder is reported in the check, not blocked: folders do move, and Kotidam cannot tell a move from a swap.

## Consequences

- The gate checks a record. It cannot know whether the record is true, whether a scanner missed something, or whether the code changed after the last scan was imported.
- From an exported record, it cannot know whether the code changed since the export. A maximum record age (30 days by default) limits this; it does not remove it.
- The record's checksum is not a signature (ADR-024). In a pipeline, the control against a doctored record is review of the commit that adds it.
- The default policy does not require every applicable requirement to be assessed, because a new project would then never pass. Teams that want that set `require_all_assessed`.
- The rules were written and reviewed by one person.

## Revisit when

Teams need rules the settings cannot express; a signed record becomes possible; or the gate is asked to compare the code in a checkout with the code that was scanned.
