# ADR-018 — People decide about findings, with a reason; decisions come back when the facts change; nothing is merged automatically

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

After M3, Kotidam could list what scanners report but offered nothing to do about it. Triage is where security tools most often lose trust: a finding dismissed with one click and no reason disappears for good; an "accepted" risk is later counted as fixed; two different problems are merged and one is never looked at again. Kotidam keeps neither the code nor the scanner's snippet, so its knowledge of *where* a finding is stops at tool, rule, file and line.

## Linked research and evidence

Research items R4.1, R4.3 and R4.4. Code: `src/kotidam/core/triage.py`, migration `0004_triage.sql`, `src/kotidam/core/remediation.py`, `guidance/remediation/weaknesses.json`, `src/kotidam/web/ui/checks.js`. Tests: `tests/test_triage.py`, `tests/test_runner.py` (the pilot), `tests/test_scan_web.py`, `tests/test_browser.py`. Evaluation: `evals/triage/duplicates.json` with `python -m kotidam.triage_eval`.

## Options considered

1. **A free status field.** Simple, and exactly the one-click dismissal described above.
2. **Identity by the surrounding code,** so that a finding which moves keeps its decision. Needs the code or a hash of it stored per finding, and still cannot tell "moved" from "one fixed, a similar one added".
3. **Fixed states with required fields, decisions pinned to what they were based on, duplicates marked only by a person.** Chosen.

## Decision

- **States.** Not decided; needs investigation; confirmed (real, to fix); fixed; false alarm; risk accepted for now; duplicate. Only a person sets one. Every decision needs a reason of at least ten characters.
- **What each needs.** A false alarm or a fix needs a statement of what was checked. An accepted risk needs a named owner and an end date, in the future and at most 366 days away. A duplicate names another finding in the same project that is not itself a duplicate. The database enforces the same rules with its own constraints, so a bug in the application cannot store an unexplained dismissal.
- **Accepted is not fixed.** They are different states in the page, the counts and both exports. An accepted risk is never reported as resolved.
- **Fixed is a claim until a scan agrees.** A fix counts as confirmed only when a later *finished* scan that Kotidam ran itself no longer reports the finding. If a later scan still reports it, the finding is flagged. An imported file never confirms a fix, because Kotidam cannot know what it covered.
- **Decisions come back.** A decision records the scan, code fingerprint, tool version, severity and the file's SHA-256 it was based on. It is flagged "look again" when: an acceptance has ended; a dismissed finding that had stopped being reported is reported again; the scanner now rates it higher; the file has changed since a false alarm or acceptance was recorded; or a later scan still reports something marked fixed. Deciding again clears the flag. File change can only be detected for scans Kotidam ran.
- **History.** Every decision and withdrawal is appended to a history that is never edited, and to the activity log.
- **Each sighting is kept.** For every scan that reports a finding, Kotidam keeps the scan, severity, line and file fingerprint. Marking a duplicate does not delete or fold these.
- **No automatic merging.** A finding's identity stays as in ADR-017 (tool, rule, file, line, package, version). Kotidam *suggests* a possible duplicate in five narrow cases: same tool, rule and file where one is no longer reported and one is; same tool, rule and line in a file under another name whose contents were identical when scanned; same tool and vulnerability in a package whose version changed; two tools reporting the same vulnerability in the same package version; two tools reporting the same weakness on the same line. A person accepts or ignores the suggestion, may copy their earlier decision across, and can undo it.
- **How-to-fix notes** are fixed text chosen by weakness number or kind of finding, licensed CC BY-SA 4.0. They are general advice and say so. Where Kotidam has no note it shows none.
- **Command line.** `kotidam scan decide` and `kotidam scan reopen` apply the same rules.

## Consequences

- On the labelled fixtures (25 cases, 50 findings) no two different problems were stored as one. Five same problems were stored twice and all five were pointed out. A renamed file is pointed out only when its contents were identical in both scans; a file that was renamed and edited is not. Of twelve suggestions, ten were right; the two wrong ones are the case that cannot be told apart from a move, which is why they are only suggestions.
- A finding whose line shifts still appears as a new, undecided finding. That costs a click; the alternative risks hiding a new problem behind an old dismissal.
- Any edit to a file flags every dismissal in that file, including edits far from the finding. This is deliberately cautious and may prove noisy.
- There is one user and no roles, so "owner" is a name typed by the person deciding, not a verified identity.
- The fixtures were written by the same person who wrote the code.

## Revisit when

Real users report the file-change flag as too noisy; multi-user roles arrive (M6) and approval by a second person becomes possible; or a content-based identity can be had without storing code.
