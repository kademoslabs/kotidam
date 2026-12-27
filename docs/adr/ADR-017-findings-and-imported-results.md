# ADR-017 — Scanner results are untrusted input, stored as bounded findings, and never treated as proof

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Many users already run scanners. The first useful thing Kotidam can do is read their results, without needing any scanner installed. A results file is written by another program about code a stranger may have written: it can be huge, damaged, contain markup, secrets, addresses to fetch, or text aimed at an AI model. And a scan that failed, was cancelled, or covered little must never look like good news.

## Linked research and evidence

Research items R3.1, R3.4 and R3.5. Code: `src/kotidam/core/scan_formats.py`, `src/kotidam/core/findings.py`, migration `0003_scans.sql`, `src/kotidam/web/ui/checks.js`. Tests: `tests/test_scans.py`, `tests/test_scan_web.py`, `tests/test_browser.py`; recorded real output in `tests/data/scans/`; hostile files in `fixtures/adversarial/sarif/`.

## Options considered

1. **Store the uploaded file and render it.** Keeps everything, including secrets, snippets and markup.
2. **A general SARIF library.** A new dependency for a format of which a small part is needed.
3. **A small reader of the fields Kotidam uses, with hard limits, storing only normalised findings.** Chosen.

## Decision

- **Two formats:** SARIF 2.1.0 and CycloneDX JSON (any 1.x; tested with Trivy's 1.5 output and a hand-made 1.6 file). Recognised by content, not by file name. Anything else is refused with a reason.
- **Limits:** 20 MiB per file, 20 runs, 20,000 results, 20,000 components; text fields are cut to fixed lengths. A file that mixes tools is refused.
- **Nothing is fetched or opened.** Locations are kept as text. Addresses with a scheme other than a local file are dropped and counted. Paths that climb out of the project are dropped and counted. External property files are noted and ignored.
- **What is not stored:** the file itself (only its SHA-256), code snippets, markdown variants of messages, links, tool fingerprints. Every stored text passes the secret filter first. Text is shown in the page as text only.
- **A finding** has a tool, rule, kind (in your code, secret in a file, third-party part), title, message, severity, CWE, CVE, file and line or package and versions. Severity comes from the tool's own rating where it gives one; otherwise it is "not rated". Kotidam does not invent a score.
- **The same finding is stored once.** Its identity is a hash of tool, rule, path, line and package. Importing the same file again adds nothing and says so.
- **Scan states:** running, finished, incomplete, failed, cancelled, plus "out of date" when the code has changed since. Only a finished scan of the current code counts as a result. Everything else says in words that it tells you nothing about your code. With no finished scan, the summary never says "nothing found"; with one, it says no findings is not proof of security.
- **"No longer reported"** is set only when a scanner Kotidam ran itself finishes and does not report a finding it reported before. An import never clears anything, because Kotidam cannot know what an imported file covered.
- **Inventory is separate.** The list of third-party parts is not a list of problems and is shown apart from findings.
- **Requirements.** Kotidam suggests a possibly related requirement from a small fixed table (by CWE, or by kind). A person makes the link. A link never changes a requirement's verdict to met or not met. If the requirement had been marked met and the finding is still reported, its evidence is marked out of date.
- **Export:** one JSON report (scans with their states and limits, findings, inventory) and SARIF 2.1.0 of current findings.
- **AI:** findings are not sent to the model in this milestone.

## Consequences

- Imports work with no scanner, no sandbox and no AI model, on every platform.
- Detail present in the original file but not in Kotidam's fields is lost; the user keeps their own file.
- If a line number shifts, a finding appears as a new one and the old one as no longer reported.
- There is no triage yet (false positive, accepted, fixed): that is milestone M4.

## Revisit when

Triage is built (M4); a user needs another format; or line-shift churn proves annoying enough to justify a content-based identity.
