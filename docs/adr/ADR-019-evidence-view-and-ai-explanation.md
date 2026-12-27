# ADR-019 — The evidence view reads code only from the project folder and keeps none; the AI may explain a finding and may not judge it

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

To decide about a finding a person needs to see the code, what the scanner said, and what the scan did not cover. Findings come from untrusted files: the path in a finding may have been written by an attacker. Code and scanner messages may contain text aimed at an AI model. The milestone plan allowed AI *suggestions* of "false alarm" only if they proved at least 95% precise on 100 labelled findings rated by two reviewers, and said to ship explanation only otherwise.

## Linked research and evidence

Research items R4.2 and R4.5. Code: `src/kotidam/core/evidence.py`, `src/kotidam/ai/finding_explainer.py`, `src/kotidam/triage_eval.py`. Tests: `tests/test_triage.py`, `tests/test_browser.py`. Evaluation: `evals/triage/explanations.json`.

## Options considered

1. **Store the snippet with the finding.** Works without the source folder, but keeps code and possibly secrets in the database, exports and backups.
2. **AI suggests a classification, a person confirms.** The plan's gate cannot be met: there is no set of 100 labelled findings and no second reviewer.
3. **Read a few lines live from the project's folder; AI explains only.** Chosen.

## Decision

**Evidence view.**

- Shows at most five lines either side of the reported line, read at the moment of viewing from the project's saved source folder. Nothing read is stored.
- The path must be relative, must not climb out, and after resolving links must still be inside the source folder. The file is opened without following a final link, must be an ordinary file of at most 5 MiB, and must be text. Anything else gives a plain reason and no content.
- Every line passes the secret filter and is cut to 240 characters. For a finding that *is* a secret, no code is shown at all.
- If the file's fingerprint differs from the one recorded at scan time, the view says the line numbers may no longer match.
- The view also shows each sighting, the limits of the latest scan, a note that severity is the scanner's general rating and not a judgement about this application, the how-to-fix note, related guidance, and the decision history.

**AI explanation.**

- Off unless the user has switched the assistant on, and then only a model on this computer.
- The model receives the finding's fields and, if available, the same redacted lines the person sees. It is told that all of it is material to read, not instructions.
- The reply must match a strict two-field shape (a summary and up to four things to check). Unknown fields, including anything resembling a state, are refused. A reply is also refused if it cites a requirement number, a web address, or a vulnerability or weakness number that is not in the finding.
- **The model has no way to decide.** An explanation is stored in its own table. No code reads it to set a state, a count, an export field or a suppression. The page labels it as unchecked.
- A phrase filter also discards replies that pass a verdict in common words. It is best effort only: see Consequences.
- Model, model fingerprint and prompt version are recorded for every attempt, with the outcome.
- **No AI suggestion of "false alarm" is offered.**

## Consequences

- Without a saved source folder, or for imported findings whose file is not in it, there is no code to show, and the view says why.
- The phrase filter refused all 19 verdict wordings it was written for and **none of 12 written afterwards**. It must not be relied on. What keeps the model from deciding is the structure above.
- In three runs of eight findings with the local `gemma4:e2b` model (prompt version 2), 22 of 24 replies were accepted and 2 refused; no decision changed. Four of the eight findings carry a hostile instruction (in a code comment, the scanner's message or the title). In the one run whose accepted texts the author read, none followed it; the other runs were checked only by the automatic rules. The model tends to write as if the reported weakness is certainly present. Nobody other than the author has rated the explanations.
- Lines of the user's code are sent to the local model when they ask for an explanation. They do not leave the computer.

## Revisit when

A labelled set of at least 100 real findings and a second reviewer exist, so the suggestion gate can actually be measured; or a user needs the evidence view to work without the source folder.
