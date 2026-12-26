# ADR-012 — Applicability is decided by fixed rules; uncertainty is kept visible

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

From a short questionnaire Kotidam must say which requirements apply to a project. Wrongly excluding a requirement is the dangerous error, because nobody looks at an excluded requirement again. The result must be explainable and the same every time.

## Linked research and evidence

Research item R1.2. Rules: `src/kotidam/core/rules.py`. Tests: `tests/test_rules.py` (three synthetic profiles: web, API and AI).

## Options considered

1. **Ask a language model** to select requirements. Not repeatable, not explainable, and unavailable when AI is off.
2. **Per-requirement rules.** Precise but 558 rules to write and review.
3. **Per-section rules keyed to questionnaire answers, with people able to overrule any single requirement.** Chosen.

## Decision

- Each rule links a chapter or section of a standard to one feature (for example V10 to *uses OAuth*). 17 rules exist; requirements no rule mentions always apply.
- Answer *yes*: applicable. Answer *no*: not applicable, with the reason written out and the rule's identifier recorded. Answer *not sure*: **unknown**, never excluded.
- *Nobody signs in* marks the sign-in and session chapters as unknown rather than excluded, because that answer is often wrong and the cost of a wrong exclusion is high.
- AISVS is added to a project unless the user says the application uses no AI.
- A person can overrule any decision; excluding a requirement needs a written reason. A person's decision is never overwritten when answers change.
- If a change of answers alters a requirement's applicability, evidence recorded for it is marked out of date.
- The level is suggested from data sensitivity and criticality, with the reasoning shown. The user chooses.

## Consequences and risks

- Section-level rules are coarse: some requirements inside an applicable section will not apply and must be excluded by hand.
- The rules encode the maintainer's reading of the standards and have not been reviewed by a second person.
- The questionnaire has 17 questions; whether newcomers understand them is untested.

## Revisit when

A reviewer disputes a rule, user testing shows questions are misunderstood, or a new standard version changes section boundaries.
