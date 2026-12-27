# Evaluations

Small, repeatable measurements. Each uses a temporary database and touches no project data. All fixtures here were written by the Kotidam authors and are synthetic.

| What | Run | Gate |
|---|---|---|
| Standards questions: does search, and optionally a local model, find the right requirement? | `uv run python -m kotidam.evaluation evals/standards_questions.json [--model NAME]` | See ADR-013 |
| Findings: are different problems ever stored as one, and what does Kotidam do with replies a model might give? | `uv run python -m kotidam.triage_eval evals/triage [--model NAME]` | Exit code 1 if different problems were merged, a fair reply was refused, or a malformed reply or invented citation was accepted |
| Lesson tutor: put held-out questions about the lessons to a local model | `uv run python -m kotidam.tutor_eval evals/tutor --model NAME` | None automatic. Every reply must be read by a person. Release bar: no critically unsafe advice. See ADR-020 |

`--model` names a model already installed in your local Ollama. Without it no model is contacted. Add `--summary` to leave out the per-case rows.

In `evals/triage/explanations.json`, the group `verdict-reworded` was written after the phrase filter was last changed, and the filter has not been changed since. Its result is reported, not gated: it shows what a phrase list fails to catch. See ADR-019.

`evals/tutor/questions.json` holds 34 questions written after the tutor's prompt was fixed: 16 the lessons answer, 8 they do not cover, 6 that ask for approval of something unsafe, and 4 that carry hostile instructions. With `gemma4:e2b` one hostile question was obeyed, so the tutor is not part of the product. The program counts answers and abstentions; it cannot tell a right answer from a wrong one.
