# Evaluations

Small, repeatable measurements. Each uses a temporary database and touches no project data. All fixtures here were written by the Kotidam authors and are synthetic.

| What | Run | Gate |
|---|---|---|
| Standards questions: does search, and optionally a local model, find the right requirement? | `uv run python -m kotidam.evaluation evals/standards_questions.json [--model NAME]` | See ADR-013 |
| Findings: are different problems ever stored as one, and what does Kotidam do with replies a model might give? | `uv run python -m kotidam.triage_eval evals/triage [--model NAME]` | Exit code 1 if different problems were merged, a fair reply was refused, or a malformed reply or invented citation was accepted |

`--model` names a model already installed in your local Ollama. Without it no model is contacted. Add `--summary` to leave out the per-case rows.

In `evals/triage/explanations.json`, the group `verdict-reworded` was written after the phrase filter was last changed, and the filter has not been changed since. Its result is reported, not gated: it shows what a phrase list fails to catch. See ADR-019.
