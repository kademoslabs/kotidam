# ADR-013 — The AI assistant is optional, local, tool-less and checked against the catalogue

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

A language model can explain a requirement in friendlier words, but it can also invent requirements, follow instructions hidden in text, and leak what it is given. Kotidam must be complete without it.

## Linked research and evidence

Research item R1.3. Code: `src/kotidam/ai/`. Tests: `tests/test_ai.py`. Evaluation: `evals/standards_questions.json` and `python -m kotidam.evaluation`.

## Options considered

1. **No AI in M1.** Safest, but postpones learning how well a small local model performs.
2. **Embeddings-based retrieval plus a model.** Better at paraphrase, but needs a second model download and a vector store.
3. **Keyword search always; an optional local model that may only explain what the search found.** Chosen.

## Decision

- Off by default. Switched on only by `kotidam ai enable --model NAME`, and only for a model already installed in Ollama on this computer. Kotidam never downloads a model.
- The adapter connects to `127.0.0.1` only. Only the port is configurable. Proxy settings are ignored, redirects are not followed, and models that run on a remote service (including Ollama cloud models) are refused.
- The interface to a model is text in, text out. There is no way to give it tools, files or network access.
- Search runs first, limited to the project's standards and level. The model receives the question (with likely secrets removed) and at most six requirements.
- The reply format given to the model restricts citations to the identifiers the search returned.
- The reply must match a strict schema, cite at least one requirement, cite only requirements the search returned, and mention no other requirement identifier. Otherwise it is discarded and the user sees the search results with a notice.
- Model output is never stored and never changes a decision. Each call is recorded (model, digest, prompt version, what was retrieved, outcome) without the question or the answer.
- If the model is missing or stopped, the user is told what to do and gets search results. There is no remote fallback.

## Consequences and risks

- Keyword search misses questions worded very differently from the standards; a list of everyday synonyms helps but is hand-written.
- A cited answer can still be wrong. Automatic checks prove the citation exists, not that the explanation is faithful; that needs human review of the evaluation output.
- Citations are produced by the model and then verified against the retrieved set, rather than produced by the retrieval step itself as `aisvs:1.01:C7.4.2` asks. That requirement stays unassessed.
- Redaction catches common shapes of secret only.
- From 0.9 a model must pass a check before it is switched on, only the approved model file is used, and text that reads like an instruction is not sent ([ADR-030](ADR-030-model-approval-and-input-screening.md)). The citation point above is recorded there as not met.

## Revisit when

Evaluation shows search quality limits usefulness (consider embeddings), a second model runtime is requested, or any feature would need the model to act rather than explain.
