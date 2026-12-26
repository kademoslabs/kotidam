# Research spikes

Small, reproducible experiments that back the architecture decisions made in milestone M0. They are evidence, not product code, and nothing here is shipped to users.

| Spike | Question | Run it |
|---|---|---|
| `local_ui/` | Can a browser UI be served safely from the loopback interface, with no account, no public DNS name and no outbound connection? | `uv run python -m spikes.local_ui` then open <http://127.0.0.1:8787> |
| `fts5/` | Is SQLite's built-in full-text search fast and accurate enough to look up requirements without a vector database? | `uv run python -m spikes.fts5` |

Both spikes have tests that run with the rest of the suite: `uv run pytest`.

Only synthetic data is used.
