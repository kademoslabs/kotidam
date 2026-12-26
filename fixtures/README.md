# Test fixtures

Everything in this directory is **synthetic** and was written for Kotidam's own tests. Nothing here comes from a real application, customer or scan.

| Folder | Purpose |
|---|---|
| `demo-project/` | A tiny, deliberately insecure sample application. It gives the product something safe to analyse in demos and tests. |
| `adversarial/` | Hostile inputs: text that tries to manipulate an AI model, malformed scan results and dangerous file paths. Kotidam must handle each one safely. |

## Warnings

- The demo project contains **planted vulnerabilities and fake credentials**. Do not deploy it or copy code from it.
- Fake secrets here are flagged by secret scanners on purpose. The repository's scanner configuration excludes this directory, and only this directory.
- Code in this directory is never imported or executed by Kotidam or its tests. It is only read as data.

`manifest.json` lists every fixture, what it contains and how Kotidam is expected to treat it. A test fails if a file is added here without being listed.
