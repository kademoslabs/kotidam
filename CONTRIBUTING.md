# Contributing to Kotidam

Thank you for your interest. Kotidam is at version 1.0: the planned features are built, and the project now most needs people to try it, report what is unclear, and review it. [What works where](docs/capabilities.md) shows the current state, and [MAINTAINERS.md](MAINTAINERS.md) what is still missing.

Good first contributions:

- **Tell us how it went.** The [feedback form](https://github.com/kademoslabs/kotidam/issues/new/choose) takes two minutes.
- **Report how your AI model did.** Run `kotidam ai report` and paste it into a "Model report". No model has passed on the project's own machine yet.
- A report from macOS or Windows, a correction to a lesson or to plain-language guidance, a missing FAQ answer.
- An issue labelled [`good first issue`](https://github.com/kademoslabs/kotidam/labels/good%20first%20issue) or [`help wanted`](https://github.com/kademoslabs/kotidam/labels/help%20wanted).

Stable interfaces are listed in [ADR-031](docs/adr/ADR-031-what-version-1-promises.md). A change that breaks one needs a decision record first.

By taking part you agree to follow the [code of conduct](CODE_OF_CONDUCT.md). Security problems go through the [security policy](SECURITY.md), never through public issues.

## Getting set up

Follow [development setup](docs/development-setup.md), then:

```bash
uv sync            # install the locked dependencies into .venv
uv run pytest      # run the tests
```

## Before you open a pull request

Run the same checks as CI:

```bash
uv run ruff format .
uv run ruff check .
uv run mypy
uv run python -m kotidam.controls
uv run pytest
```

CI runs on CircleCI ([`.circleci/config.yml`](.circleci/config.yml)); the project does not use GitHub Actions. Changes that touch the release script can be checked with `uv run python scripts/release.py build`.

Record user-visible changes in [CHANGELOG.md](CHANGELOG.md).

## Ground rules

These rules protect the promises Kotidam makes to its users. A change that breaks one will not be merged.

1. **No outbound connections at runtime.** No telemetry, no update checks, no remote fonts or scripts, no cloud fallback.
2. **AI is optional and never decides.** Every feature must work with no model installed. Model output is a suggestion; it cannot change a verification result, suppress a finding or pass a gate.
3. **No invented requirement references.** Requirement identifiers are fully qualified (`asvs:5.0.0:V1.2.5`) and must resolve against the pinned standards.
4. **Synthetic data only.** Never put real source code, credentials, scan results or customer information in the repository, an issue, a pull request or a CI log.
5. **Untrusted input is validated at the edge.** Files, scan results, repository content and model output are all untrusted.
6. **Every security-relevant behaviour has a negative test** showing that the unsafe case is refused.
7. **New dependencies need a reason.** Add the dependency to [the dependency register](docs/dependencies.md) with its purpose, licence and network behaviour.
8. **Decisions are written down.** A significant design choice needs an [architecture decision record](docs/adr/README.md).
9. **Update the control matrix** under `security/controls/` in the same pull request when a change affects a security control, and the [threat model](security/threat-model.md) when it changes a trust boundary.

## How work flows

Backlog → Research → Decision review → Ready for development → Implementation → Security and QA review → Done.

- Research comes first. Use the [research record template](docs/templates/research-record.md) and record sources, versions and licences.
- Keep pull requests small and focused on one thing.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), for example `feat: add requirement search` or `fix: reject oversized imports`.
- Standards content under `standards/` is never edited; see [its README](standards/README.md).

### Suggested issue labels

`research`, `architecture`, `security`, `privacy`, `frontend`, `backend`, `local-ai`, `standards`, `scanner`, `education`, `developer-experience`, `testing`, `documentation`, `good-first-issue`, `release-blocker`.

## Using AI coding tools

AI-assisted contributions are welcome and are held to the same standard as any other. Read [AI-assisted development](docs/ai-assisted-development.md) first. In short: you are responsible for every line you submit, generated code is reviewed as untrusted, and no private data may be given to an AI tool.

## Licensing of contributions

- Code contributions are licensed under Apache-2.0.
- Contributions to plain-language security guidance are licensed under CC BY-SA 4.0.

See [ADR-002](docs/adr/ADR-002-licensing.md).
