# Maintainers

| GitHub account | Role |
|---|---|
| `kademos-admin` | Project owner and lead maintainer |

Maintainers approve architecture decision records, review changes and decide on releases. No maintainer may approve their own release exception.

## What the project needs

**A second maintainer who can act as security reviewer.** Until there is one:

- changes are reviewed by their author only;
- the applicability rules, lessons, threat rules, release-check rules and decision records carry the status "reviewer pending";
- no version will be called stable.

This is the project's largest open risk and is stated wherever it matters.

## How the project is looked after

| Matter | Who | How |
|---|---|---|
| Vulnerability reports | Lead maintainer | Private GitHub advisories; targets in [SECURITY.md](SECURITY.md) |
| Dependency updates | Lead maintainer | Dependabot proposes, after a seven-day cool-down; each is reviewed; a dependency audit runs on every pipeline. Time frames are in the [dependency register](docs/dependencies.md) |
| New versions of ASVS or AISVS | Lead maintainer | Added beside the existing version, never in place of it, following [`standards/README.md`](standards/README.md); the applicability rules and guidance are then reviewed against the changes |
| Lessons and plain-language guidance | Lead maintainer; corrections welcome from anyone | Each lesson records its review date; a correction is a pull request |
| Releases | Lead maintainer | [Release checklist](docs/release-checklist.md): built by CI from a tag, published after a person approves; repeatable and checksummed |
| The Python inside the self-contained packages | Lead maintainer | Watch Python security releases; publish a new Kotidam version when one affects it |
| Publishing secrets | Lead maintainer | One project-scoped Package Index token in a restricted CircleCI context; rotated when a maintainer leaves and at least yearly |
| Supported systems | Lead maintainer, with reports from users | [What works where](docs/capabilities.md) is updated with each release |
| The gates for a stable version | See below | |

## What must be true before version 1.0

1. An independent security review, with its serious findings resolved.
2. A second maintainer, so that review and release are done by different people.
3. A group of developers who did not build Kotidam have completed its main workflow from the documentation alone.
4. The test suite has run on macOS and Windows for the release itself, or those systems are described as untested.
5. Releases are signed, or the documents continue to say plainly that they are not.

## Becoming a maintainer

Contribute for a while, in code, lessons or review. Maintainers are added by agreement of the existing maintainers and recorded in this file and in [`.github/CODEOWNERS`](.github/CODEOWNERS). If you have application security experience and would like to review, please open an issue to say so.

## If the project stops being maintained

This file and the README will say so. The code and guidance remain under their licences, and your data remains readable: it is one SQLite file, with exports in open formats.
