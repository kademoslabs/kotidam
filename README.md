<p align="center">
  <img src="assets/branding/kotidam-banner.png"
       alt="Kotidam. Secure software engineering. Open source. Local-first. Secure by design."
       width="100%">
</p>

<p align="center">
  <a href="https://dl.circleci.com/status-badge/redirect/gh/kademoslabs/kotidam/tree/main">
    <img alt="CircleCI build status on main"
         src="https://img.shields.io/circleci/build/github/kademoslabs/kotidam/main?style=flat&amp;label=build">
  </a>
  <a href="https://pypi.org/project/kotidam/">
    <img alt="Version on the Python Package Index"
         src="https://img.shields.io/pypi/v/kotidam?style=flat&amp;color=2167b8">
  </a>
  <a href="https://github.com/kademoslabs/kotidam/blob/main/pyproject.toml">
    <img alt="Supported Python versions: 3.12, 3.13 and 3.14"
         src="https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-2167b8?style=flat">
  </a>
  <a href="https://github.com/kademoslabs/kotidam/blob/main/LICENSE">
    <img alt="Code licence: Apache-2.0"
         src="https://img.shields.io/badge/license-Apache--2.0-087d6d?style=flat">
  </a>
  <a href="https://github.com/kademoslabs/kotidam/blob/main/LICENSES/CC-BY-SA-4.0.txt">
    <img alt="Guidance licence: CC BY-SA 4.0"
         src="https://img.shields.io/badge/guidance-CC%20BY--SA%204.0-087d6d?style=flat">
  </a>
  <a href="https://github.com/kademoslabs/kotidam/blob/main/standards/README.md">
    <img alt="Referenced standard: OWASP ASVS 5.0.0"
         src="https://img.shields.io/badge/OWASP%20ASVS-5.0.0-081521?style=flat">
  </a>
  <a href="https://github.com/kademoslabs/kotidam/blob/main/standards/README.md">
    <img alt="Referenced standard: OWASP AISVS 1.01"
         src="https://img.shields.io/badge/OWASP%20AISVS-1.01-081521?style=flat">
  </a>
</p>

<p align="center">
  <b>Kotidam</b> (KOH-tee-dam) is an application security workspace that runs entirely on your own computer.<br>
  It takes a project from "which security requirements apply to us?" to "are we ready to release?" in one place.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/install.md">Install</a> ·
  <a href="docs/getting-started.md">Guide</a> ·
  <a href="docs/faq.md">FAQ</a> ·
  <a href="docs/capabilities.md">What works where</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
    <img src="docs/images/overview-light.png" alt="A project's overview in Kotidam: one next step, and four stages with their state" width="860">
  </picture>
</p>

## Why Kotidam

- **Private by construction.** No account, no cloud service, no usage data. While it runs it makes no connection to the internet, and this is tested on a machine with no network at all.
- **One guided path.** Every project shows a single next step. "Not sure" is always an accepted answer.
- **Grounded in the standards.** Requirements come from OWASP ASVS 5.0.0 and OWASP AISVS 1.01, pinned, checksummed and quoted exactly.
- **People decide.** Every decision needs a reason. Nothing is dismissed, merged or marked as fixed automatically.
- **AI is optional.** Everything works without a model. A local model may explain; it can never decide, and it has no say in the release check.

## What you can do with it

| Step | What Kotidam does |
|---|---|
| **Plan** | Answer a short questionnaire and get the security requirements that apply to your application, each in plain language beside the standard's own text |
| **Design** | Draw how the application fits together and get a list of what could go wrong; decide what to do about each item |
| **Check** | Import results from any scanner (SARIF, CycloneDX), or on Linux let Kotidam run Gitleaks, Semgrep or Trivy in a sandbox with no network |
| **Fix** | See the code, read how to fix that kind of problem, and record a decision: confirmed, fixed, false alarm, risk accepted until a date, or duplicate |
| **Learn** | Six short lessons and two exercises, with examples in Python and TypeScript, suggested when your project gives a reason |
| **Review** | Check the project against a release policy, in the browser or in a build pipeline, and export one checksummed record of where it stands |

<table>
  <tr>
    <td width="50%"><img src="docs/images/design.png" alt="Drawing a design and reviewing threats"></td>
    <td width="50%"><img src="docs/images/review.png" alt="The Review page: what blocks a release and what is in order"></td>
  </tr>
  <tr>
    <td align="center"><sub>Design and threats</sub></td>
    <td align="center"><sub>Review before a release</sub></td>
  </tr>
</table>

## Quick start

With Python 3.12 or newer:

```bash
pip install kotidam
kotidam start
```

Your browser opens on a page served from your own computer. Choose **Look at a sample project** to explore, or **Start a new project** and answer the questions.

**No Python?** Download the self-contained package for Linux, macOS or Windows from the [releases page](https://github.com/kademoslabs/kotidam/releases), unpack it and run `kotidam start` from the folder. It includes everything it needs. See the [install guide](docs/install.md#self-contained-package).

- Stop with `Ctrl+C`.
- If something looks wrong, run `kotidam doctor`. It names each problem and how to fix it.
- Everything Kotidam stores is in one private folder; `kotidam uninstall` removes it.

<details>
<summary>Other ways to install</summary>

| Route | Command or link |
|---|---|
| Isolated from your other Python work | `pipx install kotidam` or `uv tool install kotidam` |
| A computer with no internet | [Offline bundle](docs/upgrading.md#installing-without-internet) |
| From source, to contribute | `git clone https://github.com/kademoslabs/kotidam.git && cd kotidam && uv sync && uv run kotidam start` |

On Debian and Ubuntu, use `pipx` or a virtual environment: the system refuses a bare `pip install`. The [install guide](docs/install.md) covers every route, checking a download, updating and removing.

</details>

## Use it in a build pipeline

The release check runs from a terminal and answers with an exit code. Your build server needs no Kotidam data: export the record on your workstation, commit it, and check the file.

```bash
kotidam evidence export "My project" -o kotidam-assurance.json   # on your workstation
kotidam gate --record kotidam-assurance.json                     # in the pipeline
```

| Exit code | Meaning |
|---|---|
| `0` | Nothing in the record blocks a release |
| `1` | Something blocks: for example a serious finding with no settled decision |
| `3` | Kotidam cannot say yet: something is undecided, unchecked or out of date |
| `2` | The check could not run |

Missing information is never read as a pass. The rules live in a small policy file you can change; see [Using the release check](docs/ci.md).

## Project status

**Version 1.0.0: stable, and not yet independently reviewed.**

Every feature in the table above is built and covered by automated tests on Linux with Python 3.12, 3.13 and 3.14, and the test suite also runs on macOS and Windows.

**What 1.0 promises.** Your data, the commands, the files Kotidam writes and its privacy rules stay compatible for the whole 1.x series. Updating copies your data first. The details are in [ADR-031](docs/adr/ADR-031-what-version-1-promises.md).

**What 1.0 does not mean.** Read these before relying on Kotidam:

- **No independent security review yet.** Kotidam applies OWASP ASVS and AISVS to itself and publishes the result, gaps included, in [security/](security/README.md): every applicable requirement has been assessed by the project, and the ones it fails are listed. Nobody outside the project has checked it.
- **No pilot group yet.** Ease of use has been tested by automated journeys and by the maintainer, not by a group of developers. [Tell us how it went](https://github.com/kademoslabs/kotidam/issues/new/choose).
- **One maintainer.** Lessons, rules and decision records have not been reviewed by a second person.
- **Releases are checksummed, not signed.** macOS and Windows warn about the self-contained packages; `pip` is unaffected.
- **No AI model has passed Kotidam's own check yet.** The assistant is optional; see the [list of tested models](security/ai-bom.cdx.json).

If you can help with any of these, see [CONTRIBUTING.md](CONTRIBUTING.md).

Kotidam does not certify anything. Its records and its release check describe what you recorded; they do not prove that an application is secure or that it complies with a standard.

What is tested on which system is listed in [What works where](docs/capabilities.md). In short:

| | Linux and WSL2 | macOS | Windows |
|---|---|---|---|
| Requirements, design, importing scan results, decisions, lessons, review | Tested on every change | Tested on every change (Apple silicon) | Tested on every change |
| Self-contained package | Built and used on every change | Built and used on every change | Built and used on every change |
| Running scanners inside Kotidam | Yes, sandboxed | No: import results instead | No: import results instead |

## Documentation

| | |
|---|---|
| [Installing](docs/install.md) | pip, self-contained packages, offline, from source |
| [Getting started](docs/getting-started.md) | First use, every page and command |
| [FAQ](docs/faq.md) | Short answers to common questions |
| [Privacy](docs/privacy.md) | Exactly what stays on your computer, and what uses the internet and when |
| [Using the release check](docs/ci.md) | Policies, exit codes and pipeline examples |
| [Updating, going back and offline install](docs/upgrading.md) | Verify a release, update, roll back, install with no internet |
| [What works where](docs/capabilities.md) | Each capability, the systems it is tested on, and its limits |
| [Architecture](docs/architecture.md) and [decision records](docs/adr/README.md) | How it is built and why |
| [Threat model](security/threat-model.md) and [security assurance](security/README.md) | How Kotidam applies the standards to itself |
| [Security reference](docs/security-reference.md) | Input rules, limits, sessions, secrets, logs and known shortfalls in one place |
| [Roadmap](docs/ROADMAP.md) and [changelog](CHANGELOG.md) | Where it is going and what changed |

## Contributing

Corrections to the lessons and plain-language guidance are especially welcome, as are reports from macOS and Windows.

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [development setup](docs/development-setup.md). Development uses [uv](https://docs.astral.sh/uv/): `uv sync` followed by `uv run pytest` is the whole setup.
- Questions and ideas: see [SUPPORT.md](SUPPORT.md).
- Found a vulnerability? Please report it privately, as described in [SECURITY.md](SECURITY.md).
- Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licence

- Code: [Apache-2.0](LICENSE).
- Kotidam's lessons and plain-language guidance, which derive from the OWASP standards: [CC BY-SA 4.0](LICENSES/CC-BY-SA-4.0.txt).
- OWASP ASVS and OWASP AISVS under [`standards/`](standards/README.md) remain under their original CC BY-SA 4.0 licence.
- The Kotidam name and logo under [`assets/branding/`](assets/branding/README.md) identify this project; see the note there before reusing them.

See [NOTICE](NOTICE). Kotidam is not affiliated with or endorsed by OWASP.
