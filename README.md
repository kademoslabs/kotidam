<p align="center">
  <img src="assets/branding/kotidam-banner.png"
       alt="Kotidam - Secure Software Engineering"
       width="100%">
</p>

<h1 align="center">Kotidam</h1>

<p align="center">
  Kotidam (KOH-tee-dam) is a private, local-first application security platform for everyday development. Requirements, threat modelling, scanning, triage and developer education in one self-hosted platform.
</p>


## Project status

**Early alpha (milestone M5).** You can create a project, answer a short questionnaire and get the list of OWASP security requirements that apply to it, track which ones you have met, and export the record. You can also draw how your application fits together, get a list of what could go wrong, decide what to do about each item, and link it to requirements and planned checks. You can import results from security scanners (SARIF and CycloneDX), or on Linux have Kotidam run Gitleaks, Semgrep or Trivy if you already have them, inside a sandbox with no network and no access to your other files. For each finding you can see the code, read a short note on how to fix that kind of problem, and record a decision with your reason: confirmed, fixed, false alarm, risk accepted until a date, or duplicate. Kotidam asks you to look again when a decision's basis changes, and never counts an accepted risk as fixed. The optional local AI can explain a finding; it cannot decide anything. Each project has an overview with one next step, and six short lessons and two exercises, with examples in Python and TypeScript, work offline without any AI. The pages have a light and a dark theme that you choose. It has had no independent security review; do not rely on it for anything important yet.

What Kotidam is designed to be:

- **Local.** It runs on your own computer. No account, no cloud service, no data leaving the machine.
- **Guided.** One path: Start → Plan → Design → Check → Fix → Learn → Review.
- **Grounded.** Built on OWASP ASVS 5.0.0 and OWASP AISVS 1.01, quoted exactly and never invented.
- **AI-optional.** Everything works without an AI model. A model may explain; a person decides.

## Quick start

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) (it brings its own Python) and a web browser.

```bash
git clone https://github.com/kademoslabs/kotidam.git
cd kotidam
uv sync
uv run kotidam start
```

Your browser opens on a page served from your own computer. Choose **Look at a sample project** to explore, or **Start a new project** and answer the questions. "Not sure" is always an acceptable answer.

Stop with `Ctrl+C`. If something looks wrong, run `uv run kotidam doctor`. More in [Getting started](docs/getting-started.md).

## Documentation

| | |
|---|---|
| [Getting started](docs/getting-started.md) | Install, use, back up and remove |
| [FAQ](docs/faq.md) and [privacy](docs/privacy.md) | Common questions; what stays on your computer |
| [Roadmap](docs/ROADMAP.md) | Where the project is going |
| [Architecture](docs/architecture.md) | How it is designed |
| [Threat model](security/threat-model.md) and [security assurance](security/README.md) | How Kotidam applies the standards to itself |
| [Decision records](docs/adr/README.md) | What was decided and why |
| [Contributing](CONTRIBUTING.md) and [development setup](docs/development-setup.md) | How to work on it |
| [Security policy](SECURITY.md) | How to report a vulnerability privately |

## Licence

- Code is licensed under [Apache-2.0](LICENSE).
- Kotidam's plain-language security guidance, which is derived from the OWASP standards, is licensed under [CC BY-SA 4.0](LICENSES/CC-BY-SA-4.0.txt).
- OWASP ASVS and OWASP AISVS content under [`standards/`](standards/README.md) remains under its original CC BY-SA 4.0 licence.

See [NOTICE](NOTICE). Kotidam is not affiliated with or endorsed by OWASP.
