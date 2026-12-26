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

**Pre-alpha. There is nothing to install or use yet.** Milestone M0 (research and foundations) has produced the architecture, the threat model, the pinned security standards and two research prototypes. No privacy or security property described here should be relied on until a release says it has been tested.

What Kotidam is designed to be:

- **Local.** It runs on your own computer. No account, no cloud service, no data leaving the machine.
- **Guided.** One path: Start → Plan → Design → Check → Fix → Learn → Review.
- **Grounded.** Built on OWASP ASVS 5.0.0 and OWASP AISVS 1.01, quoted exactly and never invented.
- **AI-optional.** Everything works without an AI model. A model may suggest; a person decides.

## Documentation

| | |
|---|---|
| [Roadmap](docs/ROADMAP.md) | Where the project is going |
| [Architecture](docs/architecture.md) | How it is designed |
| [Threat model](security/threat-model.md) and [security assurance](security/README.md) | How Kotidam applies the standards to itself |
| [Decision records](docs/adr/README.md) | What was decided and why |
| [Contributing](CONTRIBUTING.md) and [development setup](docs/development-setup.md) | How to work on it |
| [Security policy](SECURITY.md) | How to report a vulnerability privately |

## Try the research prototype

For contributors only. It shows a placeholder page served from your own machine; none of the features exist yet.

```bash
uv sync
uv run python -m spikes.local_ui
```

Then open <http://127.0.0.1:8787>.

## Licence

- Code is licensed under [Apache-2.0](LICENSE).
- Kotidam's plain-language security guidance, which is derived from the OWASP standards, is licensed under [CC BY-SA 4.0](LICENSES/CC-BY-SA-4.0.txt).
- OWASP ASVS and OWASP AISVS content under [`standards/`](standards/README.md) remains under its original CC BY-SA 4.0 licence.

See [NOTICE](NOTICE). Kotidam is not affiliated with or endorsed by OWASP.
