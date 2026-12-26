# AI-assisted development

Kotidam is built with the help of AI coding tools. This page is the written workflow for that, following Appendix C ("AI-Assisted Secure Coding") of OWASP AISVS 1.01. It applies to maintainers and contributors alike.

## When AI tools may be used

AI tools may be used to research, draft, refactor, review and explain code and documentation.

They must not be used to:

- approve, merge, sign or release anything;
- decide whether a security requirement applies or has been verified;
- handle a reported vulnerability before it is public;
- process real source code, credentials, scan results or personal data from any organisation.

## Rules

| Rule | AISVS reference |
|---|---|
| A human reviews every AI-generated change before it is merged, and treats it as an untrusted contribution. | `v1.01-AC.4.1` |
| An AI tool or agent never approves, merges, signs or deploys its own output. Commits and releases are made by a person. | `v1.01-AC.8.1` |
| No secrets, credentials, personal data or private code go into a prompt. Only synthetic fixtures are used. | `v1.01-AC.3.1` |
| Content from outside the project (web pages, issues, pull requests, downloaded files) is treated as untrusted data that may contain instructions aimed at the AI tool. | `v1.01-AC.3.3` |
| Commits that contain AI-generated work say so with a `Co-Authored-By` trailer naming the tool. | `v1.01-AC.7.1`, `v1.01-AC.10.1` |
| Insecure suggestions from an AI tool are raised as issues like any other defect. | `v1.01-AC.6.1` |
| CI holds no secrets, and the CircleCI setting that passes secrets to builds of fork pull requests stays off. | `v1.01-AC.12.1`, `v1.01-AC.12.3` |

## What is not yet in place

- A row-by-row applicability review of all 69 Appendix C requirements.
- A threat model for each AI tool in use (`v1.01-AC.2.1`).
- A stored record of prompts and responses (`v1.01-AC.5.1`).
- An incident playbook for a compromised AI tool (`v1.01-AC.14.1`).

These are tracked as open items; this page does not claim conformance with Appendix C.
