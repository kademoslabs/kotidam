# Architecture decision records

Each significant decision about Kotidam is recorded here as a short, numbered document, so that anyone can see what was decided, why, and what would make us revisit it.

- Start a new record from [the ADR template](../templates/adr.md).
- Number records in sequence and never reuse a number.
- Do not rewrite an accepted record. Write a new one and mark the old one as superseded.

| ADR | Decision | Status |
|---|---|---|
| [ADR-001](ADR-001-project-name.md) | The project is named Kotidam | Accepted |
| [ADR-002](ADR-002-licensing.md) | Apache-2.0 for code, CC BY-SA 4.0 for guidance content | Accepted |
| [ADR-003](ADR-003-public-and-private-docs.md) | Which planning documents are public | Accepted |
| [ADR-004](ADR-004-python-toolchain.md) | Python through uv, in a project virtual environment | Accepted |
| [ADR-005](ADR-005-local-web-ui-and-cli.md) | A browser UI served from loopback, plus a CLI | Accepted |
| [ADR-006](ADR-006-technology-baseline.md) | Technology baseline and dependency budget | Accepted |
| [ADR-007](ADR-007-standards-pinning-and-identifiers.md) | Standards are pinned, checksummed and fully qualified | Accepted |
| [ADR-008](ADR-008-assurance-target.md) | ASVS level 2 with AISVS level 2, tracked in a control matrix | Accepted |
| [ADR-009](ADR-009-supported-platforms.md) | Supported platforms and reference machine | Accepted |

"Accepted" means accepted by the maintainer. Review by a second person is still pending for every record.
