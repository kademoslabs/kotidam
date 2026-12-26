# ADR-002 — Apache-2.0 for code, CC BY-SA 4.0 for guidance content

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

Kotidam's code is Apache-2.0. The standards it is built around, OWASP ASVS 5.0.0 and OWASP AISVS 1.01, are published under CC BY-SA 4.0. That licence requires attribution, and requires adaptations to be shared under the same licence. Kotidam will also ship its own plain-language guidance that explains those requirements.

## Linked research and evidence

- ASVS: <https://github.com/OWASP/ASVS> (CC BY-SA 4.0), stable tag `v5.0.0_release`.
- AISVS: <https://github.com/OWASP/AISVS> (CC BY-SA 4.0), tag `v1.01`.
- Research item R0.5 (licence register) remains open for scanners, rule packs and models.

## Options and trade-offs

- Everything under Apache-2.0: simplest, but guidance that restates the standards is arguably an adaptation, so this risks breaching share-alike.
- Guidance under CC BY-SA 4.0: one extra licence to explain, but no doubt about compliance, and the guidance can be reused alongside the standards.

## Decision and rationale

- **Code** is licensed under Apache-2.0 (`LICENSE`).
- **Plain-language guidance that Kotidam derives from the standards** is licensed under CC BY-SA 4.0 (`LICENSES/CC-BY-SA-4.0.txt`).
- **Standards text** is kept verbatim, stays under its original CC BY-SA 4.0 licence, and is stored separately from our guidance with its source, version and attribution.

We chose the conservative reading of share-alike so that compliance does not depend on a legal argument.

## Security, privacy, usability and licensing consequences

- Content and code live in separate directories, so each file's licence is clear from its location.
- Anyone may reuse the guidance, with attribution, under the same licence.
- Kotidam is not affiliated with or endorsed by OWASP, and the documentation must not suggest that it is.

## Derived requirements, backlog and acceptance tests

- Standards text and guidance are stored in separate fields and separate directories.
- Every imported standard carries its source URL, tag, checksum and licence.
- Any change to standards text is marked as a change.
- The README states both licences.

## Revisit triggers and rollback strategy

Revisit if legal review concludes that the guidance is not an adaptation, or if a standard changes its licence. Relicensing our own guidance later is possible because the project owns it.
