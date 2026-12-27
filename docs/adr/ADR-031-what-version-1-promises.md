# ADR-031 — What version 1.0 promises, and what it does not

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

Until 0.9 the project's documents said version 1.0 would wait for four things that need other people: an independent security review, a second maintainer, a pilot with developers outside the project, and signed releases. None has happened. They have not happened partly because few people look for a project that calls itself a beta, and a reviewer or a second maintainer has to find the project first.

Everything the project itself could build and test for the local, single-person product is built and tested, on three operating systems and three Python versions, with its own ASVS and AISVS position published.

## Options considered

1. **Stay below 1.0 until all four are done.** Honest, but it makes the missing things less likely to arrive, and it leaves users without any promise about upgrades.
2. **Call it 1.0 and stop mentioning what is missing.** Rejected. It would be untrue.
3. **Release 1.0 as a promise about stability, and keep saying plainly what has not been done.** Chosen.

## Decision

**Version 1.0.0 means the product is complete for one person on one computer and that its interfaces are stable. It does not mean it has been independently reviewed.**

From 1.0.0, within the 1.x series:

| Stable | What that means |
|---|---|
| Your data | A newer 1.x opens data written by an older one, after copying it first. Going back is documented. |
| Commands | The commands, options and exit codes in [Getting started](../getting-started.md) keep working. In particular `kotidam gate` keeps its exit codes 0, 1, 2 and 3. |
| Files Kotidam writes and reads | The assurance record, the requirements export, design files, release policies, guidance packs and lessons keep their formats, each of which carries a version number. A new format version is read alongside the old one. |
| Standards | A pinned version of a standard is never changed in place. A new one is added beside it. |
| Privacy | No account, no usage data, and no connection to the internet while running. Changing this would need a 2.0 and a decision record. |

Not promised:

- The Python modules inside the package. Kotidam is an application, not a library.
- The web interface's own HTTP routes, which serve only the bundled pages.
- The wording and layout of pages and of terminal messages.
- Which scanners or models are supported beyond those listed in [What works where](../capabilities.md).

Something stable is removed only in a 2.0, after at least one 1.x release that warns about it.

Only the latest release is supported. Security fixes are published as a new version.

**What has not been done is stated in the README, the security policy, the capabilities page and the maintainers file, in the same words:** no independent security review; one maintainer; no pilot group; releases checksummed but not signed. The control matrices stay marked "proposed".

## Security impact

None on the product. The risk is one of perception: "1.0" can be read as "audited". The mitigations are the wording above, repeated where people look first, and the published list of requirements Kotidam does not meet.

## Usability impact

Users get a promise they can plan around: upgrades keep their data and their build pipelines keep working.

## Operational and maintenance impact

Changes to a stable interface now need a deprecation release first. The release checklist gains a step to check this.

## Consequences

- The four missing things become the first goals after 1.0 and are tracked as open issues.
- If an independent review finds something serious, the fix is a 1.x release and the finding is published.

## Review trigger

An independent review; a second maintainer joining; any change that would break a row of the table above.
