# ADR-029 — A security log in the audit trail, visible sessions, and exceptions written down

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

For version 0.8 every open requirement in Kotidam's own ASVS 5.0.0 and AISVS 1.01 matrices was assessed against the code: 219 requirements, by six separate read-only reviews whose findings were then checked and acted on. Before this, 32 requirements had a recorded result. The assessment found real defects, missing documents, and several places where the matrices and the threat model described controls that had never been built.

The constraints are the usual ones: one person, one computer, no outbound connection, nothing a newcomer must configure.

## Linked research and evidence

Research item R8.1. Code: `src/kotidam/web/app.py`, `src/kotidam/web/sessions.py`, `src/kotidam/ai/redaction.py`, migration `0006_hardening.sql`. Tests: `tests/test_hardening.py`. Reference: [Security reference](../security-reference.md).

## Options considered

1. **A separate log file for security events.** The usual shape, but a second place to protect, rotate and explain, and one more thing in the data folder.
2. **Security events in the existing audit trail.** Chosen.
3. **Record nothing about refused requests**, as before. Leaves a person unable to tell that something on their computer was guessing sign-in codes.

## Decision

**Security events go in the audit trail**, marked as written by the system: sign-in started, refused and ended; requests refused for their host, origin, size, missing session or invalid input; unexpected errors; the AI assistant switched on or off. No code, token, request body or error message is ever written. At most 30 refusals are written a minute.

**The audit trail refuses changes.** Database rules abort any update or delete. This guards against mistakes and casual edits. It does not stop a program that can write the database file, and the documentation says so.

**Sessions can be seen and ended.** Help lists every open session. Signing in again in a tab ends the session that tab held. The page signs itself out at the server's idle limit.

**Text is made plain before it reaches a model.** Look-alike characters are folded, invisible characters dropped and chat-template markers removed. Token counts are recorded and replies have a length limit. At most two model calls run at once.

**Decisions that stay as they are, now written down:**

- **Data at rest is not encrypted by Kotidam.** The data folder is owner-only and disk encryption is left to the operating system. A key kept beside the data would add little; a key the user must type would cost the ease of use the project puts first.
- **The link to Ollama is not authenticated**, because Ollama offers no authentication by default. The harm is limited by redaction, by reply checks and by the assistant being off by default.
- **Sign-in has one factor**, the ability to read an owner-only file.
- **Plain HTTP on the loopback address** (already in ADR-005 and ADR-010).

Each of these is an exception to a level 2 requirement. None has been accepted by an independent reviewer; the matrices mark them as awaiting that decision or as failed.

**Not built, and recorded as failing:** a list of approved models with digest checks, a test a model must pass before use, and detection of injected instructions.

## Security and privacy impact

More is recorded about the use of the program than before, all of it on the same computer and none of it content. A person who deletes a project keeps its audit entries until they delete the data folder; the privacy notes say this.

## Consequences

- One log to explain. Entries from the web and the command line sit together, told apart by a `where` field.
- A flood of refused requests is counted, not stored in full.
- Model governance remains the largest gap in the AISVS matrix and is the main work left for the AI assistant.

## Evidence required to revisit

A team or server profile needs real log shipping, encryption decisions of its own and authenticated model access. A reviewer's rejection of any exception above reopens it.
