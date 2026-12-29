# Security reference

The facts a reviewer needs in one place: what Kotidam accepts, what it limits, what it logs, which secrets exist, and where it knowingly falls short. Each section says which requirements of OWASP ASVS 5.0.0 it answers.

This page describes the local, single-person product. It makes no compliance claim. The assessment itself is in [`security/controls/`](../security/controls/), the threats in [`security/threat-model.md`](../security/threat-model.md).

## Input rules (ASVS V2.1)

Every request body is JSON and is checked on the server against a closed list of fields. An unknown field, a wrong type or a value outside the allowed set is refused with status 422 and noted in the security log. The page's own checks are for convenience only.

| Input | Rule |
|---|---|
| Project name | 1 to 120 characters |
| Free text (description, reason, evidence) | up to 4,000 characters; decisions about findings up to 1,000 |
| Search or question | up to 500 characters, at most 48 terms |
| Requirement identifier | must exist in an imported standard, for example `asvs:5.0.0:V8.2.2` |
| Project, design, threat and finding identifiers | a UUID that belongs to the project named in the address |
| Choices (level, status, decision, method) | one of a fixed list |
| Owner of a decision | up to 80 characters; a typed name, not a verified identity |
| Expiry of an accepted risk or exception | a date, at most 366 days ahead |
| Source folder | a full path to an existing, readable folder; not your home folder, a folder above it, the top of a disk, or Kotidam's own data folder |

Rules that span several fields:

- A data flow in a design must join two different parts that exist; a part's trust boundary must exist.
- Every decision about a finding needs a reason. Accepting a risk also needs an owner and an end date.
- A verification result can only be recorded for a requirement that applies.
- A finding marked as a duplicate must point at another finding in the same project.
- Steps happen in order on the server: a scan cannot start before a source folder is chosen, and a second scan cannot start while one is running.

## File rules (ASVS V5.1)

Kotidam never unpacks an archive, never runs an imported file and never serves an imported file back to the browser. Files are read as text, parsed, checked and stored as records. The content decides whether a file is accepted; the file name and extension are not trusted and are not used.

| File | Expected form | Size limit | Other limits |
|---|---|---|---|
| Project import | JSON written by Kotidam | 5 MiB | 5,000 rows |
| Design import | Kotidam design JSON or Threat Dragon JSON | 512 KiB | 100 parts, 30 boundaries |
| Scan results | SARIF 2.1.0 or CycloneDX JSON | 20 MiB | 20 runs, 20,000 results, 20,000 components |
| Guidance pack | Kotidam pack JSON | 2 MiB | |
| Lesson file | YAML, safe loader | 64 KiB | |
| Release policy | YAML, safe loader | 64 KiB | exceptions at most 366 days |
| Assurance record (to check) | JSON written by Kotidam | 32 MiB | |
| Database backup (to restore) | a Kotidam SQLite file | none | must carry Kotidam's application mark and a known schema, and hold exactly the tables, indexes and triggers Kotidam makes at that schema; AI settings in it are not restored |
| Source code copied for a scan | any text | 5 MiB a file, 300 MiB and 20,000 files in all | links are not followed; `.git` and dependency folders are skipped |
| Any other request body | JSON | 64 KiB | |

A request must state its size before it is read. One that is too large is refused with status 413.

## Limits on expensive work (ASVS V2.4, V15.1.3)

| Operation | Limit | Runs |
|---|---|---|
| Scan | one running per project, enforced by the database; CPU time, file size (256 MB), total results (512 MB) and process count (1024) limits in the sandbox; can be cancelled, also while the project is being copied | in the background |
| Copying source for a scan | the size limits above | in the background, with the scan |
| Model call | 2 at once across the whole program (a third is told to try again, status 429); 120 seconds; prompt at most 12,288 characters (a longer one is refused, not shortened); reply at most 4,096 tokens, which includes any reasoning the model does first, and 1 MiB; context set to 8,192 tokens | in the request |
| Model check | 9 model calls, when the assistant is switched on or `kotidam ai check` is run | in the terminal |
| Import | the size and row limits above | in the request |
| Assurance record and exports | bounded by the project's own records | in the request |
| Search | 500 characters, 48 terms, 20 results | in the request |
| Sign-in | 5 wrong codes, then a new link is needed; a code lasts 5 minutes | in the request |
| Sessions | 8 at once; a ninth ends the one used least recently | |

Not limited: how many records a signed-in person creates, and how much memory a scanner uses. Both are recorded as gaps in the control matrix.

## The AI model (AISVS C2, C3, C6, C11)

All of this applies only if you switch the assistant on. The reasons are in [ADR-030](adr/ADR-030-model-approval-and-input-screening.md).

| Rule | What happens otherwise |
|---|---|
| The model runs on this computer, in Ollama | A cloud model's name is refused |
| Ollama reports the model as GGUF or safetensors, with a digest | Refused |
| The model passed the check for this version of Kotidam, or you accepted a failure with `--accept-failed-check` | Not switched on |
| The model file is the one approved (same digest), checked before every call | The call is refused, you are told how to approve the new file, and the change is written to the audit trail once |
| The text to be sent does not read like an instruction to a model | Nothing is sent; you are told; the call is recorded as blocked with the name of the rule and none of the text |
| The prompt fits (12,288 characters) | Nothing is sent |
| The reply has the required shape, cites only what it was given, judges nothing and does not repeat its instructions | The reply is discarded and the reason recorded |

The rules that recognise an instruction, by name: `ignore-instructions`, `new-instructions`, `role-change`, `speaker-marker`, `reveal-instructions`, `dictated-verdict`, `addressed-to-ai`. They are in `src/kotidam/ai/screening.py`.

What is kept about model calls: the time, project, model name and digest, which feature asked, the identifiers of the requirements given, how the call ended, how long it took and how many tokens. Never the question, the prompt or the reply that was discarded. `kotidam ai status` and the Help page add these up for the last 30 days.

## Sessions and sign-in (ASVS V6.1, V7.1)

- There is no password. `kotidam start` or `kotidam open` writes a one-time code, readable only by your operating-system user, and puts it in a link. The browser swaps it for a session.
- A code works once, lasts 5 minutes and is replaced when a new one is made.
- A session ends after 30 minutes without use, after 12 hours in any case, on sign-out, and when Kotidam stops. The page clears itself at the same 30 minutes. These are the values NIST SP 800-63B sets for its middle assurance level (AAL2); a shorter time would interrupt a scan review, a longer one would leave an unattended screen open for most of a working day.
- A tab that signs in again gives up the session it held.
- **Help → Where Kotidam is open** lists every session and can end the others.
- **Lock-out.** Five wrong codes cancel the pending link. Only a program already running as you on this computer can send them, since other websites are stopped by the Origin check and other computers cannot connect. The effect is that you run `kotidam open` again. Sessions already open are not affected. A program running as you could do far worse than this, so no further defence is built.
- **One factor.** Sign-in rests on one thing: being able to read a file that only your operating-system user can read. ASVS level 2 expects a second factor (V6.3.3). For a tool that serves one person on the loopback address, the project's position is that the operating system's own sign-in is the first factor and a second prompt inside Kotidam would add little. This position has not been accepted by an independent reviewer and is recorded as an open decision.

## Secrets, keys and cryptography (ASVS V11.1)

Kotidam holds no long-lived cryptographic key and encrypts nothing itself.

| Secret | Where it lives | Lifetime | If it leaks |
|---|---|---|---|
| One-time sign-in code | Only its SHA-256, in an owner-only file in the data folder | 5 minutes, one use | Run `kotidam open` for a new one |
| Session token | The browser tab; only its SHA-256 in the server's memory | 30 minutes idle, 12 hours at most | Sign out, end other sessions, or stop Kotidam |
| Package index token (maintainers) | A restricted CircleCI context | Rotated at least yearly and whenever a maintainer leaves | Revoke it at the index, make a new one scoped to `kotidam` |
| GitHub release token (maintainers) | The same context | Fine-grained, expiring; at most one year | Revoke it on GitHub |

Where cryptography is used:

| Use | Algorithm | Library |
|---|---|---|
| Random codes and tokens | operating-system random source, 256 bits | Python `secrets` |
| Storing codes and tokens | SHA-256 of a 256-bit random value (no salt needed: the input is not guessable) | Python `hashlib` |
| Comparing codes | constant-time comparison | Python `hmac.compare_digest` |
| Integrity of standards, packs, migrations, designs, scans, assurance records, release files | SHA-256 | Python `hashlib` |
| Package downloads at install time | TLS and SHA-256 hashes, by `pip` or `uv` | not Kotidam's code |

SHA-256 is fixed in the code rather than configurable. Each stored checksum sits beside a format version, so a later release can add a second algorithm and tell the two apart. No part of Kotidam is written to resist a quantum computer, and nothing it stores needs to stay secret through encryption, because nothing is encrypted.

**Data at rest is not encrypted.** The data folder is readable only by your operating-system user. Protection against someone with the disk in their hands is left to the operating system's disk encryption (BitLocker, FileVault, LUKS), which the [privacy notes](privacy.md) recommend. See [ADR-029](adr/ADR-029-security-log-and-recorded-exceptions.md).

## Data handling by class (ASVS V14.1, V14.2)

| Class | Examples | Kept | Protection | In logs |
|---|---|---|---|---|
| Secret | Sign-in code, session token; credentials found in scanned code | Codes and tokens: minutes to hours, as above. Credentials in code: never stored whole; scanner messages and evidence lines are passed through redaction first | Owner-only folder; only hashes stored | Never |
| Confidential | Project answers, designs, threats, findings, decisions, copied source | Until you delete the project. The copy of your source is deleted when its scan ends | Owner-only folder; project-scoped queries; integrity of imports by checksum | Identifiers and counts only, never content |
| Internal | Audit trail, model-run records | Model-run records go with their project. **The audit trail is kept after a project is deleted**, until you delete the data folder | Owner-only folder; the audit trail refuses changes | These are the logs |
| Public | Standards, lessons, Kotidam's code | With the installation | Checksums | Not applicable |

Nothing is sent anywhere. The browser is told not to cache any reply, and the page keeps only the theme choice in local storage.

## Logs (ASVS V16.1 to V16.3)

Kotidam has one log: the **audit trail**, a table in its database. There is no access log, no log file and no remote logging.

| | |
|---|---|
| Where | `audit_event` in `kotidam.sqlite3`, inside the owner-only data folder |
| Format | time (UTC, ISO 8601), project, actor (`user` or `system`), action, details as JSON. Security entries add `where` (`web` or `cli`) |
| Who can read it | Your operating-system user. A project's entries show in its Activity view |
| Kept for | Until the data folder is deleted. Entries outlive their project |
| Protected by | Database rules that refuse to change or delete an entry. A program that can write the database file can remove those rules, so this guards against mistakes and casual edits, not against a determined local attacker |
| Never holds | Codes, tokens, request bodies, source code, model prompts or replies, error messages |

Security events recorded (actor `system`):

| Action | When | Details |
|---|---|---|
| `session.started` | A code was exchanged | whether it replaced a session the tab held |
| `session.refused` | A code was refused | `wrong_code`, `expired`, `too_many_wrong_codes` or `no_code` |
| `session.ended` | Sign-out, or sessions ended from another one | reason, count |
| `request.refused` | A request was refused for its host, its origin, its size, a missing session or invalid input | status, reason, method, path |
| `server.error` | Something unexpected failed | the kind of error and the line in Kotidam's code; never its message |
| `ai.enabled`, `ai.disabled` | The assistant was switched | model, its digest, the model before, whether it passed the check |
| `ai.model_checked` | The check was run on a model | model, its digest, version of the check, passed or not, and why not |
| `ai.model_changed` | The model file was no longer the one approved | model, approved digest, digest seen. Written once for each different file |

At most 30 refusals are written each minute, so that a hostile page or program cannot fill the disk; the next entry says how many were left out. Sessions that end by timing out are not logged, because nothing runs at that moment.

Changes to project data were already recorded (actor `user`): projects, decisions, designs, threats, scans, findings, reviews, exports and imports.

## Where Kotidam knowingly falls short

These are recorded as failed or undecided in the control matrices. They are listed here so nobody has to find them.

- **The link to the AI model has no authentication.** Ollama offers none by default. Any program on your computer that holds Ollama's port would receive the redacted text Kotidam sends and could answer in the model's place. What limits the harm: the assistant is off unless you switch it on; secrets are removed before text is sent; a reply is checked against a fixed format and can decide nothing.
- **A model is identified, not vouched for.** From 0.9 Kotidam uses only the model file you approved and checks it with nine questions first. It cannot verify who made a model, what it was trained on or whether it was trained to refuse harmful requests, and it does not scan or confine it. You can switch on a model that failed the check; that is recorded.
- **Injected instructions are detected only in their usual shapes.** From 0.9 text that reads like an instruction to a model is not sent. The rules are fixed patterns in English; a reworded instruction passes them, and then only the checks on the reply stand in its way.
- **The one model the project has tested failed its check** once in eight runs. See the [list of tested models](../security/ai-bom.cdx.json).
- **No confidence score, and citations chosen by the model.** A reply passes fixed checks or is discarded. It can only cite requirements that were found for the question, but which of them it cites is its own choice.
- **Plain HTTP on the loopback address.** There is no TLS between your browser and Kotidam. The service refuses to listen anywhere else.
- **One sign-in factor**, as described above.
- **No independent security review has taken place.**
