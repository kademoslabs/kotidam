# Security policy

Kotidam is a security tool, so we hold it to the standards it teaches. Thank you for helping.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. This creates a private advisory that only the maintainers can see.

Please include:

- what you found and where;
- the steps to reproduce it, using synthetic data only;
- the version or commit you tested;
- the impact you expect.

Do not include real source code, credentials or scan results from any organisation.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 5 working days |
| First assessment | within 10 working days |
| Fix or mitigation plan for high-severity issues | within 30 days |

These are targets for a small volunteer project, not guarantees. We will credit you in the release notes unless you ask us not to.

## Supported versions

Kotidam is pre-alpha. There is no released version yet; only the latest commit on the default branch is supported.

## Scope

Of particular interest:

- any way to make Kotidam send data off the machine without an explicit user action;
- access to the local service from another website, another user or another machine;
- reading or writing files outside a project's folder;
- making the optional AI model change a decision, suppress a finding or invent a requirement reference;
- tampering with the pinned standards without detection.

The deliberately insecure sample application under `fixtures/` is out of scope: its weaknesses are intentional.
