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

Kotidam is in beta (0.6.0). No version has been tagged or published yet.

| Version | Supported |
|---|---|
| Latest commit on `main` | Yes |
| Anything older | No: update first |

Fixes are made on `main`. Once versions are tagged, the latest tagged version will be supported and this table will say so.

## What has and has not been reviewed

- Kotidam applies OWASP ASVS 5.0.0 and AISVS 1.01 to itself. The result, including every requirement not yet verified, is in [`security/`](security/README.md), with the [threat model](security/threat-model.md).
- **No independent security review has taken place**, and the project has one maintainer, so changes are not reviewed by a second person. Please weigh that when deciding what to keep in it.
- Releases carry checksums and are repeatable to build. They are not signed. See [checking a release](docs/upgrading.md#checking-that-a-release-is-the-one-that-was-built).

## How fixes reach you

Kotidam never updates itself and never checks for updates. Security fixes are announced in the [changelog](CHANGELOG.md) and, for anything serious, as a GitHub security advisory on this repository. Watch the repository's releases and advisories to be told. Known vulnerabilities in dependencies are handled within the time frames in the [dependency register](docs/dependencies.md).

## Scope

Of particular interest:

- any way to make Kotidam send data off the machine without an explicit user action;
- access to the local service from another website, another user or another machine;
- reading or writing files outside a project's folder;
- making the optional AI model change a decision, suppress a finding or invent a requirement reference;
- tampering with the pinned standards without detection;
- making the release check pass when its rules say it should not, or making it read AI output;
- an assurance record that verifies although its content was changed without recomputing the checksum.

The deliberately insecure sample application under `fixtures/` is out of scope: its weaknesses are intentional.
