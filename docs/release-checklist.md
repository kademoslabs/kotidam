# Release checklist

A release is tagged only when every hard gate below passes. If a gate fails, fix the problem or reduce the scope of the release. A gate is never waived silently, and nobody approves their own exception.

Record the results in a [milestone exit record](templates/milestone-exit.md).

## Hard gates

- [ ] All acceptance tests for the milestone pass on every platform the release claims to support, and the commands to reproduce them are recorded.
- [ ] CI is green on the release commit: formatting, lint, types, tests, control matrix check, dependency audit, secret scan.
- [ ] Egress tests pass: no outbound connection at runtime, including name lookups.
- [ ] No unresolved critical or high security issue in Kotidam itself.
- [ ] The [threat model](../security/threat-model.md) reflects the release.
- [ ] The control matrices under `security/controls/` are up to date, and unverified requirements are listed, not hidden.
- [ ] No real data, secrets or tokens in the repository, logs or sample files.
- [ ] The [dependency register](dependencies.md) matches the lockfile, and licences have been reviewed.
- [ ] README, quick start, troubleshooting, uninstall and known limitations describe what the release actually does.
- [ ] A person who did not build the release has completed its main workflow from the documentation alone.
- [ ] Maintainer review and security review are recorded, by different people.

## Wording rules for release notes

- Say what was tested and on which platforms. Do not claim support for anything untested.
- Do not claim compliance or certification with any standard. Report coverage with its gaps.
- Describe privacy properties as tested behaviour, with the test that proves them.
- List known limitations and remaining risks, each with an owner.

## Lower-risk exceptions

An exception is allowed only for a lower-risk issue, and needs an owner, an expiry date and a plan. A failure of the privacy boundary cannot be excepted.
