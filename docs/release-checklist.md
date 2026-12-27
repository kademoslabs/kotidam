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

## Building and publishing

A release is made by CircleCI from a tag. Nobody uploads from their own computer.

### Once, before the first release

- [ ] In CircleCI: **Organization settings → Contexts → Create context** named `kotidam-release`. Restrict it to a security group of maintainers.
- [ ] Add `UV_PUBLISH_TOKEN` to that context: an API token from the Python Package Index. For the very first upload it has to be an account-wide token, because the project does not exist yet.
- [ ] **Straight after the first upload**, create a token limited to the `kotidam` project, put it in the context, and delete the account-wide one.
- [ ] For GitHub releases, add `GH_TOKEN` to the context: a fine-grained token for this repository only, with "Contents: read and write". Without it the GitHub step is skipped with a message.
- [ ] In the CircleCI project settings, keep "Pass secrets to builds from forked pull requests" switched **off**.
- [ ] Turn on two-factor authentication for the Package Index account.

### Each release

- [ ] The version is the same in `pyproject.toml`, `src/kotidam/__init__.py`, `uv.lock` and the top entry of `CHANGELOG.md` (a test checks this), and the changelog entry has its date.
- [ ] [What works where](capabilities.md) and the changelog describe this release, including what was not tested.
- [ ] Nothing in the "Stable" table of [ADR-031](adr/ADR-031-what-version-1-promises.md) is broken by this release. If something must change, an earlier 1.x release warned about it.
- [ ] The four things version 1.0 is still missing are described the same way in `README.md`, `SECURITY.md`, `MAINTAINERS.md` and [What works where](capabilities.md), or have been done and recorded.
- [ ] If the model check changed (`SUITE_VERSION` in `src/kotidam/ai/acceptance.py`), or a model is named anywhere in the documentation: run `kotidam ai enable --model NAME` against that model on a real machine and update [`security/ai-bom.cdx.json`](../security/ai-bom.cdx.json) with the digest, date and result. A test fails if the list was made with an older check.
- [ ] The release commit is on `main` and its pipeline is green on Linux, macOS and Windows.
- [ ] Tag that commit and push the tag:

  ```bash
  git tag -a v1.0.0 -m "Kotidam 1.0.0"
  git push origin v1.0.0
  ```

- [ ] The `release` workflow runs the checks on three Python versions, builds and uses the package for each system, and assembles the release. Open the `assemble` job's artifacts and read `release.json`: right version, right commit, `"uncommitted_changes": false`, three packages listed.
- [ ] Press **Approve** on `approve-publish`. This uploads to the Package Index and prepares a draft GitHub release. **An upload cannot be undone or replaced**: a version number can be used once.
- [ ] From a clean environment: `pip install kotidam==<version>`, `kotidam --version`, `kotidam doctor`.
- [ ] Read the draft GitHub release and publish it.

### If something is wrong after publishing

- "Yank" the version on the Package Index (it stays downloadable by exact version but is no longer chosen by default), fix, and release the next patch version. Say what happened in the changelog.

### Building by hand, to check a release

```bash
uv run python scripts/release.py build
uv run python scripts/release.py verify dist/release
uv run python scripts/release.py check-offline dist/release
uv run python scripts/release.py portable
uv run python scripts/release.py check-portable dist/packages/kotidam-*
```

Building the same commit twice gives identical files, so a release can be checked by rebuilding it and comparing `SHA256SUMS`.

Releases are checksummed, not signed ([ADR-025](adr/ADR-025-release-integrity-and-offline-install.md), [ADR-028](adr/ADR-028-distribution.md)). Say so in the release notes.

## Wording rules for release notes

- Say what was tested and on which platforms. Do not claim support for anything untested.
- Do not claim compliance or certification with any standard. Report coverage with its gaps.
- Describe privacy properties as tested behaviour, with the test that proves them.
- List known limitations and remaining risks, each with an owner.

## Lower-risk exceptions

An exception is allowed only for a lower-risk issue, and needs an owner, an expiry date and a plan. A failure of the privacy boundary cannot be excepted.
