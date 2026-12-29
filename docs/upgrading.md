# Updating, going back, and installing without internet

## Updating

Kotidam never updates itself and never checks for updates. You update it, when you choose to.

First stop it if it is running (`kotidam stop`). Then, by how you installed it:

| Installed with | Update with |
|---|---|
| `pip` | `pip install --upgrade kotidam` |
| `pipx` / `uv tool` | `pipx upgrade kotidam` / `uv tool upgrade kotidam` |
| A self-contained package | Download the newer package and use that folder instead. Your data is elsewhere and is found again |
| Source | `git pull`, then `uv sync` |

- Read the [changelog](../CHANGELOG.md) first.
- When a new version needs to change how your data is stored, it does so the first time it starts, and **keeps a copy of your data as it was** beside the database, named `kotidam.sqlite3.before-schema-N.bak` (with the date and time added to the name if a copy of that name is already there). If Kotidam is still running from the older version, stop it first (`kotidam stop`); the newer version will not change the data underneath it. `kotidam doctor` shows where the data folder is.
- Your projects, decisions and settings are kept. The pinned standards are part of the program and are updated with it; a published version of a standard is never rewritten in place.

### Updating to 0.9 with the AI assistant switched on

Version 0.9 uses only a model file you have approved, and earlier versions recorded none. After updating, the assistant stays off and says so. Run `kotidam ai enable --model NAME` once more: it tests the model and records which file you approved. Everything else works meanwhile. See [Getting started](getting-started.md#the-optional-ai-assistant).

## Going back to an earlier version

Data changes go forward only. An older Kotidam will not open data written by a newer one: it stops with a message and changes nothing. To go back, return both the program and the data:

1. Stop Kotidam: `kotidam stop`.
2. Return the program to the earlier version: `pip install kotidam==<earlier version>`, or use the earlier package folder, or from source `git checkout <tag>` then `uv sync`.
3. Give it the copy made before the update:

   ```bash
   kotidam restore /path/to/kotidam.sqlite3.before-schema-N.bak
   ```

   Restoring keeps what it replaces, in the same folder, so this step can itself be undone. The new data is put in place only once it has been copied whole, so a restore that fails leaves your data as it was.

   Restoring never switches the AI assistant on. If the backup had it switched on, run `kotidam ai enable --model NAME` again afterwards. A backup that was changed outside Kotidam (for example with added database triggers) is refused.
4. Start it: `kotidam start`.

Anything you recorded after the update is not in the earlier copy.

## Checking that a release is the one that was built

A release folder contains `SHA256SUMS` and `release.json`. Check every file against them:

```bash
sha256sum --check SHA256SUMS                         # Linux
shasum -a 256 --check SHA256SUMS                     # macOS
uv run python scripts/release.py verify <folder>     # anywhere, also checks release.json
```

`release.json` records the version, the commit it was built from, the tools used, the fingerprints of the bundled standards, and the size and checksum of every file.

**Checksums are not signatures.** They show that a file matches the manifest beside it. They say nothing about who made the manifest. Fetch both from the project's own repository. Signed releases are planned, not done.

Builds are repeatable: building the same commit twice gives identical files. You can therefore check a release by building it yourself and comparing checksums:

```bash
git checkout <commit from release.json>
uv run python scripts/release.py build --out /tmp/mine
diff /tmp/mine/SHA256SUMS <folder>/SHA256SUMS
```

The program, source, requirements, list of parts and notices are the same whichever Python builds them. The offline bundle and the self-contained packages match only when built with the same Python version on the same kind of system.

### What is in a release

| File | What it is |
|---|---|
| `kotidam-<version>-py3-none-any.whl` | The program, with the standards, guidance and rules inside |
| `kotidam-<version>.tar.gz` | The source |
| `requirements.txt` | Every dependency at its locked version, with hashes |
| `kotidam-<version>-linux-x86_64.tar.gz`, `-macos-arm64.tar.gz`, `-windows-x86_64.zip` | Self-contained packages: Kotidam with its own Python. See the [install guide](install.md#self-contained-package) |
| `kotidam-<version>-offline-<python>-<system>.tar.gz` | Everything needed to install with no internet into a Python you already have |
| `kotidam-<version>.cdx.json` | A list of every shipped part (CycloneDX 1.5), including the bundled standards |
| `THIRD-PARTY-NOTICES.txt` | The licence of every shipped dependency |
| `release.json`, `SHA256SUMS` | The manifest and the checksums |

Scanners, their vulnerability databases and AI models are **not** part of a release. They are separate programs with their own versions and their own update routes. Kotidam never installs or downloads them, and records the version of each scanner beside every scan.

## Installing without internet

Use this for a computer that has no connection, or must not have one.

A [self-contained package](install.md#self-contained-package) is usually the simpler choice for a disconnected computer: it needs nothing, not even Python. Use the offline bundle when you must install into a Python you already manage.

**What you need on that computer:** Python of the version named in the bundle's file name (for example `py313`), with its standard `venv` and `pip`, on the system named there. Nothing else.

> **Debian and Ubuntu:** the system Python comes without `venv` and `pip` until you install the `python3-venv` package (for example `python3.12-venv`). That package must be on the computer before it is disconnected, or be carried across with the bundle. `python3 -m venv --help` succeeding is not enough; `python3 -c "import ensurepip"` printing nothing means you are ready.

1. On a connected computer, get the release folder and check it as above.
2. Move `kotidam-<version>-offline-….tar.gz` across.
3. On the disconnected computer:

   ```bash
   tar -xzf kotidam-<version>-offline-*.tar.gz
   cd kotidam-<version>-offline-*
   sha256sum --check SHA256SUMS
   python3 -m venv kotidam-env
   kotidam-env/bin/pip install --no-index --find-links wheelhouse --require-hashes -r requirements.txt
   kotidam-env/bin/pip install --no-index --no-deps kotidam-*.whl
   kotidam-env/bin/kotidam start
   ```

   The same steps are in `INSTALL.txt` inside the bundle.

**How this was tested.** `scripts/release.py check-offline` unpacks the bundle and runs these steps inside an empty network namespace, where no connection of any kind is possible, then creates a project, draws a design, runs a quiz, runs the release check and exports a record. It is a step of the CI pipeline for Python 3.12, 3.13 and 3.14 on Linux x86-64, and was last run by hand on all three on 27 December 2026.

**What has not been tested.** A bundle for macOS or Windows; a physically separate machine; getting Python itself onto a disconnected machine. Until those are done, the claim is: **offline installation on Linux x86-64 given a matching Python; offline running everywhere.**

To update a disconnected installation, repeat the steps with the newer bundle into a new folder. To go back, keep the old folder: each version is self-contained.

## For maintainers: building a release

```bash
uv run python scripts/release.py build              # writes dist/release/
uv run python scripts/release.py verify dist/release
uv run python scripts/release.py check-offline dist/release
uv run python scripts/release.py portable                 # this system's self-contained package
uv run python scripts/release.py check-portable dist/packages/kotidam-*
```

Building needs the internet once, to fetch the dependencies named in `uv.lock`; each is checked against its recorded hash. The script notes when the working tree has uncommitted changes; do not publish such a build. See the [release checklist](release-checklist.md).
