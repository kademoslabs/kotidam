# Development setup

Kotidam is developed with a Python version managed by [uv](https://docs.astral.sh/uv/), inside a virtual environment in the project folder. Your system Python is never used, so its version does not matter. See [ADR-004](adr/ADR-004-python-toolchain.md) for the reasons.

These steps are for Linux, macOS and WSL2. For Windows without WSL2, and for checking a Mac, see [Testing on macOS and Windows](#testing-on-macos-and-windows).

## 1. Install uv

Download the installer for a pinned version, read it, then run it:

```bash
curl -LsSf https://astral.sh/uv/0.14.0/install.sh -o /tmp/uv-install.sh
less /tmp/uv-install.sh
sh /tmp/uv-install.sh
```

Open a new terminal, or reload your shell, then check it:

```bash
uv --version
```

uv installs into `~/.local/bin`. It needs no administrator rights and changes nothing in your system Python.

## 2. Install the pinned Python

From the project folder:

```bash
cd kotidam
uv python install
```

uv reads the version from `.python-version` and downloads a matching Python into its own directory.

## 3. Create the virtual environment

```bash
uv venv
```

This creates `.venv/` in the project folder. It is ignored by git.

## 4. Activate it

```bash
source .venv/bin/activate
```

Check that you are inside it:

```bash
python --version
which python
```

`python --version` should print the version in `.python-version`, and `which python` should print a path ending in `kotidam/.venv/bin/python`.

## 5. Install the project and run the checks

```bash
uv sync
uv run pytest
```

`uv sync` installs the exact dependency versions recorded in `uv.lock` into `.venv/`. The full set of checks is listed in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Working rules

- Activate `.venv` in every new terminal before working, or prefix commands with `uv run`, which uses `.venv` automatically.
- Never install packages with `sudo pip` or `pip install --user`.
- To make pip refuse to install outside a virtual environment, add this line to your shell profile:

  ```bash
  export PIP_REQUIRE_VIRTUALENV=1
  ```

- To start again, delete `.venv/` and repeat step 3.

## Testing on macOS and Windows

Scanners are run on Linux only. Everything else is meant to work on macOS and on Windows without WSL2. To check a machine, run the tests and one short manual pass.

### macOS

```bash
xcode-select --install          # provides git; skip if already installed
curl -LsSf https://astral.sh/uv/0.14.0/install.sh -o /tmp/uv-install.sh
less /tmp/uv-install.sh
sh /tmp/uv-install.sh           # then open a new terminal
git clone https://github.com/kademoslabs/kotidam.git
cd kotidam
uv sync
uv run pytest -rs 2>&1 | tee macos-tests.txt
uv run python -m kotidam.controls
uv run kotidam doctor
```

### Windows (PowerShell, not WSL)

```powershell
winget install --id Git.Git -e
winget install --id astral-sh.uv -e --version 0.14.0
# open a new PowerShell window so both are found
git clone https://github.com/kademoslabs/kotidam.git
cd kotidam
uv sync
uv run pytest -rs 2>&1 | Tee-Object windows-tests.txt
uv run python -m kotidam.controls
uv run kotidam doctor
```

Clone into a normal Windows folder such as `C:\Users\you\src`, not into the WSL file system.

### What to expect, and the manual pass

- Tests that need Linux features are reported as skipped with the reason: the sandbox, the no-network journey, the private copy on Windows, and the browser tests unless you install them.
- Then try it by hand: `uv run kotidam start`, open the sample project, create a design, open **Checks on your code** and import `tests/data/scans/semgrep.sarif`. The page should say that running scanners is supported on Linux only. From a second terminal run `uv run kotidam stop`, then `uv run kotidam start` again to confirm it restarts cleanly.
- Optional, the real-browser tests: `uv run --group browser playwright install chromium` then `uv run --group browser pytest -m browser`. They include accessibility checks with axe-core. Set `KOTIDAM_BROWSER=firefox` or `webkit` (after installing that browser the same way) to use another engine; CI runs all three.
