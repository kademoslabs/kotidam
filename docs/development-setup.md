# Development setup

Kotidam is developed with a Python version managed by [uv](https://docs.astral.sh/uv/), inside a virtual environment in the project folder. Your system Python is never used, so its version does not matter. See [ADR-004](adr/ADR-004-python-toolchain.md) for the reasons.

These steps are for Linux, macOS and WSL2.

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
