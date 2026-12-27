# Installing Kotidam

Pick one route. All of them give you the same program and the same `kotidam` command.

| Route | Best when | You need |
|---|---|---|
| [`pip`](#with-pip) | You already use Python | Python 3.12 or newer |
| [Self-contained package](#self-contained-package) | You do not want to think about Python | Nothing |
| [Offline bundle](upgrading.md#installing-without-internet) | The computer has no internet | A matching Python |
| [From source](#from-source) | You want to change Kotidam | [uv](https://docs.astral.sh/uv/) and git |

Kotidam runs on Linux (including WSL2), macOS and Windows. Running scanners inside Kotidam is Linux-only; elsewhere, import their results. See [What works where](capabilities.md).

## With pip

```bash
pip install kotidam
kotidam start
```

Your browser opens on a page served from your own computer.

It is good practice to keep tools apart from your other Python work. Any of these does that:

```bash
pipx install kotidam          # an isolated install, on your PATH
uv tool install kotidam       # the same, with uv
```

or a virtual environment:

```bash
python3 -m venv kotidam-env
kotidam-env/bin/pip install kotidam        # Windows: kotidam-env\Scripts\pip install kotidam
kotidam-env/bin/kotidam start              # Windows: kotidam-env\Scripts\kotidam start
```

- On Debian and Ubuntu, a plain `pip install` outside an environment is refused by the system ("externally managed"). Use `pipx` or a virtual environment.
- `pip` chooses the newest versions of Kotidam's dependencies that fit. The self-contained packages and the offline bundle use the exact versions the project tested.

To update: `pip install --upgrade kotidam` (or `pipx upgrade kotidam`). To remove: `kotidam uninstall` deletes your data after asking, then `pip uninstall kotidam`.

## Self-contained package

One download that includes its own Python. Nothing is installed into your system; the folder is the program.

| System | File |
|---|---|
| Linux, x86-64 | `kotidam-<version>-linux-x86_64.tar.gz` |
| macOS, Apple silicon | `kotidam-<version>-macos-arm64.tar.gz` |
| Windows, x86-64 | `kotidam-<version>-windows-x86_64.zip` |

Download the file for your system and `SHA256SUMS` from the project's [releases page](https://github.com/kademoslabs/kotidam/releases).

### Linux

```bash
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf kotidam-*-linux-x86_64.tar.gz
cd kotidam-*-linux-x86_64
./kotidam start
```

### macOS

```bash
shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf kotidam-*-macos-arm64.tar.gz
xattr -dr com.apple.quarantine kotidam-*-macos-arm64
cd kotidam-*-macos-arm64
./kotidam start
```

The `xattr` line is needed because **the package is not signed with an Apple developer identity**. macOS marks files downloaded by a browser, and refuses to run unsigned programs that carry the mark. Check the checksum first; then that line removes the mark from this folder only. If you would prefer not to do this, use `pip`.

### Windows

In PowerShell:

```powershell
(Get-FileHash kotidam-<version>-windows-x86_64.zip -Algorithm SHA256).Hash.ToLower()
Select-String kotidam-<version>-windows-x86_64.zip SHA256SUMS     # compare the two by eye
Expand-Archive kotidam-<version>-windows-x86_64.zip -DestinationPath .
cd kotidam-<version>-windows-x86_64
.\kotidam.cmd start
```

**The package is not signed.** Windows SmartScreen may show a warning; choose **More info**, then **Run anyway**, after checking the checksum. If you would prefer not to, use `pip`.

### Good to know

- To run `kotidam` from any folder, add the unpacked folder to your `PATH`, or on Linux and macOS link it: `ln -s "$PWD/kotidam" ~/.local/bin/kotidam`.
- Your data is not in this folder. It is in your user folder (`kotidam doctor` shows where), so a newer package finds it again.
- To update, download the newer package and use that folder instead. To remove, run `kotidam uninstall`, then delete the folder.
- **The package carries its own Python, which does not update itself.** Security fixes to Python reach you when you download a newer Kotidam package. Kotidam listens only on your own computer and makes no connections, which limits what such a flaw could expose, but keep the package reasonably current. With `pip`, Python is updated by you or your system as usual.
- Intel Macs and ARM Linux have no package. Use `pip`.

## From source

For contributors, or to run the newest unreleased code:

```bash
git clone https://github.com/kademoslabs/kotidam.git
cd kotidam
uv sync
uv run kotidam start
```

See [development setup](development-setup.md).

## Checking what you downloaded

Every release has a `SHA256SUMS` file and a `release.json` manifest. They show that a file is the one the project built. They are **checksums, not signatures**: fetch them from the project's own releases page. Builds are repeatable, so anyone can rebuild a version and compare. Details are in [Updating, going back and installing without internet](upgrading.md#checking-that-a-release-is-the-one-that-was-built).

`pip` checks each download against the hash the package index lists for it.

## If something goes wrong

Run `kotidam doctor`. It names each problem and how to fix it, and sends nothing anywhere. Then see [Getting started](getting-started.md#if-something-goes-wrong) and the [FAQ](faq.md).
