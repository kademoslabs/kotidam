# ADR-028 — Kotidam is distributed through the Python Package Index and as self-contained packages

Status: accepted

Date / owner / reviewer: 27 December 2026 / maintainer / pending

## Context and constraints

Until 0.6.0 the only way to run Kotidam was to clone the repository and use uv. That asks a newcomer to install a tool they may not know before they can see anything. Easy adoption is a stated priority. Kotidam's own code is pure Python; two of its dependencies contain compiled code. CI runs on CircleCI, which offers Linux, macOS (Apple silicon only) and Windows machines. The project has no code-signing identity.

## Linked research and evidence

Research item R7.1. Code: `scripts/release.py` (`portable`, `check-portable`, `collect`), `hatch_build.py`, `.circleci/config.yml`. Tests: `tests/test_release.py`; the `package` CI job on three systems.

## Options considered

1. **Package index only.** Standard and small, but needs a suitable Python, and on Debian and Ubuntu a bare `pip install` is refused.
2. **A frozen program** (PyInstaller, Nuitka). One file, but a new build tool with its own bootloader, frequent false alarms from antivirus software on Windows, and output that is hard to inspect or rebuild identically.
3. **Native installers** (`.msi`, `.pkg`, `.deb`). Familiar, but three formats to build and test, and unsigned installers are blocked more firmly than unsigned archives.
4. **A container image.** Sits badly with a tool that serves a browser on the same machine, reads local folders and runs its own sandbox.
5. **A folder holding a relocatable Python and Kotidam, as an archive.** Chosen, beside the package index.

## Decision

**Two routes, one release.**

- **`pip install kotidam`** for people who have Python. The wheel is the same on every system.
- **A self-contained package per system**: an archive that unpacks to a folder with a launcher (`kotidam`, or `kotidam.cmd`), Kotidam, its dependencies and a Python. Nothing is installed; deleting the folder removes the program.

**How the package is made.**

- The Python is the relocatable build that uv installs (the python-build-standalone project), the same interpreter the tests run on. No new build tool is added.
- Dependencies are installed at exactly the locked versions, each checked against its recorded hash.
- Parts of Python that Kotidam never uses (its test suite, graphical toolkit, pip) are left out; the download is about 26 MB.
- The launcher starts Python in isolated mode (`-I`), so the user's `PYTHONPATH` and personal site folder cannot change what runs. It follows links, so it can be linked onto the `PATH`.
- The build refuses to write a package in which any file records a folder of the building computer.
- Archives are written with fixed times, owners and order: building the same commit twice gives identical bytes. CI compares two builds on each system.
- Each package is unpacked and used before it is kept: version, sample project, doctor, a lesson, the assurance record, the gate, and the whole first-use journey. On Linux this runs with the network removed.

**The README on the index.** A small build hook rewrites the README's relative links and pictures to the same files at the version's tag, so they work on the index. A test checks none is left relative.

**Publishing.**

- A tag such as `v0.7.0` starts the release workflow. It runs the full checks on three Python versions, builds and checks the three packages, and assembles one release folder with one manifest and one checksum file.
- Nothing is published until a person approves. Then the wheel and source archive go to the package index, and a draft GitHub release is prepared for a person to publish.
- The index token is held in a restricted CircleCI context that only the two publishing jobs can read. The workflow that runs on branches and pull requests has no secrets. A test checks both.
- The tag must equal the version in the code and have a changelog entry, or the workflow stops.

**Licence statement.** The package is declared `Apache-2.0 AND CC-BY-SA-4.0`, since it carries the standards and guidance as well as code.

- **Amended in 1.0.1.** Each package gets a `.sha256` file on the machine that builds and tries it, and `collect` compares it before listing the package. Before, the first checksum of a package was taken after it had travelled, so the check that followed could only agree with itself. The checksum file travels in the same CI workspace as the package, so this covers damage and mix-ups, not a build machine that was taken over. `verify` refuses an empty release and a manifest that does not match the checksum file.

## Consequences

- **Unsigned.** macOS refuses a downloaded, unsigned program until the user clears the download mark; Windows shows a SmartScreen warning. The install guide explains both and offers `pip` as the route without them. This is the main obstacle left to easy adoption on those systems, and it needs an Apple developer identity and a Windows certificate to remove.
- **A package carries a Python that does not update itself.** A security fix in Python or OpenSSL reaches users of the package only through a new Kotidam release. Kotidam's exposure is limited (loopback only, no outbound connections), but the maintainers take on watching for such fixes.
- **`pip` resolves dependencies afresh.** A `pip` install may use newer dependency versions than the ones tested. The package and the offline bundle use the locked set.
- No package for Intel Macs or ARM Linux; CircleCI no longer offers Intel Macs.
- The publishing token is a long-lived secret. The index's "trusted publishing", which needs no stored secret, does not support CircleCI.
- A version number can be used on the index once. A mistaken upload cannot be replaced, only "yanked" and followed by a new version.
- macOS and Windows machines cost more CI credits than Linux.

## Revisit when

Signing identities are available; the index supports trusted publishing from this CI; users ask for installers or other architectures; or a frozen single file proves necessary.
