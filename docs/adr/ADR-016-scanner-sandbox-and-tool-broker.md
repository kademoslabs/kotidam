# ADR-016 — Scanners run from a fixed list, on a private copy, in an unprivileged sandbox with no network

Status: accepted

Date / owner / reviewer: 26 December 2026 / maintainer / pending

## Context and constraints

A scanner is a large third-party program that reads files a stranger may have written. It can have bugs, can send telemetry, and can be tricked by the code it analyses. Kotidam must be able to run one without letting it read the user's other files, reach any network, or keep running after it should have stopped. It must also be easy to start: no root access, no container runtime to install, nothing downloaded by Kotidam.

## Linked research and evidence

Research items R0.4, R3.2 and R3.3. Code: `src/kotidam/runner/` (`sandbox.py`, `boot.sh`, `snapshot.py`, `adapters.py`, `broker.py`), `src/kotidam/core/sources.py`, `rules/semgrep/`. Tests: `tests/test_runner.py`, `tests/test_scan_web.py`.

## Options considered

1. **Run the scanner as a normal child process with "offline" flags.** Easiest, but the scanner sees the whole home folder and the network. A setting inside the scanner is not a control.
2. **Rootless containers (Podman or Docker).** Strong and familiar, but a large thing to require of a first-time user, and scanner images would have to be downloaded.
3. **bubblewrap.** A good fit, but it is not installed by default on every distribution, and was not on the reference machine.
4. **Unprivileged Linux namespaces through tools in util-linux (`unshare`, `mount`, `pivot_root`, `setpriv`, `prlimit`).** Present on every mainstream distribution; nothing to install. Chosen.

## Decision

- **A fixed list of checks, in code.** Four adapters: Gitleaks (secrets in files), Semgrep with Kotidam's own small rule pack, Trivy inventory (CycloneDX), Trivy known vulnerabilities. Each builds its own argument list from constants and from paths Kotidam created. The API accepts only an adapter's identifier. No shell interprets any argument. Nothing from a project, a results file or an AI model can add a program or an argument.
- **A private copy, never the original.** The user names one source folder per project. Kotidam refuses the home folder, anything above it, the filesystem root and its own data folder. For each scan it copies the folder into its private run directory, never following links, leaving out version history, installed dependencies, caches, special files and files over 5 MB, and stopping at 20,000 files or 300 MB. What was left out is counted and shown. A SHA-256 over the sorted file paths and contents identifies exactly what was scanned.
- **The sandbox.** The scanner starts in new user, mount, network and process namespaces. Its whole file tree is built from nothing: the operating system's `/usr` read-only, the copy at `/work` read-only, one empty `/out` for results, a small temporary area, and only the scanner's own files, read-only. The only writable exception is Trivy's database folder, because Trivy opens the database for writing even to read it; Kotidam checks afterwards that the file did not change and says so if it did. There is no home folder, no network device but an unconfigured loopback, an emptied environment, no capabilities, and `no_new_privs`. CPU time, file size and wall-clock time are limited; output kept from the scanner is capped at 64 KiB per stream and passed through the secret filter before any of it is stored.
- **Stopping.** A time limit or a cancel kills the sandbox's first process, which ends everything inside it. If Kotidam itself stops, the kernel kills the sandbox (`PR_SET_PDEATHSIG`). The private copy is deleted after every scan, whatever happened. A scan found still "running" when the server starts is recorded as failed.
- **Nothing downloaded.** Kotidam uses the scanners and data already on the computer, records the version it found, and warns when it differs from the version tested (Gitleaks 8.30.1, Semgrep 1.166.0, Trivy 0.52.2). A missing vulnerability database is a failed scan with instructions, never a clean one. A database older than seven days is used, with a visible warning giving its date.
- **Where the sandbox cannot be built** (not Linux, tools missing, user namespaces disabled), scanners are not run at all. Importing results still works.
- **Amended in 1.0.1.** "Nothing from a project can add a program or an argument" was true and not enough: scanners read their own settings and ignore files from the folder they scan, and obey skip comments, so a project could switch a check off and be recorded as clean. Each adapter now names its scanner's settings files; they are counted in the copy's fingerprint but not written to the copy, skip comments are not honoured, and the scan states which files were set aside. The sandbox also has its own IPC and host-name namespaces and begins with a new, empty session keyring (`seal.py`); without that, scanners are not run. Also in 1.0.1: Semgrep is shown only itself, its dependencies and its Python (never a whole home subfolder), and no scan starts whose mounts include the home folder or the data folder; Trivy's database folder is fingerprinted in full around each scan and a run that changed it is discarded (the writable mount stays, because Trivy cannot open the database read-only, and a throwaway overlay would copy more than a gigabyte per scan); the copy is made through folder handles; process count and total results are limited; every mount under `/usr` is read-only or the sandbox does not start.

## Consequences

- No new Python dependency and nothing for the user to install beyond the scanners they choose.
- Scanning works on Linux (including WSL2) only. Windows and macOS are import-only until an equivalent is designed and tested.
- The sandbox shares the host kernel. It is a strong barrier against a scanner reading files or using the network; it is not a defence against a kernel vulnerability. No seccomp filter is applied.
- A scanner can still read `/usr` and what the operating system publishes in `/proc` about itself.
- Distributions that restrict unprivileged user namespaces (for example Ubuntu 24.04's AppArmor default) need that restriction lifted for Kotidam, or fall back to import-only. The reason is shown to the user.
- Semgrep is found only when installed with pip, pipx or in a virtual environment. Other layouts are reported as "cannot be run in the sandbox; import its SARIF instead".
- The starter rule pack is four Python rules. It is honest about that beside every result. Larger rule sets are used by running Semgrep yourself and importing.

## Revisit when

A second platform is added; bubblewrap or Landlock becomes a better base; a scanner needs something this sandbox cannot give it; or a reviewer finds an escape.
