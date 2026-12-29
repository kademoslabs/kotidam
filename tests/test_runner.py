"""The sandbox and the broker: what a scanner can reach, and how every ending is recorded.

These tests start real sandboxed processes, so they need Linux with
unprivileged namespaces (the same requirement as the no-network test). A
harmless stand-in "scanner" written in Python plays the part of a tool that
misbehaves in each way we care about.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import textwrap
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kotidam import runtime
from kotidam.core import design, evidence, findings, projects, sources, threats, triage
from kotidam.core.design_templates import template_graph
from kotidam.runner import adapters, broker, sandbox, snapshot
from kotidam.runner.sandbox import Mount

from .test_rules import WEB

pytestmark = pytest.mark.netns
REPO = Path(__file__).resolve().parents[1]
PYTHON = "/usr/bin/python3"


@pytest.fixture(autouse=True)
def _needs_sandbox() -> None:
    ready, reason = sandbox.availability()
    if not ready or not Path(PYTHON).exists():
        if os.environ.get("KOTIDAM_REQUIRE_NETNS") == "1":
            pytest.fail(f"the sandbox must be available here: {reason}")
        pytest.skip(reason)


@pytest.fixture
def box(tmp_path: Path) -> dict[str, Path]:
    dirs = {name: tmp_path / "box" / name for name in ("root", "snap", "out", "tool")}
    for path in dirs.values():
        path.mkdir(parents=True)
    (dirs["snap"] / "code.py").write_text("print('project file')\n")
    return dirs


def _script(box: dict[str, Path], body: str) -> tuple[list[str], tuple[Mount, ...]]:
    script = box["tool"] / "probe.py"
    script.write_text(textwrap.dedent(body))
    return [PYTHON, "/tool/probe.py"], (Mount(script, "/tool/probe.py"),)


def _go(box: dict[str, Path], body: str, **options: Any) -> sandbox.Result:
    argv, mounts = _script(box, body)
    argv += options.pop("args", [])
    return sandbox.run(argv, snapshot=box["snap"], out=box["out"], root=box["root"],
                       mounts=mounts, **options)  # fmt: skip


# --- what a sandboxed program can and cannot do ------------------------------------------------


def test_a_scanner_sees_the_copy_and_nothing_else_of_yours(
    box: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary = Path.home() / f".kotidam-canary-{os.getpid()}"
    canary.write_text("HOME-CANARY")
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE-CANARY")
    monkeypatch.setenv("KOTIDAM_TEST_TOKEN", "ENV-CANARY")
    try:
        result = _go(box, f"""
            import json, os
            def can_read(path):
                try:
                    open(path).read(); return True
                except OSError:
                    return False
            def can_write(path):
                try:
                    open(path, "w").write("x"); return True
                except OSError:
                    return False
            report = {{
                "project": open("/work/code.py").read(),
                "home_canary": can_read({str(canary)!r}),
                "outside": can_read({str(outside)!r}),
                "real_home_listed": os.path.exists({str(Path.home())!r}),
                "repo": os.path.exists({str(REPO)!r}),
                "write_project": can_write("/work/new.py"),
                "write_system": can_write("/usr/new"),
                "write_out": can_write("/out/ok.txt"),
                "env": sorted(os.environ),
                "caps": [l for l in open("/proc/self/status")
                         if l.startswith("CapEff")][0].split()[1],
                "pids": len([p for p in os.listdir("/proc") if p.isdigit()]),
                "cwd": os.getcwd(),
            }}
            print(json.dumps(report))
        """)  # fmt: skip
    finally:
        canary.unlink()
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["project"] == "print('project file')\n"
    assert not report["home_canary"] and not report["outside"]
    assert not report["real_home_listed"] and not report["repo"]
    assert not report["write_project"] and not report["write_system"] and report["write_out"]
    assert report["env"] == ["HOME", "LANG", "PATH", "TMPDIR"], "nothing inherited from the user"
    assert int(report["caps"], 16) == 0, "no privileges"
    assert report["pids"] <= 2, "no other processes are visible"
    assert report["cwd"] == "/work"
    assert not (box["snap"] / "new.py").exists()


def test_a_scanner_has_no_network(box: dict[str, Path]) -> None:
    result = _go(box, """
        import json, socket
        outcome = {"interfaces": [name for _, name in socket.if_nameindex()]}
        for label, address in (("internet", ("192.0.2.1", 80)), ("loopback", ("127.0.0.1", 11434)),
                               ("metadata", ("169.254.169.254", 80))):
            try:
                socket.create_connection(address, timeout=1).close()
                outcome[label] = "connected"
            except OSError as exc:
                outcome[label] = type(exc).__name__
        try:
            socket.getaddrinfo("example.com", 80)
            outcome["dns"] = "resolved"
        except OSError:
            outcome["dns"] = "failed"
        print(json.dumps(outcome))
    """)  # fmt: skip
    outcome = json.loads(result.stdout)
    assert outcome["interfaces"] == ["lo"]
    assert outcome["dns"] == "failed"
    assert "connected" not in outcome.values(), "not even this computer's own services"


def test_a_scanner_cannot_reach_your_keys_or_other_programs_shared_memory(
    box: dict[str, Path],
) -> None:
    """Keys kept by the login session, and memory shared between the user's programs, are
    outside the files the sandbox hides. Both are cut off as well (T-106)."""
    import ctypes
    import subprocess

    numbers = {"x86_64": (248, 249, 250), "aarch64": (217, 218, 219), "riscv64": (217, 218, 219)}
    add_key, request_key, keyctl = numbers[os.uname().machine]
    libc = ctypes.CDLL(None, use_errno=True)
    key = libc.syscall(add_key, b"user", b"kotidam-test-key", b"KEY-CANARY", 10, -3)
    if key < 0:
        pytest.skip("this system has no session keyring to test with")
    made = subprocess.run(["ipcmk", "-M", "4096", "-p", "600"], capture_output=True, text=True)  # noqa: S607
    segment = made.stdout.split()[-1] if made.returncode == 0 else ""
    try:
        result = _go(box, f"""
            import ctypes, json, os
            libc = ctypes.CDLL(None, use_errno=True)
            libc.shmat.restype = ctypes.c_void_p
            found = libc.syscall({request_key}, b"user",
                                 b"kotidam-test-key", None, 0)
            buffer = ctypes.create_string_buffer(64)
            read = libc.syscall({keyctl}, 11, {key}, buffer, 64)
            attached = libc.shmat({segment or -1}, None, 0)
            print(json.dumps({{
                "key_found": found >= 0, "key_read": read >= 0, "key_text": buffer.value.decode(),
                "memory_attached": attached not in (None, 2**64 - 1),
                "machine_name": os.uname().nodename,
            }}))
        """)  # fmt: skip
    finally:
        libc.syscall(keyctl, 3, key)  # revoke the test key
        if segment:
            subprocess.run(["ipcrm", "-m", segment], check=False)  # noqa: S603, S607
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert not report["key_found"] and not report["key_read"] and report["key_text"] == ""
    assert not report["memory_attached"]
    assert report["machine_name"] == "sandbox", "the computer's own name is not shown"


def test_the_sandbox_does_not_start_if_the_keyring_cannot_be_replaced(
    box: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from kotidam.runner import seal

    assert seal.main(["seal.py"]) == seal.CANNOT_SEAL, "nothing to run"
    monkeypatch.setattr(seal, "KEYCTL", {})
    assert seal.main(["seal.py", "/usr/bin/true"]) == seal.CANNOT_SEAL
    monkeypatch.setattr(seal, "supported", lambda: False)
    ready, reason = sandbox.availability.__wrapped__()
    assert not ready and "import results" in reason


def test_a_scanner_cannot_start_processes_without_end_or_write_to_the_system(
    box: dict[str, Path],
) -> None:
    result = _go(box, """
        import json, subprocess
        started, running = 0, []
        try:
            for _ in range(1500):
                running.append(subprocess.Popen(["/usr/bin/sleep", "20"]))
                started += 1
        except OSError:
            pass
        for process in running:
            process.kill()
        writable = []
        for line in open("/proc/self/mountinfo"):
            fields = line.split()
            place, options = fields[4], fields[5].split(",")
            if "rw" in options:
                writable.append(place)
        print(json.dumps({"started": started, "writable": sorted(writable)}))
    """, timeout=60)  # fmt: skip
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["started"] < 1100, "a limit on how many processes it may have at once"
    # Only its own empty tree, the results folder and the kernel's process list can be
    # written to. Nothing under /usr or /etc, including other file systems mounted there.
    assert set(report["writable"]) <= {"/", "/out", "/proc", "/dev/null", "/dev/zero",
                                       "/dev/urandom"}, report["writable"]  # fmt: skip


def test_arguments_are_never_interpreted_by_a_shell(box: dict[str, Path]) -> None:
    hostile = ["; touch /out/pwned", "$(touch /out/pwned2)", "`id`", "a b", "--", "*"]
    result = _go(box, "import json, sys; print(json.dumps(sys.argv[1:]))", args=hostile)
    assert json.loads(result.stdout) == hostile
    assert list(box["out"].iterdir()) == []
    with pytest.raises(ValueError, match="cannot be shown"):
        Mount(Path("/tmp/a=b"), "/tool/x").spec()  # noqa: S108
    with pytest.raises(ValueError, match="cannot be shown"):
        Mount(Path("/usr/bin/true"), "relative").spec()


def test_time_limit_stops_the_scanner_and_everything_it_started(box: dict[str, Path]) -> None:
    started = time.monotonic()
    result = _go(box, """
        import os, time
        if os.fork() == 0:
            if os.fork() == 0:
                time.sleep(2); open("/out/late.txt", "w").write("still alive")
            os._exit(0)
        open("/out/started.txt", "w").write("x")
        time.sleep(60)
    """, timeout=1)  # fmt: skip
    assert result.timed_out and not result.cancelled and result.returncode != 0
    assert time.monotonic() - started < 10
    time.sleep(2.5)
    assert sorted(p.name for p in box["out"].iterdir()) == ["started.txt"], "children died too"


def test_cancelling_stops_a_running_scanner(box: dict[str, Path]) -> None:
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    started = time.monotonic()
    result = _go(box, "import time; time.sleep(60)", cancel=cancel, timeout=30)
    assert result.cancelled and not result.timed_out
    assert time.monotonic() - started < 10


def test_output_is_capped_and_large_files_are_refused(box: dict[str, Path]) -> None:
    result = _go(box, """
        import sys
        sys.stdout.write("A" * 1_000_000); sys.stderr.write("B" * 1_000_000)
    """)  # fmt: skip
    assert len(result.stdout) == sandbox.MAX_CAPTURE and len(result.stderr) == sandbox.MAX_CAPTURE
    big = _go(box, f"""
        with open("/out/big", "wb") as handle:
            for _ in range({sandbox.MAX_FILE_BYTES // (1 << 20) + 8}):
                handle.write(b"0" * (1 << 20))
    """)  # fmt: skip
    assert big.returncode != 0, "writing past the size limit ends the program"


# --- the broker, with a stand-in scanner --------------------------------------------------------

GOOD = """
    import json, sys
    if sys.argv[1:] == ["--version"]:
        print("stand-in 1.2.3"); raise SystemExit(0)
    results = []
    for line, text in enumerate(open("/work/app.py"), 1):
        if "DANGER" in text:
            results.append({"ruleId": "danger", "level": "error", "message": {"text": "Danger"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/work/app.py"},
                               "region": {"startLine": line}}}]})
    document = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "stand-in"}},
                                              "results": results}]}
    json.dump(document, open("/out/result.json", "w"))
"""


@pytest.fixture
def setup(home: runtime.Home, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    connection = sqlite3.connect(home.database, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    pid = str(projects.create_project(connection, "p", WEB)["id"])
    code = tmp_path / "code"
    code.mkdir()
    (code / "app.py").write_text("ok = 1\nDANGER = 2\nfine = 3\nDANGER = 4\n")
    sources.set_source(connection, pid, str(code), home.root)
    tool_dir = tmp_path / "standin"
    tool_dir.mkdir()

    def install(body: str = GOOD, *, timeout: int = 30, version: str = "1.2.3",
                watch: Path | None = None, missing: str = "",
                extra: tuple[Mount, ...] = ()) -> None:  # fmt: skip
        script = tool_dir / "standin.py"
        script.write_text(textwrap.dedent(body))

        def plan() -> adapters.Plan | str:
            if missing:
                return missing
            return adapters.Plan(
                argv=[PYTHON, "/tool/standin.py"],
                mounts=(Mount(script, "/tool/standin.py"), *extra),
                version_argv=[PYTHON, "/tool/standin.py", "--version"],
                data_version="test rules 1", cautions=["Stand-in caution."], watch=watch,
            )  # fmt: skip

        tool = adapters.Tool("standin", "standin", "Stand-in", "Test tool.", version, timeout,
                             "Install it.", plan)  # fmt: skip
        monkeypatch.setitem(adapters.TOOLS, "standin", tool)

    install()
    yield connection, home, pid, code, install
    connection.close()


def _scan(setup: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
    connection, home, pid, _, _ = setup
    scan_id = broker.start(connection, pid, "standin")
    return broker.execute(connection, home.root, pid, scan_id, cancel)


def _leftovers(home: runtime.Home) -> list[str]:
    scans = home.root / "run" / "scans"
    return sorted(p.name for p in scans.iterdir()) if scans.exists() else []


def test_a_scan_records_what_was_scanned_and_cleans_up(setup: Any) -> None:
    connection, home, pid, code, _ = setup
    scan = _scan(setup)
    assert (scan["status"], scan["findings_count"], scan["tool_version"]) == ("success", 2, "1.2.3")
    assert scan["scope"] == {"files": 1, "bytes": 38, "left_out": {}, "truncated": False}
    assert len(scan["snapshot_digest"]) == 64 and scan["data_version"] == "test rules 1"
    assert scan["cautions"] == ["Stand-in caution."] and scan["conclusive"]
    listed = findings.list_findings(connection, pid)
    assert [(f["path"], f["line"], f["state"]) for f in listed] == [
        ("app.py", 2, "present"), ("app.py", 4, "present")]  # fmt: skip
    assert _leftovers(home) == [], "the private copy and scratch folders are deleted"

    (code / "app.py").write_text("ok = 1\nfine = 2\nfine = 3\nDANGER = 4\n")
    again = _scan(setup)
    assert again["snapshot_digest"] != scan["snapshot_digest"]
    states = {f["line"]: f["state"] for f in findings.list_findings(connection, pid)}
    assert states == {2: "not_seen", 4: "present"}
    by_id = {s["id"]: s for s in findings.list_scans(connection, pid)}
    assert by_id[scan["id"]]["stale"] and not by_id[again["id"]]["stale"]

    # The computer's clock was set back between the two scans: the later scan carries the
    # earlier time. The scan recorded last is still the current one.
    connection.execute(
        "UPDATE scan SET started_at = '2001-01-01T00:00:00+00:00' WHERE id = ?", (again["id"],)
    )
    listed_scans = findings.list_scans(connection, pid)
    assert listed_scans[0]["id"] == again["id"], "newest first means recorded last"
    by_id = {s["id"]: s for s in listed_scans}
    assert by_id[scan["id"]]["stale"] and not by_id[again["id"]]["stale"]


@pytest.mark.parametrize(
    ("body", "status", "detail"),
    [
        (
            "import sys\nif '--version' in sys.argv: print('1.2.3'); raise SystemExit(0)\n"
            "sys.stderr.write('boom password=hunter2hunter2'); raise SystemExit(3)",
            "failed",
            "stopped with an error",
        ),
        (
            "import sys\nif '--version' in sys.argv: print('1.2.3'); raise SystemExit(0)\n"
            "open('/out/result.json', 'w').write('not json')",
            "failed",
            "could not be read safely",
        ),
        (
            "import sys\nif '--version' in sys.argv: print('1.2.3'); raise SystemExit(0)",
            "failed",
            "stopped with an error",
        ),
        (
            "import os, sys\nif '--version' in sys.argv: print('1.2.3'); raise SystemExit(0)\n"
            "os.symlink('/etc/passwd', '/out/result.json')",
            "failed",
            "stopped with an error",
        ),
        ("import sys\nraise SystemExit(1)", "failed", "could not be started"),
        (
            "import sys, time\nif '--version' in sys.argv: print('1.2.3'); raise SystemExit(0)\n"
            "time.sleep(60)",
            "failed",
            "stopped after 1 seconds",
        ),
    ],
)
def test_every_bad_ending_is_recorded_as_such_never_as_clean(
    setup: Any, body: str, status: str, detail: str
) -> None:
    connection, home, pid, _, install = setup
    install(body, timeout=1)
    scan = _scan(setup)
    assert scan["status"] == status and detail in scan["detail"], scan["detail"]
    assert not scan["conclusive"] and scan["findings_count"] == 0
    assert "hunter2" not in json.dumps(scan), "secrets in a scanner's error output are removed"
    assert findings.summary(connection, pid)["next_step"]["action"] == "rerun"
    assert _leftovers(home) == []


def test_cancelling_a_scan_is_recorded_and_cleans_up(setup: Any) -> None:
    _connection, home, _pid, _, install = setup
    install("import sys, time\nif '--version' in sys.argv: print('1.2.3'); raise SystemExit(0)\n"
            "time.sleep(60)")  # fmt: skip
    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    scan = _scan(setup, cancel)
    assert scan["status"] == "cancelled" and "says nothing about your code" in scan["detail"]
    assert _leftovers(home) == []


def test_missing_scanner_wrong_version_and_changed_database_are_all_visible(
    setup: Any, tmp_path: Path
) -> None:
    _connection, _home, _pid, _, install = setup
    install(missing="Stand-in has no database on this computer.")
    missing = _scan(setup)
    assert (missing["status"], missing["detail"]) == (
        "failed", "Stand-in has no database on this computer.")  # fmt: skip

    install(version="9.9.9")
    other_version = _scan(setup)
    assert other_version["status"] == "success"
    assert "version 1.2.3 of the scanner. Kotidam was tested with 9.9.9" in other_version["detail"]

    # The scanner rewrites its own data, keeping the size and putting the time back, which
    # the earlier size-and-time check could not see. The result is not used.
    data = tmp_path / "data"
    data.mkdir()
    (data / "db.bin").write_text("version-1")
    (data / "metadata.json").write_text("{}")
    body = (
        GOOD
        + """
    import os
    before = os.stat('/data/db.bin')
    open('/data/db.bin', 'w').write('poisoned!')
    os.utime('/data/db.bin', ns=(before.st_atime_ns, before.st_mtime_ns))
"""
    )
    install(body, watch=data, extra=(Mount(data, "/data", writable=True),))
    changed = _scan(setup)
    assert changed["status"] == "failed" and changed["findings_count"] == 0
    assert "changed its own database" in changed["detail"]
    assert "result is not used" in changed["detail"]

    # A scanner that leaves its data alone is fine, and its data is not read in full twice.
    install(watch=data, extra=(Mount(data, "/data", writable=True),))
    assert _scan(setup)["status"] == "success"


def test_a_scanner_that_writes_too_much_is_stopped(
    setup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One file is limited by the kernel; the total is watched from outside."""
    monkeypatch.setattr(sandbox, "MAX_OUT_BYTES", 3 * 1024 * 1024)
    monkeypatch.setattr(sandbox, "CHECK_SPACE_EVERY", 0.1)
    _connection, home, _pid, _, install = setup
    install("""
        import sys, time
        if sys.argv[1:] == ["--version"]:
            print("stand-in 1.2.3"); raise SystemExit(0)
        for n in range(200):
            open(f"/out/fill-{n}", "wb").write(b"x" * 1024 * 1024)
            time.sleep(0.05)
    """)
    scan = _scan(setup)
    assert scan["status"] == "failed" and "wrote more data" in scan["detail"]
    assert _leftovers(home) == []


def test_a_scanner_is_never_shown_the_home_folder_or_kotidams_data(setup: Any) -> None:
    """Whatever an adapter works out from how a scanner is installed, this is refused."""
    _connection, home, _pid, _, install = setup
    for too_much in (Path.home(), Path.home().parent, home.root, home.root.parent):
        install(extra=(Mount(too_much, "/shown"),))
        scan = _scan(setup)
        assert scan["status"] == "failed", too_much
        assert "without showing your other files" in scan["detail"]


def test_a_scan_cannot_start_without_a_folder_or_while_another_runs(setup: Any) -> None:
    connection, home, pid, code, _ = setup
    with pytest.raises(projects.Invalid, match="unknown check"):
        broker.start(connection, pid, "rm -rf /")
    running = broker.start(connection, pid, "standin")
    with pytest.raises(projects.Invalid, match="already running"):
        broker.start(connection, pid, "standin")
    shutil.rmtree(code)
    gone = broker.execute(connection, home.root, pid, running)
    assert gone["status"] == "failed" and "does not exist" in gone["detail"]
    sources.clear_source(connection, pid)
    with pytest.raises(projects.Invalid, match="choose the folder"):
        broker.start(connection, pid, "standin")


def test_an_internal_error_still_ends_the_scan(setup: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _connection, home, _pid, _, _ = setup

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(snapshot, "take", broken)
    scan = _scan(setup)
    assert scan["status"] == "failed" and "RuntimeError" in scan["detail"]
    assert _leftovers(home) == []


# --- the real scanners, when they are installed --------------------------------------------------


@pytest.mark.scanners
@pytest.mark.parametrize(
    ("tool_id", "expected"),
    [
        ("gitleaks", {"findings": 1}),
        ("semgrep", {"findings": 4}),
        ("trivy-inventory", {"components": 3}),
        ("trivy-vulnerabilities", {"findings_at_least": 5}),
    ],
)
def test_real_scanners_find_what_is_planted_in_the_demo_project(
    setup: Any, tmp_path: Path, tool_id: str, expected: dict[str, int]
) -> None:
    connection, home, pid, _, _ = setup
    plan = adapters.TOOLS[tool_id].plan()
    if isinstance(plan, str):
        if os.environ.get("KOTIDAM_REQUIRE_SCANNERS") == "1":
            pytest.fail(plan)
        pytest.skip(plan)
    demo = tmp_path / "demo"
    shutil.copytree(REPO / "fixtures" / "demo-project", demo)
    shutil.copy(demo / "requirements.fixture.txt", demo / "requirements.txt")
    sources.set_source(connection, pid, str(demo), home.root)
    scan = broker.run_now(connection, home.root, pid, tool_id)
    assert scan["status"] == "success", scan["detail"]
    assert scan["tool_version"] and scan["cautions"], "every real scan states its limits"
    if "findings" in expected:
        assert scan["findings_count"] == expected["findings"]
    if "findings_at_least" in expected:
        assert scan["findings_count"] >= expected["findings_at_least"]
    if "components" in expected:
        assert scan["components_count"] == expected["components"]
    stored = json.dumps([dict(r) for r in connection.execute("SELECT * FROM finding")])
    planted = (
        (demo / "notes_api" / "app.py")
        .read_text(encoding="utf-8")
        .split('EXPORT_API_KEY = "')[1]
        .split('"')[0]
    )
    assert planted not in stored, "the secret's value is never stored"
    assert _leftovers(home) == []


def _ignore_file(name: str, text: str) -> Any:
    def change(demo: Path) -> None:
        (demo / name).write_text(text)

    return change


def _comment(marker: str, comment: str) -> Any:
    def change(demo: Path) -> None:
        source = demo / "notes_api" / "app.py"
        lines = source.read_text(encoding="utf-8").splitlines()
        source.write_text(
            "\n".join(f"{line}  # {comment}" if marker in line and not line.lstrip().startswith("#")
                      else line for line in lines) + "\n", encoding="utf-8",
        )  # fmt: skip

    return change


@pytest.mark.scanners
@pytest.mark.parametrize(
    ("tool_id", "silence", "hidden"),
    [
        ("semgrep", _ignore_file(".semgrepignore", "notes_api/\n"), ".semgrepignore"),
        ("semgrep", _comment("FIXTURE:", "nosemgrep"), ""),
        ("trivy-vulnerabilities",
         _ignore_file(".trivyignore", "CVE-2020-14343\nCVE-2020-1747\n"), ".trivyignore"),
        ("trivy-vulnerabilities",
         _ignore_file("trivy.yaml", "scan:\n  skip-files:\n    - requirements.txt\n"),
         "trivy.yaml"),
        ("trivy-vulnerabilities", _ignore_file("trivy.yaml", "severity:\n  - UNKNOWN\n"),
         "trivy.yaml"),
        ("trivy-inventory",
         _ignore_file("trivy.yaml", "scan:\n  skip-files:\n    - requirements.txt\n"),
         "trivy.yaml"),
        ("gitleaks", _ignore_file(".gitleaks.toml", 'title = "none"\n'), ".gitleaks.toml"),
        ("gitleaks", _ignore_file(".gitleaksignore", "notes_api/app.py:generic-api-key:13\n"),
         ".gitleaksignore"),
        ("gitleaks", _comment("EXPORT_API_KEY =", "gitleaks:allow"), ""),
    ],
    ids=["semgrepignore", "nosemgrep", "trivyignore", "trivy-skip-files", "trivy-severity",
         "inventory-skip-files", "gitleaks-settings", "gitleaksignore", "gitleaks-allow"],
)  # fmt: skip
def test_the_project_being_scanned_cannot_switch_a_scanner_off(
    setup: Any, tmp_path: Path, tool_id: str, silence: Any, hidden: str
) -> None:
    """Scanners read their own settings from the folder they scan, and obey comments that say
    "skip this line". A scan silenced that way used to be recorded as clean (T-105)."""
    connection, home, pid, _, _ = setup
    plan = adapters.TOOLS[tool_id].plan()
    if isinstance(plan, str):
        if os.environ.get("KOTIDAM_REQUIRE_SCANNERS") == "1":
            pytest.fail(plan)
        pytest.skip(plan)

    def scan(name: str, change: Any = None) -> dict[str, Any]:
        demo = tmp_path / name
        shutil.copytree(REPO / "fixtures" / "demo-project", demo)
        shutil.copy(demo / "requirements.fixture.txt", demo / "requirements.txt")
        if change:
            change(demo)
        sources.set_source(connection, pid, str(demo), home.root)
        return broker.run_now(connection, home.root, pid, tool_id)

    plain = scan("plain")
    silenced = scan("silenced", silence)
    assert plain["status"] == silenced["status"] == "success"
    assert plain["findings_count"] + plain["components_count"] > 0
    assert (silenced["findings_count"], silenced["components_count"]) == (
        plain["findings_count"], plain["components_count"]), "nothing was switched off"  # fmt: skip
    states = {f["state"] for f in findings.list_findings(connection, pid)}
    assert states <= {"present"}, "and no earlier finding was marked as gone"
    said = [c for c in silenced["cautions"] if "settings for this scanner" in c]
    if hidden:
        assert len(said) == 1 and hidden in said[0], "the user is told the file was set aside"
    else:
        assert said == []


@pytest.mark.scanners
def test_pilot_from_requirement_to_confirmed_fix_on_the_demo_project(
    setup: Any, tmp_path: Path
) -> None:
    """The whole path once, with the real Semgrep in the real sandbox: requirement, threat,
    scan, evidence, decision, fix, rescan, export."""
    connection, home, pid, _, _ = setup
    plan = adapters.TOOLS["semgrep"].plan()
    if isinstance(plan, str):
        if os.environ.get("KOTIDAM_REQUIRE_SCANNERS") == "1":
            pytest.fail(plan)
        pytest.skip(plan)
    started = time.monotonic()

    # 1. A requirement and a threat, tied together.
    requirement = "asvs:5.0.0:V1.2.4"
    assert projects.get_project_requirement(connection, pid, requirement)["applicability"] != (
        "not_applicable"
    )
    drawing = design.create_design(connection, pid, "Notes", template_graph("web-api"))
    tampering = next(
        t for t in threats.list_threats(connection, pid, drawing["id"])
        if t["category"] == "tampering"
    )  # fmt: skip
    threats.link_requirement(connection, pid, tampering["id"], requirement)

    # 2. Scan the demo project.
    demo = tmp_path / "demo"
    shutil.copytree(REPO / "fixtures" / "demo-project", demo)
    sources.set_source(connection, pid, str(demo), home.root)
    first = broker.run_now(connection, home.root, pid, "semgrep")
    assert first["status"] == "success" and first["findings_count"] == 4, first["detail"]
    found = {f["cwe"]: f for f in triage.list_findings(connection, pid)}
    sql, shell, weak_hash, debug = (found[c] for c in ("CWE-89", "CWE-78", "CWE-328", "CWE-489"))
    assert all(f["review"]["state"] == "open" for f in found.values())

    # 3. Look at the evidence, link the requirement, decide.
    view = evidence.gather(connection, pid, sql["id"])
    (hit,) = [row for row in view["code"]["lines"] if row["target"]]
    assert "FIXTURE:sql-injection" in hit["text"] and view["code"]["changed_since_scan"] is False
    assert view["how_to_fix"]["steps"] and view["observations"][0]["file_digest"]
    findings.link_requirement(connection, pid, sql["id"], requirement)
    triage.decide(connection, pid, sql["id"], "confirmed", "Visitor text reaches the query.")
    triage.decide(connection, pid, shell["id"], "mitigated", "File name is now checked first.",
                  evidence="Reviewed export_notes with a colleague.")  # fmt: skip
    until = (datetime.now(UTC).date() + timedelta(days=60)).isoformat()
    triage.decide(connection, pid, weak_hash["id"], "accepted_risk",
                  "Replacing the hash is planned with the sign-in rework.", owner="Ana",
                  expires_on=until)  # fmt: skip
    triage.decide(connection, pid, debug["id"], "false_positive", "This file is a demo only.",
                  evidence="Checked the deployment settings by hand.")  # fmt: skip
    assert triage.summary(connection, pid)["reviews"]["to_review"] == 1, "the confirmed one"

    # 4. Fix one problem for real, on the same line so nothing else moves, and scan again.
    source = demo / "notes_api" / "app.py"
    text = source.read_text(encoding="utf-8")
    vulnerable = next(line for line in text.splitlines() if "FIXTURE:sql-injection" in line)
    fixed = '    query, values = "SELECT id, title FROM notes WHERE title LIKE ?", (f"%{term}%",)'
    source.write_text(text.replace(vulnerable, fixed), encoding="utf-8")
    second = broker.run_now(connection, home.root, pid, "semgrep")
    assert second["status"] == "success" and second["findings_count"] == 3

    after = {f["cwe"]: f for f in triage.list_findings(connection, pid)}
    assert after["CWE-89"]["state"] == "not_seen", "the scan no longer reports the fixed query"
    assert not after["CWE-89"]["review"]["fix_confirmed"], "it was never marked as fixed"
    done = triage.decide(connection, pid, sql["id"], "mitigated", "Query now uses a parameter.",
                         evidence="Rescanned after the change to notes_api/app.py.")  # fmt: skip
    assert done["review"]["fix_confirmed"]
    assert after["CWE-78"]["review"]["attention"] == [
        "A later scan still reports this, so the fix is not confirmed.",
    ], "saying it is fixed is not enough"
    for cwe in ("CWE-328", "CWE-489"):
        assert after[cwe]["review"]["attention"] == [
            "The file has changed since this was decided."
        ], cwe

    # 5. The record that leaves the tool keeps these apart.
    report = {f["cwe"]: f for f in triage.export_json(connection, pid)["findings"]}
    assert report["CWE-89"]["review"]["fix_confirmed"]
    assert report["CWE-328"]["review"]["state"] == "accepted_risk"
    assert not report["CWE-328"]["review"]["fix_confirmed"]
    assert len(report["CWE-89"]["observations"]) == 1 and len(report["CWE-78"]["observations"]) == 2
    results = triage.export_sarif(connection, pid)["runs"][0]["results"]
    assert len(results) == 3 and not any("suppressions" in r for r in results), (
        "the false alarm needs another look, so it is not exported as suppressed"
    )
    task = projects.get_project_requirement(connection, pid, requirement)
    assert task["verification"] == "not_assessed", "nothing marked the requirement as met"
    assert _leftovers(home) == []
    print(f"pilot took {time.monotonic() - started:.1f} s")
