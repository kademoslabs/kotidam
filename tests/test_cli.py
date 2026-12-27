"""The command line, a real running server, and the no-network check."""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from kotidam import cli, runtime
from kotidam.core import projects
from kotidam.storage import connect

from . import journey
from .test_rules import WEB

REPO = Path(__file__).resolve().parents[1]
EXPECTED_JOURNEY = {
    "page": 200,
    "without_session": 401,
    "forwarded_header_ignored": True,
    "sign_in": 200,
    "code_reused": 401,
    "create": 201,
    "requirements": 253 + 167,
    "ask_mode": "search",
    "ask_results": True,
    "export_has_citations": True,
    "design_create": 201,
    "threats": 20,
    "decide": 200,
    "link": 200,
    "decisions_reopened": 1,
    "snapshot": 201,
    "design_export_has_citation": True,
    "ai_ideas": 0,
    "ai_enabled": False,
    "packs": ["kotidam-starter"],
    "lessons": 8,
    "quiz_correct": 3,
    "path_stages": 4,
    "lesson_suggested": True,
    "gate": "incomplete",
    "record_gate": "incomplete",
    "record_has_checksum": True,
    "second_link": True,
    "outside_reachable": False,
    "stop": 0,
    "server_stopped": True,
    "run_files_left": [],
    "server_stderr": "",
}


def _run(home: Path, *args: str) -> int:
    return cli.main(["--home", str(home), *args])


def test_init_creates_a_private_ready_to_use_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    assert _run(home, "init", "--sample") == 0
    assert "Next: kotidam start" in capsys.readouterr().out
    if os.name == "posix":
        for path in (home, home / "run", home / "backups", home / "kotidam.sqlite3"):
            assert path.stat().st_mode & 0o077 == 0, path
    assert _run(home, "init") == 0, "running init twice must be harmless"
    assert _run(home, "doctor") == 0
    report = capsys.readouterr().out
    assert "PROBLEM" not in report and "sent nowhere" in report
    assert _run(home, "projects") == 0
    assert "Sample: Notes app" in capsys.readouterr().out


def test_doctor_explains_what_is_wrong_and_how_to_fix_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(tmp_path / "nothing-here", "doctor") == 1
    assert "Run 'kotidam start' to create it." in capsys.readouterr().out
    if os.name == "posix":
        home = tmp_path / "data"
        _run(home, "init")
        home.chmod(0o755)
        capsys.readouterr()
        assert _run(home, "doctor") == 1
        assert f"chmod 700 '{home}'" in capsys.readouterr().out
        assert _run(home, "projects") == 0, "our own folder is tightened again on next use"
        assert home.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.0.5", "localhost"])  # noqa: S104
def test_start_refuses_to_listen_beyond_this_computer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], host: str
) -> None:
    assert _run(tmp_path / "data", "start", "--host", host, "--no-browser") == 2
    assert "loopback" in capsys.readouterr().err


def test_commands_that_need_a_running_server_say_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    _run(home, "init")
    assert _run(home, "open", "--no-browser") == 2
    assert "kotidam start" in capsys.readouterr().err
    assert _run(home, "stop") == 0
    assert "not running" in capsys.readouterr().out


def test_stale_server_record_never_gets_a_stranger_killed(tmp_path: Path) -> None:
    home = tmp_path / "data"
    _run(home, "init")
    layout = runtime.Home(home)
    runtime.write_server(layout, 9, "left-over-from-a-crash")  # records this test's own pid
    assert runtime.running_server(layout) is None
    assert _run(home, "stop") == 0, "must not signal a process it cannot confirm is Kotidam"
    assert not (layout.run_dir / runtime.SERVER_FILE).exists()


def test_export_import_backup_restore_and_uninstall(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    _run(home, "init")
    connection = connect(home / "kotidam.sqlite3")
    pid = projects.create_project(connection, "Shop", WEB)["id"]
    projects.set_verification(connection, pid, "asvs:5.0.0:V8.2.2", "pass", "manual_review", "r1")
    connection.close()

    exported = tmp_path / "shop.json"
    assert _run(home, "export", "Shop", "--format", "json", "-o", str(exported)) == 0
    assert _run(home, "export", "Shop", "--format", "json", "-o", str(exported)) == 2
    if os.name == "posix":
        assert exported.stat().st_mode & 0o077 == 0
    assert _run(home, "export", "shop") == 0
    assert "not a statement of compliance" in capsys.readouterr().out
    assert _run(home, "export", "No such project") == 2

    backup = tmp_path / "backup.sqlite3"
    assert _run(home, "backup", str(backup)) == 0
    assert _run(home, "import", str(exported)) == 0
    connection = connect(home / "kotidam.sqlite3")
    assert len(projects.list_projects(connection)) == 2
    connection.close()

    assert _run(home, "restore", str(backup)) == 0
    connection = connect(home / "kotidam.sqlite3")
    restored = projects.list_projects(connection)
    connection.close()
    assert [p["name"] for p in restored] == ["Shop"]
    assert restored[0]["summary"]["verification_of_applicable"]["pass"] == 1
    assert list(home.glob("kotidam.sqlite3.replaced-*.bak")), "the replaced data must be kept"

    not_ours = tmp_path / "photos"
    not_ours.mkdir()
    (not_ours / "holiday.jpg").write_bytes(b"x")
    assert _run(not_ours, "uninstall", "--yes") == 2
    assert (not_ours / "holiday.jpg").exists()
    capsys.readouterr()
    assert _run(home, "uninstall", "--yes") == 0
    assert not home.exists()


def test_hostile_files_given_to_the_command_line_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    _run(home, "init")
    junk = tmp_path / "junk.json"
    junk.write_text('{"format": "kotidam-project", "decisions": "all of them"}', encoding="utf-8")
    assert _run(home, "import", str(junk)) == 2
    assert _run(home, "pack", "import", str(junk)) == 2
    assert _run(home, "restore", str(junk)) == 2
    assert _run(home, "ai", "enable", "--model", "huge:cloud") == 2
    assert "Cloud models are not supported" in capsys.readouterr().err
    assert _run(home, "ai", "status") == 0
    assert "switched off" in capsys.readouterr().out


def test_real_server_first_use_journey(tmp_path: Path) -> None:
    """Start the real server as a user would, use it, and stop it."""
    report = journey.run(tmp_path / "data")
    assert report == EXPECTED_JOURNEY


@pytest.mark.netns
def test_first_use_journey_works_with_no_network_at_all(tmp_path: Path) -> None:
    """The same journey where the only network that exists is the loopback interface."""
    unshare, ip = shutil.which("unshare"), shutil.which("ip")
    if not (sys.platform == "linux" and unshare and ip):
        pytest.skip("needs Linux with unshare and ip")
    command = [
        unshare, "--user", "--map-root-user", "--net", "sh", "-c",
        f'"{ip}" link set lo up && exec "{sys.executable}" -m tests.journey "{tmp_path / "data"}"',
    ]  # fmt: skip
    result = subprocess.run(  # noqa: S603
        command, cwd=REPO, capture_output=True, text=True, timeout=120, check=False
    )
    if result.returncode != 0 and "unshare" in result.stderr:
        reason = f"unprivileged network namespaces are not available: {result.stderr.strip()}"
        if os.environ.get("KOTIDAM_REQUIRE_NETNS") == "1":
            pytest.fail(reason)  # in CI a skipped egress check must not look like a pass
        pytest.skip(reason)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip().splitlines()[-1]) == EXPECTED_JOURNEY


def test_design_commands_list_export_and_import(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kotidam.core import design
    from kotidam.core.design_templates import template_graph

    home = tmp_path / "data"
    assert _run(home, "init") == 0
    connection = connect(home / "kotidam.sqlite3")
    pid = projects.create_project(connection, "Shop", WEB)["id"]
    design.create_design(connection, pid, "Main", template_graph("web-api"))
    connection.close()
    capsys.readouterr()

    assert _run(home, "design", "list", "Shop") == 0
    assert "Main  (10 threats; 10 to review, 0 need another look)" in capsys.readouterr().out
    assert _run(home, "design", "export", "Shop", "Main") == 0
    assert "Nothing here is a statement of compliance" in capsys.readouterr().out
    target = tmp_path / "main.json"
    assert (
        _run(home, "design", "export", "Shop", "main", "--format", "json", "-o", str(target)) == 0
    )
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
    assert (
        _run(home, "design", "export", "Shop", "Main", "--format", "json", "-o", str(target)) == 2
    )
    assert "already exists" in capsys.readouterr().err
    assert _run(home, "design", "import", "Shop", str(target)) == 0
    assert "Imported 'Main' as a new design" in capsys.readouterr().out
    assert _run(home, "design", "export", "Shop", "Main") == 2, "two designs now share the name"
    assert "No single design matches" in capsys.readouterr().err

    hostile = REPO / "fixtures" / "adversarial" / "designs" / "external-reference.json"
    assert _run(home, "design", "import", "Shop", str(hostile)) == 2
    assert "was not imported" in capsys.readouterr().err
    assert _run(home, "design", "import", "Shop", str(tmp_path / "missing.json")) == 2
    assert _run(home, "design", "list", "Nobody") == 2


def test_a_port_another_program_is_using_is_not_called_free() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        assert cli._port_is_free(taken.getsockname()[1]) is False


def test_exports_survive_a_terminal_that_cannot_show_every_character(tmp_path: Path) -> None:
    """Output sent to a file on Windows used an encoding that cannot hold the standards' text."""
    home = tmp_path / "data"
    assert _run(home, "init", "--sample") == 0
    connection = sqlite3.connect(home / "kotidam.sqlite3")
    (project,) = connection.execute("SELECT id FROM project").fetchone()
    connection.close()
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "kotidam", "--home", str(home), "export", project],
        capture_output=True, check=False, env={**os.environ, "PYTHONIOENCODING": "ascii"},
    )  # fmt: skip
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")[-300:]
    text = result.stdout.decode("utf-8")
    assert "v5.0.0-" in text
    assert any(ord(ch) > 127 for ch in text), "the record contains characters beyond ASCII"
