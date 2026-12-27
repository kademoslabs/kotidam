"""Scans and findings through the local web API and the command line."""

from __future__ import annotations

import json
import os
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kotidam import cli, runtime
from kotidam.core import findings
from kotidam.core.scan_formats import MAX_SCAN_BYTES
from kotidam.runner import adapters, sandbox
from kotidam.runner.sandbox import Mount
from kotidam.storage import connect
from kotidam.web.app import AppConfig, create_app

from .conftest import ORIGIN, PORT
from .test_web import _project as make_project

REPO = Path(__file__).resolve().parents[1]
RECORDED = REPO / "tests" / "data" / "scans"
HOSTILE = REPO / "fixtures" / "adversarial" / "sarif"
JSON = {"Content-Type": "application/json"}


def _project(client: TestClient, name: str = "p") -> str:
    return str(make_project(client, name)["id"])


def _upload(client: TestClient, pid: str, raw: bytes) -> Any:
    return client.post(f"/api/projects/{pid}/scans/import", content=raw, headers=JSON)


def test_importing_and_reviewing_findings_in_the_browser_api(client: TestClient) -> None:
    pid = _project(client)
    empty = client.get(f"/api/projects/{pid}/checks").json()
    assert empty["source"] is None and empty["scans"] == []
    assert empty["summary"]["next_step"]["action"] == "first_scan"
    assert {t["id"] for t in empty["tools"]} == set(adapters.TOOLS)

    raw = (RECORDED / "semgrep.sarif").read_bytes()
    first = _upload(client, pid, raw)
    assert first.status_code == 201 and first.json()["findings_count"] == 4
    assert _upload(client, pid, raw).json()["already_imported"] is True
    assert (
        _upload(client, pid, (RECORDED / "trivy-inventory.cdx.json").read_bytes()).status_code
        == 201
    )

    listed = client.get(f"/api/projects/{pid}/findings").json()
    assert len(listed) == 4
    sql = next(f for f in listed if f["cwe"] == "CWE-89")
    linked = client.post(f"/api/projects/{pid}/findings/{sql['id']}/requirements",
                         json={"requirement": "asvs:5.0.0:V1.2.4"})  # fmt: skip
    assert [r["citation"] for r in linked.json()["requirements"]] == ["v5.0.0-1.2.4"]
    unlinked = client.delete(
        f"/api/projects/{pid}/findings/{sql['id']}/requirements/asvs:5.0.0:V1.2.4")  # fmt: skip
    assert unlinked.json()["requirements"] == []
    assert len(client.get(f"/api/projects/{pid}/inventory").json()["components"]) == 3

    report = client.get(f"/api/projects/{pid}/findings/export?format=json").json()
    assert len(report["findings"]) == 4 and "not a statement of compliance" in report["notice"]
    sarif = client.get(f"/api/projects/{pid}/findings/export?format=sarif").json()
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 4
    assert client.get(f"/api/projects/{pid}/findings/export?format=xml").status_code == 422

    scan_id = first.json()["id"]
    assert client.delete(f"/api/projects/{pid}/scans/{scan_id}").status_code == 204
    assert client.get(f"/api/projects/{pid}/findings").json() == []


def test_bad_uploads_are_refused_and_nothing_is_stored(client: TestClient) -> None:
    pid = _project(client)
    truncated = _upload(client, pid, (HOSTILE / "truncated.sarif").read_bytes())
    assert truncated.status_code == 422 and "was not imported" in truncated.json()["error"]
    assert _upload(client, pid, b'{"hello": 1}').status_code == 422
    too_big = client.post(f"/api/projects/{pid}/scans/import", content=b"x",
                          headers={**JSON, "Content-Length": str(MAX_SCAN_BYTES + 1)})  # fmt: skip
    assert too_big.status_code == 413
    # The larger limit is for this one address only.
    big = json.dumps({"name": "x" * 100_000}).encode()
    assert client.post("/api/projects", content=big, headers=JSON).status_code == 413
    padded = (RECORDED / "gitleaks.sarif").read_bytes() + b" " * 200_000
    assert _upload(client, pid, padded).status_code == 201
    assert len(client.get(f"/api/projects/{pid}/checks").json()["scans"]) == 1
    wrong_type = client.post(f"/api/projects/{pid}/scans/import", content=b"{}",
                             headers={"Content-Type": "text/plain"})  # fmt: skip
    assert wrong_type.status_code == 415


def test_scan_routes_need_a_session_the_right_origin_and_the_right_project(
    client: TestClient, anonymous: TestClient, home: runtime.Home
) -> None:
    pid = _project(client)
    other = _project(client, "other")
    scan = _upload(client, pid, (RECORDED / "semgrep.sarif").read_bytes()).json()
    finding = client.get(f"/api/projects/{pid}/findings").json()[0]
    stranger = TestClient(create_app(AppConfig(home.database, home.run_dir, PORT)),
                          base_url=ORIGIN, headers={"Origin": ORIGIN})  # fmt: skip
    for path in ("checks", "findings", "inventory", "findings/export?format=json"):
        assert stranger.get(f"/api/projects/{pid}/{path}").status_code == 401
    assert stranger.post(f"/api/projects/{pid}/scans", json={"tool": "gitleaks"}).status_code == 401
    elsewhere = client.post(f"/api/projects/{pid}/scans", json={"tool": "gitleaks"},
                            headers={"Origin": "http://attacker.example"})  # fmt: skip
    assert elsewhere.status_code == 403
    assert client.get(f"/api/projects/{other}/scans/{scan['id']}").status_code == 404
    assert client.delete(f"/api/projects/{other}/scans/{scan['id']}").status_code == 404
    assert client.post(f"/api/projects/{other}/findings/{finding['id']}/requirements",
                       json={"requirement": "asvs:5.0.0:V1.2.4"}).status_code == 404  # fmt: skip
    assert client.get(f"/api/projects/{pid}/scans/not-an-id").status_code == 404
    assert client.get(f"/api/projects/{other}/findings").json() == []
    del anonymous


def test_the_source_folder_is_checked_and_unknown_tools_are_refused(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = _project(client)
    for bad in (tmp_path.anchor, "relative", str(Path.home()), str(tmp_path / "missing")):
        assert client.put(f"/api/projects/{pid}/source", json={"path": bad}).status_code == 422
    assert (
        client.put(f"/api/projects/{pid}/source", json={"path": "x", "follow": True}).status_code
        == 422
    )
    monkeypatch.setattr(sandbox, "availability", lambda: (True, "ok"))
    no_folder = client.post(f"/api/projects/{pid}/scans", json={"tool": "gitleaks"})
    assert no_folder.status_code == 422 and "choose the folder" in no_folder.json()["error"]
    code = tmp_path / "code"
    code.mkdir()
    assert client.put(f"/api/projects/{pid}/source", json={"path": str(code)}).status_code == 200
    assert client.get(f"/api/projects/{pid}/checks").json()["source"] == str(code)
    for tool in ("rm -rf /", "../gitleaks", "semgrep --config http://attacker.example"):
        refused = client.post(f"/api/projects/{pid}/scans", json={"tool": tool})
        assert refused.status_code == 422
    assert (
        client.post(
            f"/api/projects/{pid}/scans", json={"tool": "gitleaks", "args": ["-x"]}
        ).status_code
        == 422
    )
    monkeypatch.setattr(sandbox, "availability", lambda: (False, "No sandbox here."))
    unavailable = client.post(f"/api/projects/{pid}/scans", json={"tool": "gitleaks"})
    assert unavailable.status_code == 422 and unavailable.json()["error"] == "No sandbox here."
    assert client.delete(f"/api/projects/{pid}/source").status_code == 204


def test_a_scan_left_running_by_a_stopped_server_is_marked_failed(
    client: TestClient, home: runtime.Home
) -> None:
    pid = _project(client)
    connection = connect(home.database)
    scan_id = findings.begin_scan(connection, pid, "gitleaks")
    create_app(AppConfig(home.database, home.run_dir, PORT))  # the server starts again
    scan = findings.get_scan(connection, pid, scan_id)
    connection.close()
    assert scan["status"] == "failed" and "stopped" in scan["detail"]


STANDIN = """
    import json, sys, time
    if "--version" in sys.argv:
        print("1.2.3"); raise SystemExit(0)
    if "slow" in open("/work/app.py").read():
        time.sleep(60)
    document = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "standin"}}, "results": [
        {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}]}]}
    json.dump(document, open("/out/result.json", "w"))
"""


def _wait(client: TestClient, pid: str, scan_id: str) -> dict[str, Any]:
    for _ in range(200):
        scan: dict[str, Any] = client.get(f"/api/projects/{pid}/scans/{scan_id}").json()
        if scan["status"] != "running":
            return scan
        time.sleep(0.1)
    raise AssertionError("the scan never finished")


@pytest.mark.netns
def test_running_and_cancelling_a_scan_from_the_browser_api(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: runtime.Home
) -> None:
    if not sandbox.availability()[0]:
        pytest.skip(sandbox.availability()[1])
    script = tmp_path / "standin.py"
    script.write_text(textwrap.dedent(STANDIN))
    python = "/usr/bin/python3"
    plan = adapters.Plan(argv=[python, "/tool/s.py"], mounts=(Mount(script, "/tool/s.py"),),
                         version_argv=[python, "/tool/s.py", "--version"])  # fmt: skip
    monkeypatch.setitem(adapters.TOOLS, "standin", adapters.Tool(
        "standin", "standin", "Stand-in", "Test.", "1.2.3", 30, "", lambda: plan))  # fmt: skip
    pid = _project(client)
    code = tmp_path / "code"
    code.mkdir()
    (code / "app.py").write_text("quick = 1\n")
    client.put(f"/api/projects/{pid}/source", json={"path": str(code)})

    started = client.post(f"/api/projects/{pid}/scans", json={"tool": "standin"})
    assert started.status_code == 202 and started.json()["status"] == "running"
    done = _wait(client, pid, started.json()["id"])
    assert (done["status"], done["findings_count"]) == ("success", 1)

    (code / "app.py").write_text("slow = 1\n")
    slow = client.post(f"/api/projects/{pid}/scans", json={"tool": "standin"}).json()
    again = client.post(f"/api/projects/{pid}/scans", json={"tool": "standin"})
    assert again.status_code == 422 and "already running" in again.json()["error"]
    assert client.delete(f"/api/projects/{pid}/scans/{slow['id']}").status_code == 422
    time.sleep(0.5)
    assert client.post(f"/api/projects/{pid}/scans/{slow['id']}/cancel").status_code == 200
    cancelled = _wait(client, pid, slow["id"])
    assert cancelled["status"] == "cancelled" and not cancelled["conclusive"]
    assert (
        client.get(f"/api/projects/{pid}/checks").json()["summary"]["next_step"]["action"]
        == "rerun"
    )
    assert not list((home.root / "run" / "scans").iterdir())


# --- the command line ---------------------------------------------------------------------------


def _run(home: Path, *args: str) -> int:
    return cli.main(["--home", str(home), *args])


def test_scan_commands_import_list_and_export(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "data"
    assert _run(home, "init", "--sample") == 0
    assert _run(home, "scan", "tools") == 0
    assert "never installs scanners" in capsys.readouterr().out
    capsys.readouterr()
    assert _run(home, "projects") == 0
    name = capsys.readouterr().out.split()[0]  # the sample project's id
    assert _run(home, "scan", "list", name) == 0
    assert "No scans yet" in capsys.readouterr().out
    assert _run(home, "scan", "import", name, str(RECORDED / "trivy-vulnerabilities.sarif")) == 0
    assert "Finished: trivy: 12 findings" in capsys.readouterr().out
    assert _run(home, "scan", "import", name, str(RECORDED / "trivy-vulnerabilities.sarif")) == 0
    assert "already imported" in capsys.readouterr().out
    assert _run(home, "scan", "import", name, str(HOSTILE / "truncated.sarif")) == 2
    assert "was not imported" in capsys.readouterr().err
    assert _run(home, "scan", "import", name, str(tmp_path / "missing.sarif")) == 2
    capsys.readouterr()
    assert _run(home, "scan", "findings", name) == 0
    out = capsys.readouterr().out
    first = out.splitlines()[0].split()
    assert first[1] == "critical" and "Not decided" in out and "pyyaml 5.3" in out
    assert "Decide what to do about 12 findings" in out

    # Deciding from the command line follows the same rules as the page.
    short = first[0]
    assert len(short) == 8
    assert _run(home, "scan", "decide", name, short, "--as", "false_positive",
                "--why", "We never load untrusted YAML.") == 2  # fmt: skip
    assert "what you checked" in capsys.readouterr().err
    # fmt: off
    assert _run(home, "scan", "decide", name, short, "--as", "accepted_risk", "--owner", "Ana",
                "--why", "Upgrade planned for next release.", "--until", "2020-01-01") == 2
    # fmt: on
    assert "in the future" in capsys.readouterr().err
    assert (
        _run(home, "scan", "decide", name, "zz", "--as", "confirmed", "--why", "It is real.") == 2
    )
    assert "No finding starts with" in capsys.readouterr().err
    assert _run(home, "scan", "decide", name, short, "--as", "confirmed",
                "--why", "It is real and will be upgraded.") == 0  # fmt: skip
    assert "Confirmed, to fix" in capsys.readouterr().out
    assert _run(home, "scan", "reopen", name, short) == 0
    assert "Not decided" in capsys.readouterr().out
    target = tmp_path / "out.sarif"
    assert _run(home, "scan", "export", name, "--format", "sarif", "-o", str(target)) == 0
    assert _run(home, "scan", "export", name, "--format", "sarif", "-o", str(target)) == 2
    assert len(json.loads(target.read_text(encoding="utf-8"))["runs"][0]["results"]) == 12
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
    assert _run(home, "scan", "folder", name, tmp_path.anchor) == 2, "the whole disk"
    assert _run(home, "scan", "folder", name) == 0
    assert "No source folder is set" in capsys.readouterr().out.splitlines()[-1]
    assert _run(home, "scan", "run", name, "--check", "gitleaks") == 2, "no folder chosen yet"
