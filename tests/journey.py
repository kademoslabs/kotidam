"""Drive a real Kotidam server through the first-use journey and report what happened.

Run as ``python -m tests.journey <data-folder>``. It starts ``kotidam start`` as
a separate process, signs in with the one-time link, creates a project, exports
it, and stops the server with ``kotidam stop``. The last line printed is a JSON
report. The same script runs inside an empty network namespace to show that
nothing needs the internet.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PROFILE = {"browser_ui": "yes", "http_api": "yes", "sign_in": "passwords", "ai": "uses_ai"}


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _call(
    port: int, method: str, path: str, body: object = None, token: str = ""
) -> tuple[int, Any]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Origin": f"http://127.0.0.1:{port}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    connection.request(method, path, body=payload, headers=headers)
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    try:
        return response.status, json.loads(raw)
    except ValueError:
        return response.status, raw.decode("utf-8", "replace")


def _outside_reachable() -> bool:
    try:
        socket.create_connection(("192.0.2.1", 80), timeout=1).close()  # TEST-NET, never routed
    except OSError:
        return False
    return True


def run(home: Path) -> dict[str, Any]:
    port = _free_port()
    base = [sys.executable, "-m", "kotidam", "--home", str(home)]
    server = subprocess.Popen(  # noqa: S603
        [*base, "start", "--port", str(port), "--no-browser"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
    )  # fmt: skip
    report: dict[str, Any] = {}
    try:
        code = ""
        assert server.stdout is not None
        for line in server.stdout:
            match = re.search(rf"http://127\.0\.0\.1:{port}/#code=([\w-]+)", line)
            if match:
                code = match.group(1)
            if "Ctrl+C" in line:
                break
        for _ in range(100):
            try:
                if _call(port, "GET", "/api/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        report["page"] = _call(port, "GET", "/")[0]
        report["without_session"] = _call(port, "GET", "/api/projects")[0]
        # A client that claims to be behind an HTTPS proxy is not believed: nothing sits in
        # front of Kotidam, so the redirect it sends back must still say plain http.
        probe = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        probe.request("GET", "/ui/app.js/", headers={"X-Forwarded-Proto": "https"})
        redirect = probe.getresponse()
        redirect.read()
        probe.close()
        report["forwarded_header_ignored"] = not (redirect.getheader("location") or "").startswith(
            "https"
        )
        status, session = _call(port, "POST", "/api/session", {"code": code})
        report["sign_in"] = status
        token = session["token"]
        report["code_reused"] = _call(port, "POST", "/api/session", {"code": code})[0]
        status, project = _call(
            port, "POST", "/api/projects", {"name": "Journey", "profile": PROFILE}, token
        )
        report["create"] = status
        pid = project["id"]
        _, listed = _call(port, "GET", f"/api/projects/{pid}/requirements", token=token)
        report["requirements"] = len(listed)
        _, asked = _call(
            port, "POST", f"/api/projects/{pid}/ask", {"question": "password length"}, token
        )
        report["ask_mode"] = asked["mode"]
        report["ask_results"] = len(asked["results"]) > 0
        _, markdown = _call(port, "GET", f"/api/projects/{pid}/export?format=markdown", token=token)
        report["export_has_citations"] = "`v5.0.0-" in markdown
        # Design and threats: draw, decide, change the design, see the decision re-opened.
        base_path = f"/api/projects/{pid}"
        status, drawn = _call(
            port, "POST", f"{base_path}/designs", {"name": "Main", "template": "ai-service"}, token
        )
        report["design_create"] = status
        did = drawn["id"]
        _, listed_threats = _call(port, "GET", f"{base_path}/designs/{did}/threats", token=token)
        report["threats"] = len(listed_threats)
        threat = next(t for t in listed_threats if t["key"] == "TR-AI-INJECTION:f-prompt")
        decision = {"disposition": "mitigate", "rationale": "Inputs are screened first.",
                    "owner": "Team", "likelihood": "medium", "impact": "high"}  # fmt: skip
        report["decide"] = _call(
            port, "PUT", f"{base_path}/threats/{threat['id']}/review", decision, token
        )[0]
        report["link"] = _call(
            port, "POST", f"{base_path}/threats/{threat['id']}/requirements",
            {"requirement": "aisvs:1.01:C2.1.3"}, token,
        )[0]  # fmt: skip
        graph = drawn["graph"]
        next(f for f in graph["flows"] if f["id"] == "f-prompt")["authenticated"] = "no"
        _, saved = _call(port, "PUT", f"{base_path}/designs/{did}", {"graph": graph}, token)
        report["decisions_reopened"] = saved["changes"]["reviews_made_stale"]
        report["snapshot"] = _call(
            port, "POST", f"{base_path}/designs/{did}/snapshots", {"note": ""}, token
        )[0]
        _, summary = _call(
            port, "GET", f"{base_path}/designs/{did}/export?format=markdown", token=token
        )
        report["design_export_has_citation"] = "`v1.01-C2.1.3`" in summary
        _, ai_ideas = _call(port, "POST", f"{base_path}/designs/{did}/ai-review", {}, token)
        report["ai_ideas"] = len(ai_ideas["added"])
        _, meta = _call(port, "GET", "/api/meta", token=token)
        report["ai_enabled"] = meta["ai"]["enabled"]
        report["packs"] = [pack["id"] for pack in meta["packs"]]
        # Lessons, the quiz and the guided path: all from files shipped with the program.
        _, lesson_list = _call(port, "GET", "/api/lessons", token=token)
        report["lessons"] = len(lesson_list)
        _, marked = _call(
            port, "POST", "/api/lessons/secrets/answers", {"answers": [1, 2, 1]}, token
        )
        report["quiz_correct"] = marked["correct"]
        _, path = _call(port, "GET", f"{base_path}/pathway", token=token)
        report["path_stages"] = path["total"]
        _, suggested = _call(port, "GET", f"{base_path}/lessons", token=token)
        report["lesson_suggested"] = bool(suggested)
        # Review: the release gate and the assurance record, with its checksum.
        _, gate_result = _call(port, "GET", f"{base_path}/gate", token=token)
        report["gate"] = gate_result["outcome"]
        _, record = _call(port, "GET", f"{base_path}/assurance?format=json", token=token)
        report["record_gate"] = record["content"]["gate"]["outcome"]
        report["record_has_checksum"] = len(record["integrity"]["digest"]) == 64

        opened = subprocess.run([*base, "open", "--no-browser"],  # noqa: S603
                                capture_output=True, text=True, encoding="utf-8",
                                errors="replace", check=False)  # fmt: skip
        again = re.search(r"#code=([\w-]+)", opened.stdout)
        report["second_link"] = bool(again) and again.group(1) != code if again else False
        report["outside_reachable"] = _outside_reachable()
        stopped = subprocess.run(  # noqa: S603
            [*base, "stop"], capture_output=True, text=True, encoding="utf-8", check=False
        )
        report["stop"] = stopped.returncode
        # The server cleans up and then ends through the stop signal it was sent. On Windows
        # there is no such signal: the process is ended at once and reports the number 15.
        ended = (0, -15, 15) if sys.platform == "win32" else (0, -15)
        report["server_stopped"] = server.wait(timeout=15) in ended
        report["run_files_left"] = sorted(p.name for p in (home / "run").iterdir())
    finally:
        if server.poll() is None:
            server.kill()
        report["server_stderr"] = (server.stderr.read() if server.stderr else "")[-500:]
    return report


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]))))
