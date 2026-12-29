"""A guided demonstration: one small application, from requirements to a release check.

Run it from a copy of the repository:

    uv run python scripts/demo.py

It makes a new, separate data folder, so it never touches your own Kotidam data, and it
connects to nothing. It works through the deliberately insecure Notes API in
``fixtures/demo-project`` and prints each step as it goes. When it finishes, it tells you how
to open the result in your browser.

By default the scanner results are read from files recorded earlier (``tests/data/scans``),
so the demonstration is the same on every computer. With ``--run-scanners`` (Linux only), the
scanners installed on this computer are run in Kotidam's sandbox instead, one problem is fixed
in the copied code, and the code is scanned again to confirm the fix.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from kotidam import cli, runtime
from kotidam.core import design, projects, threats, triage
from kotidam.core.design_templates import template_graph
from kotidam.core.profile import Profile

REPO = Path(__file__).resolve().parent.parent
DEMO_CODE = REPO / "fixtures" / "demo-project"
RECORDED = REPO / "tests" / "data" / "scans"
RECORDED_FILES = (
    "semgrep.sarif",
    "gitleaks.sarif",
    "trivy-vulnerabilities.sarif",
    "trivy-inventory.cdx.json",
)
NAME = "Demo: Notes API"

# What a person would answer in the questionnaire for this application.
ANSWERS = Profile(
    browser_ui="no",
    http_api="yes",
    sign_in="passwords",
    oauth="no",
    self_contained_tokens="no",
    file_handling="yes",
    graphql="no",
    websocket="no",
    webrtc="no",
    native_code="no",
    data_sensitivity="high",
    criticality="moderate",
    ai="uses_ai",
    ai_rag="no",
    ai_agents="no",
    ai_mcp="no",
    ai_training="no",
)

FIXED_QUERY = '    query, values = "SELECT id, title FROM notes WHERE title LIKE ?", (f"%{term}%",)'


def say(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def step(number: int, title: str, why: str) -> None:
    say()
    say("=" * 78)
    say(f"Step {number}. {title}")
    say("=" * 78)
    say(why)


def kotidam(home: Path, *arguments: str) -> int:
    """Run one Kotidam command exactly as a person would type it, and show it."""
    say()
    say("$ kotidam " + " ".join(f'"{a}"' if " " in a else a for a in arguments))
    sys.stdout.flush()
    code = cli.main(["--home", str(home), *arguments])
    sys.stdout.flush()
    say(f"(exit code {code})")
    return code


def decide(home: Path, finding: dict[str, Any] | None, state: str, why: str, *more: str) -> None:
    """Record a decision about a finding, if the scanners reported it."""
    if finding:
        kotidam(home, "scan", "decide", NAME, finding["id"][:8], "--as", state, "--why", why, *more)


def in_browser(text: str) -> None:
    say()
    say(f"[done in the browser in real use] {text}")


def find(found: list[dict[str, Any]], **wanted: str) -> dict[str, Any] | None:
    for finding in found:
        if all(wanted[key].lower() in str(finding.get(key) or "").lower() for key in wanted):
            return finding
    return None


def run(home: Path, work: Path, run_scanners: bool) -> int:
    if run_scanners and not sys.platform.startswith("linux"):
        say("Kotidam runs scanners itself on Linux only. Leave out --run-scanners here.")
        return 2

    # ------------------------------------------------------------------ 1. Plan
    step(
        1,
        "Plan: which security requirements apply?",
        "The Notes API lets people sign in with a password and keep private notes. It can\n"
        "export notes to a file and has a 'summarise my notes' feature that uses an AI model.\n"
        "We answer the questionnaire once, and Kotidam picks the requirements that apply.",
    )
    _, connection, _ = runtime.prepare(home)
    project = projects.create_project(
        connection,
        NAME,
        ANSWERS,
        description="A deliberately insecure sample service, used to demonstrate Kotidam.",
    )
    pid = str(project["id"])
    counts = projects.summary(connection, pid)["applicability"]
    in_browser("Start a new project and answer the questions.")
    say(
        f"Of {sum(counts.values())} requirements in OWASP ASVS and AISVS, "
        f"{counts['applicable']} apply to this application and "
        f"{counts['not_applicable']} do not."
    )
    say(f"Suggested level: {project['suggested_level']}. {project['level_rationale']}")
    kotidam(home, "next", NAME)

    # ---------------------------------------------------------------- 2. Design
    step(
        2,
        "Design: what could go wrong?",
        "We describe how the application fits together, starting from a ready-made drawing\n"
        "of a service that uses an AI model. Kotidam lists threats to think about. It only\n"
        "suggests; a person decides each one and has to give a reason.",
    )
    drawing = design.create_design(connection, pid, "Notes API", template_graph("ai-service"))
    suggested = threats.list_threats(connection, pid, drawing["id"])
    in_browser("Choose a starter drawing on the Design page and adjust it.")
    say(f"Kotidam suggested {len(suggested)} threats. The first five:")
    for threat in suggested[:5]:
        say(f"  - {threat['title']}")
    first, second = suggested[0], suggested[1]
    threats.review(
        connection, pid, first["id"], "mitigate",
        rationale="Calls to the outside service get a time limit and a fallback message.",
        owner="Ana", likelihood="medium", impact="medium",
    )  # fmt: skip
    threats.review(
        connection, pid, second["id"], "not_relevant",
        rationale="This part is not in the first release of the Notes API.",
    )  # fmt: skip
    in_browser("Decide two threats: one to be reduced (owner: Ana), one not relevant.")
    say(f'  - To reduce: "{first["title"]}"')
    say(f'  - Not relevant: "{second["title"]}"')
    say(f"The other {len(suggested) - 2} are left undecided on purpose, to show how that looks.")

    # ----------------------------------------------------------------- 3. Check
    step(
        3,
        "Check: what do the scanners say?",
        "Kotidam does not replace scanners. It runs them in a sandbox (Linux) or reads the\n"
        "results of scanners you already use (any system), and puts everything in one list.",
    )
    code = work / "notes-api-code"
    shutil.copytree(DEMO_CODE, code)
    # The sample's dependency list has an unusual name so that tools ignore it inside the
    # repository. In the copy it gets the usual name, as a real project would have.
    shutil.copy(code / "requirements.fixture.txt", code / "requirements.txt")
    kotidam(home, "scan", "folder", NAME, str(code))
    if run_scanners:
        kotidam(home, "scan", "tools")
        kotidam(home, "scan", "run", NAME)
    else:
        say()
        say("Reading results recorded earlier from Semgrep, Gitleaks and Trivy on this same code.")
        for name in RECORDED_FILES:
            kotidam(home, "scan", "import", NAME, str(RECORDED / name))
    kotidam(home, "scan", "findings", NAME)

    # ---------------------------------------------------------- 4. Release check
    step(
        4,
        "Review: could we release today?",
        "The release check compares the project with a policy. Exit code 0 means nothing\n"
        "blocks, 1 means blocked, 3 means it cannot say yet. A build pipeline can use that.",
    )
    before = kotidam(home, "gate", NAME)
    say()
    say("Blocked, as it should be: serious findings have no decision yet.")

    # ---------------------------------------------------------------- 5. Triage
    step(
        5,
        "Fix: decide what to do about each finding",
        "Every decision needs a reason. A false alarm needs a note of what was checked. An\n"
        "accepted risk needs a named person and an end date. Nothing is dismissed silently.",
    )
    found = triage.list_findings(connection, pid)
    until = (datetime.now(UTC).date() + timedelta(days=60)).isoformat()
    sql = find(found, cwe="CWE-89")
    shell = find(found, cwe="CWE-78")
    weak_hash = find(found, cwe="CWE-328")
    debug = find(found, cwe="CWE-489")
    decide(home, sql, "confirmed",
           "Text typed by a visitor reaches the database query unchanged.")  # fmt: skip
    decide(home, shell, "confirmed",
           "The export file name comes from the request and reaches a shell.")  # fmt: skip
    decide(home, weak_hash, "accepted_risk",
           "Replacing the password hash is planned with the sign-in rework.",
           "--owner", "Ana", "--until", until)  # fmt: skip
    decide(home, debug, "false_positive",
           "The setting in this file is overridden when the service is deployed.",
           "--checked", "Read the deployment settings with a colleague.")  # fmt: skip

    if run_scanners and sql:
        say()
        say("Now a real fix. The query in the copied code is changed to use a parameter,")
        say("and the code is scanned again. Kotidam only calls a fix confirmed when a later")
        say("scan of newer code stops reporting the problem.")
        source = code / "notes_api" / "app.py"
        text = source.read_text(encoding="utf-8")
        vulnerable = next(line for line in text.splitlines() if "FIXTURE:sql-injection" in line)
        source.write_text(text.replace(vulnerable, FIXED_QUERY), encoding="utf-8")
        kotidam(home, "scan", "run", NAME, "--check", "semgrep")
        decide(home, sql, "mitigated", "The query now uses a parameter.",
               "--checked", "Scanned again after the change to notes_api/app.py.")  # fmt: skip
    else:
        say()
        say("Saying 'fixed' is not enough for Kotidam: a fix counts as confirmed only when a")
        say("later scan of newer code stops reporting the problem. Run this demonstration with")
        say("--run-scanners on Linux to see one fix made and confirmed.")
    kotidam(home, "scan", "findings", NAME)

    # ---------------------------------------------------------------- 6. Record
    step(
        6,
        "Review again, and keep a record",
        "The check is run again, and the state of the project is written to one file with a\n"
        "checksum. The file can be checked later, on another computer, without the project.",
    )
    after = kotidam(home, "gate", NAME)
    record = work / "notes-api-record.json"
    kotidam(home, "evidence", "export", NAME, "--output", str(record))
    verified = kotidam(home, "evidence", "verify", str(record))
    from_record = kotidam(home, "gate", "--record", str(record))
    kotidam(home, "next", NAME)
    connection.close()

    say()
    say("=" * 78)
    say("What this showed")
    say("=" * 78)
    say(f"- The questionnaire cut the list to the {counts['applicable']} requirements that apply.")
    say(f"- A starter drawing produced {len(suggested)} threats to decide, each needing a reason.")
    say(f"- {len(found)} scanner findings from three tools ended up in one list.")
    say("- The release check blocked the release, said exactly why, and still blocks it:")
    say("  problems that are confirmed but not fixed do not go away by being acknowledged.")
    say("- The same answer comes from the exported record, so a pipeline can check it.")
    say()
    say("This is a check of what was recorded against fixed rules. It does not prove that")
    say("an application is secure, and Kotidam itself has not been independently reviewed.")
    say()
    say("Look at the result in your browser:")
    say(f'  kotidam --home "{home}" start')
    say(f"The demonstration's files are in {work}. Delete that folder when you are done.")

    expected = before == 1 and after == 1 and verified == 0 and from_record == after
    if not expected:
        say()
        say("The demonstration did not go as written. Please report this with the output above.")
    return 0 if expected else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--folder",
        help="an empty or new folder for the demonstration's files (default: a new temporary one)",
    )
    parser.add_argument(
        "--run-scanners",
        action="store_true",
        help="Linux only: run the installed scanners in the sandbox, fix one problem, scan again",
    )
    args = parser.parse_args(argv)
    if args.folder:
        work = Path(args.folder).expanduser().resolve()
        if work.exists() and any(work.iterdir()):
            say(f"{work} is not empty. Choose a new or empty folder.")
            return 2
        work.mkdir(parents=True, exist_ok=True)
    else:
        work = Path(tempfile.mkdtemp(prefix="kotidam-demo-"))
    return run(work / "kotidam-data", work, args.run_scanners)


if __name__ == "__main__":
    raise SystemExit(main())
