"""The ``kotidam`` command.

``kotidam start`` is the only command a new user needs: it prepares the data
folder on first use, starts the local server and opens the browser.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import shutil
import signal
import socket
import sqlite3
import sys
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import kotidam
from kotidam import paths, runtime
from kotidam.core import (
    assurance,
    audit,
    design,
    design_exchange,
    exchange,
    findings,
    gate,
    guidance,
    lessons,
    pathway,
    projects,
    sample,
    settings,
    sources,
    triage,
)
from kotidam.core.catalogue_store import CatalogueConflict
from kotidam.core.scan_formats import MAX_SCAN_BYTES, ScanRejected
from kotidam.runner import adapters, broker, sandbox
from kotidam.standards import ManifestError
from kotidam.storage import MigrationError, backup_database, restore_database
from kotidam.web import security


class CliError(Exception):
    """A problem to show the user as one plain sentence."""


def _say(text: str = "") -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _home(args: argparse.Namespace) -> Path | None:
    return Path(args.home).expanduser() if args.home else None


def _prepared(args: argparse.Namespace) -> tuple[runtime.Home, sqlite3.Connection]:
    home, connection, notes = runtime.prepare(_home(args))
    for note in notes:
        _say(note)
    return home, connection


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if os.name == "posix":
            # Lets a port be reused straight after a restart. On Windows the same option
            # would let us "bind" a port another program is using, so it is left off there.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        elif hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            probe.bind((security.DEFAULT_HOST, port))
        except OSError:
            return False
    return True


def _find_project(connection: sqlite3.Connection, wanted: str) -> str:
    """Resolve a project by id, or by name when exactly one project has that name."""
    matches = [
        p["id"]
        for p in projects.list_projects(connection)
        if p["id"] == wanted or p["name"].casefold() == wanted.casefold()
    ]
    if len(matches) != 1:
        raise CliError(
            f"No single project matches '{wanted}'. Run 'kotidam projects' to see names and ids."
        )
    return str(matches[0])


def cmd_init(args: argparse.Namespace) -> int:
    home, connection = _prepared(args)
    if args.sample:
        project = sample.create_sample_project(connection)
        _say(f"Created the sample project '{project['name']}'")
    connection.close()
    _say(f"Kotidam is ready. Data folder: {home.root}")
    _say("Next: kotidam start")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    import uvicorn

    from kotidam.web.app import AppConfig, create_app

    host = security.require_loopback(args.host)
    home, connection = _prepared(args)
    connection.close()
    existing = runtime.running_server(home)
    if existing:
        raise CliError(
            f"Kotidam is already running on port {existing['port']}. "
            "Run 'kotidam open' for a new sign-in link, or 'kotidam stop' to stop it."
        )
    if not _port_is_free(args.port):
        raise CliError(
            f"Port {args.port} is in use by another program. "
            f"Try another: kotidam start --port {args.port + 1}"
        )
    runtime.clear_server(home)
    config = AppConfig(database=home.database, run_dir=home.run_dir, port=args.port)
    app = create_app(config)
    runtime.write_server(home, args.port, config.instance_id)
    url = runtime.sign_in_url(home, args.port)
    _say(f"Kotidam {kotidam.__version__} is running on this computer only.")
    _say()
    _say("Open this link in your browser (it works once, for the next 5 minutes):")
    _say(f"  {url}")
    _say()
    _say("Press Ctrl+C to stop.")
    if not args.no_browser:
        runtime.open_browser(home, url)
    try:
        uvicorn.run(
            app,
            host=host,
            port=args.port,
            access_log=False,
            server_header=False,
            # Nothing sits in front of Kotidam, so "forwarded" headers are never believed.
            proxy_headers=False,
            log_level="warning",
        )
    finally:
        runtime.clear_server(home)
    return 0


def cmd_open(args: argparse.Namespace) -> int:
    home = runtime.Home(_home(args) or paths.default_home())
    record = runtime.running_server(home)
    if record is None:
        raise CliError("Kotidam is not running. Start it with 'kotidam start'.")
    url = runtime.sign_in_url(home, record["port"])
    _say("Open this link in your browser (it works once, for the next 5 minutes):")
    _say(f"  {url}")
    if not args.no_browser:
        runtime.open_browser(home, url)
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    home = runtime.Home(_home(args) or paths.default_home())
    record = runtime.running_server(home)
    if record is None:
        runtime.clear_server(home)
        _say("Kotidam is not running.")
        return 0
    # The instance id was confirmed over HTTP, so this pid is our own server.
    # On Windows this ends the process at once rather than asking it to finish; the
    # database is built to survive that, and the leftover files are cleared below.
    os.kill(record["pid"], signal.SIGTERM)
    for _ in range(50):
        if runtime.health(record["port"], timeout=0.5) is None:
            break
        time.sleep(0.1)
    else:
        raise CliError(f"The server (process {record['pid']}) did not stop.")
    runtime.clear_server(home)
    _say("Kotidam has stopped. Everyone is signed out.")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    checks = runtime.diagnose(_home(args))
    for check in checks:
        _say(f"[{'ok' if check.ok else 'PROBLEM'}] {check.name}: {check.detail}")
        if not check.ok and check.fix:
            _say(f"         Fix: {check.fix}")
    home = runtime.Home(_home(args) or paths.default_home())
    if home.database.exists():
        with contextlib.suppress(sqlite3.Error):
            connection = sqlite3.connect(f"file:{home.database}?mode=ro", uri=True)
            connection.row_factory = sqlite3.Row
            try:
                from kotidam.web.app import adapter_from_settings

                status = adapter_from_settings(connection).status()
            finally:
                connection.close()
            state = "ok" if (status.ready or not status.enabled) else "PROBLEM"
            _say(f"[{state}] AI assistant: {status.detail}")
    _say()
    _say("This report was produced on your computer and sent nowhere.")
    return 0 if all(check.ok for check in checks) else 1


def cmd_projects(args: argparse.Namespace) -> int:
    _, connection = _prepared(args)
    listing = projects.list_projects(connection)
    connection.close()
    if not listing:
        _say("No projects yet. Run 'kotidam start' and create one in the browser.")
    for project in listing:
        counts = project["summary"]["applicability"]
        _say(
            f"{project['id']}  {project['name']}  (level {project['target_level']}; "
            f"{counts['applicable']} apply, {counts['unknown']} to decide)"
        )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    _, connection = _prepared(args)
    try:
        project_id = _find_project(connection, args.project)
        if args.format == "json":
            text = exchange.dumps(exchange.export_json(connection, project_id))
        else:
            text = exchange.export_markdown(connection, project_id)
    finally:
        connection.close()
    if args.output:
        target = Path(args.output).expanduser()
        if target.exists() and not args.force:
            raise CliError(f"{target} already exists. Add --force to replace it.")
        paths.write_private_file(target, text.encode("utf-8"))
        _say(f"Wrote {target}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    source = Path(args.file).expanduser()
    if not source.is_file():
        raise CliError(f"{source} is not a file.")
    if source.stat().st_size > exchange.MAX_IMPORT_BYTES:
        raise CliError("That file is too large to be a Kotidam export.")
    _, connection = _prepared(args)
    try:
        project = exchange.import_json(connection, source.read_bytes())
    finally:
        connection.close()
    _say(f"Imported '{project['name']}' as a new project ({project['id']}).")
    return 0


def _find_design(connection: sqlite3.Connection, project_id: str, wanted: str) -> str:
    """Resolve a design by id, or by name when exactly one design in the project has that name."""
    matches = [
        d["id"]
        for d in design.list_designs(connection, project_id)
        if d["id"] == wanted or d["name"].casefold() == wanted.casefold()
    ]
    if len(matches) != 1:
        raise CliError(
            f"No single design matches '{wanted}'. Run 'kotidam design list PROJECT' to see them."
        )
    return str(matches[0])


def cmd_design(args: argparse.Namespace) -> int:
    text = None
    if args.design_command == "import":
        source = Path(args.file).expanduser()
        if not source.is_file():
            raise CliError(f"{source} is not a file.")
        if source.stat().st_size > design.MAX_DESIGN_BYTES:
            raise CliError("That file is too large to be a Kotidam design.")
    _, connection = _prepared(args)
    try:
        project_id = _find_project(connection, args.project)
        if args.design_command == "list":
            listing = design.list_designs(connection, project_id)
            if not listing:
                _say("No designs yet. Run 'kotidam start' and draw one in the browser.")
            for item in listing:
                _say(
                    f"{item['id']}  {item['name']}  ({item['threats']} threats; "
                    f"{item['open_threats']} to review, {item['stale_threats']} need another look)"
                )
        elif args.design_command == "import":
            try:
                result = design_exchange.import_json(connection, project_id, source.read_bytes())
            except design.DesignInvalid as exc:
                raise CliError(f"That file was not imported: {exc}") from exc
            created = result["design"]
            _say(f"Imported '{created['name']}' as a new design ({created['id']}).")
            for note in result["not_imported"]:
                _say(note)
        else:
            design_id = _find_design(connection, project_id, args.design)
            if args.format == "json":
                text = exchange.dumps(
                    design_exchange.export_json(connection, project_id, design_id)
                )
            else:
                text = design_exchange.export_markdown(connection, project_id, design_id)
    finally:
        connection.close()
    if text is not None:
        if args.output:
            target = Path(args.output).expanduser()
            if target.exists() and not args.force:
                raise CliError(f"{target} already exists. Add --force to replace it.")
            paths.write_private_file(target, text.encode("utf-8"))
            _say(f"Wrote {target}")
        else:
            sys.stdout.write(text)
    return 0


def _scan_line(scan: dict[str, Any]) -> str:
    """One scan in a sentence, never dressing up an unfinished scan as a result."""
    title = adapters.TOOLS[scan["tool"]].title if scan["tool"] in adapters.TOOLS else scan["tool"]
    if scan["status"] in ("success", "partial"):
        parts, found = scan["components_count"], scan["findings_count"]
        counted = (
            f"{parts} part{'' if parts == 1 else 's'} listed"
            if parts
            else f"{found} finding{'' if found == 1 else 's'}"
        )
        stale = " (out of date: the code has changed since)" if scan["stale"] else ""
        line = f"{scan['status_word']}: {title}: {counted}{stale}"
    else:
        line = f"{scan['status_word']}: {title}: no result"
    return line + (f". {scan['detail']}" if scan["detail"] else "")


def _finding_line(item: dict[str, Any]) -> str:
    where = (
        f"{item['package']} {item['package_version']}"
        if item["kind"] == "dependency"
        else f"{item['path']}:{item['line'] or '?'}"
    )
    label = item["review"]["label"]
    return f"{item['id'][:8]}  {item['severity']:<9} {label:<20} {where}  {item['title']}"


def _finding_id(connection: sqlite3.Connection, project_id: str, text: str) -> str:
    """Accept the short id that ``kotidam scan findings`` prints, or a full one."""
    wanted = text.strip().lower()
    matches = [
        f["id"] for f in triage.list_findings(connection, project_id) if f["id"].startswith(wanted)
    ]
    if len(wanted) < 4 or not matches:
        raise CliError(f"No finding starts with '{text}'. See: kotidam scan findings PROJECT")
    if len(matches) > 1:
        raise CliError(f"More than one finding starts with '{text}'. Give more of the id.")
    return str(matches[0])


def cmd_scan(args: argparse.Namespace) -> int:
    action = args.scan_command
    if action == "tools":
        ready, reason = sandbox.availability()
        _say(reason)
        for tool in adapters.describe():
            state = "ready" if tool["ready"] and ready else "not available"
            _say(f"{tool['id']:<22} {state:<14} {tool['title']}")
            if not tool["ready"]:
                _say(f"{'':<22} {tool['problem']} {tool['install_hint']}".rstrip())
        _say("Kotidam never installs scanners or downloads their data.")
        return 0
    raw = b""
    if action == "import":
        source = Path(args.file).expanduser()
        if not source.is_file():
            raise CliError(f"{source} is not a file.")
        if source.stat().st_size > MAX_SCAN_BYTES:
            raise CliError("That file is larger than 20 MB.")
        raw = source.read_bytes()
    home, connection = _prepared(args)
    text = None
    code = 0
    try:
        project_id = _find_project(connection, args.project)
        if action == "folder":
            if args.forget:
                sources.clear_source(connection, project_id)
                _say("Forgot the source folder.")
            elif args.path:
                saved = sources.set_source(connection, project_id, args.path, home.root)
                _say(f"Scans of this project will read a private copy of {saved['path']}")
            else:
                _say(sources.get_source(connection, project_id) or "No source folder is set.")
        elif action == "run":
            wanted = args.check or [tool["id"] for tool in adapters.describe() if tool["ready"]]
            if not wanted:
                raise CliError("No scanner is available. See: kotidam scan tools")
            for tool_id in wanted:
                scan = broker.run_now(connection, home.root, project_id, tool_id)
                _say(_scan_line(scan))
                for caution in scan["cautions"]:
                    _say(f"  Note: {caution}")
                if scan["status"] != "success":
                    code = 1
            _say(triage.summary(connection, project_id)["next_step"]["text"])
        elif action == "import":
            try:
                scan = findings.import_scan(connection, project_id, raw)
            except ScanRejected as exc:
                raise CliError(f"That file was not imported: {exc}") from exc
            if scan["already_imported"]:
                _say("That exact file was already imported. Nothing was added.")
            else:
                _say(_scan_line(scan))
                for caution in scan["cautions"]:
                    _say(f"  Note: {caution}")
        elif action == "list":
            listing = findings.list_scans(connection, project_id)
            if not listing:
                _say("No scans yet. Try: kotidam scan run, or kotidam scan import")
            for scan in listing:
                _say(f"{scan['started_at'][:16]}  {_scan_line(scan)}")
        elif action == "findings":
            for item in triage.list_findings(connection, project_id):
                if item["state"] != "present":
                    continue
                _say(_finding_line(item))
                for reason in item["review"]["attention"]:
                    _say(f"{'':<9} Look again: {reason}")
            _say(triage.summary(connection, project_id)["next_step"]["text"])
        elif action == "decide":
            finding_id = _finding_id(connection, project_id, args.finding)
            same = _finding_id(connection, project_id, args.same_as) if args.same_as else None
            decided = triage.decide(
                connection, project_id, finding_id, args.state, args.why,
                evidence=args.checked, owner=args.owner, expires_on=args.until,
                duplicate_of=same, carry_decision=args.carry,
            )  # fmt: skip
            _say(_finding_line(decided))
        elif action == "reopen":
            finding_id = _finding_id(connection, project_id, args.finding)
            _say(_finding_line(triage.reopen(connection, project_id, finding_id)))
        else:
            data = (
                triage.export_sarif(connection, project_id)
                if args.format == "sarif"
                else triage.export_json(connection, project_id)
            )
            text = exchange.dumps(data)
    finally:
        connection.close()
    if text is not None:
        if args.output:
            target = Path(args.output).expanduser()
            if target.exists() and not args.force:
                raise CliError(f"{target} already exists. Add --force to replace it.")
            paths.write_private_file(target, text.encode("utf-8"))
            _say(f"Wrote {target}")
        else:
            sys.stdout.write(text)
    return code


def cmd_backup(args: argparse.Namespace) -> int:
    home, connection = _prepared(args)
    if args.file:
        target = Path(args.file).expanduser()
    else:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        target = home.backups / f"kotidam-{stamp}.sqlite3"
    try:
        backup_database(connection, target)
    finally:
        connection.close()
    _say(f"Backup written to {target}")
    _say("It contains all your projects. Keep it somewhere only you can read.")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    home = runtime.Home(_home(args) or paths.default_home())
    if runtime.running_server(home):
        raise CliError("Stop Kotidam first: kotidam stop")
    source = Path(args.file).expanduser()
    if not source.is_file():
        raise CliError(f"{source} is not a file.")
    for directory in (home.root, home.run_dir, home.backups):
        paths.ensure_private_dir(directory)
    previous = restore_database(source, home.database)
    # Written into the restored data, so its own history shows that it was put back.
    _, connection, _ = runtime.prepare(home.root)
    try:
        # A backup file must not be able to switch the AI assistant on or approve a model:
        # that is always done on this computer, by the person using it.
        had_ai = connection.execute("SELECT 1 FROM setting WHERE key LIKE 'ai.%'").fetchone()
        connection.execute("DELETE FROM setting WHERE key LIKE 'ai.%'")
        audit.record(connection, "data.restored", ai_switched_off=bool(had_ai))
    finally:
        connection.close()
    _say(f"Restored from {source}")
    if had_ai:
        _say("The AI assistant's settings were not restored. To use it: kotidam ai enable")
    if previous.exists():
        _say(f"The data that was replaced is kept at {previous}")
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    _, connection = _prepared(args)
    try:
        if args.pack_command == "list":
            for pack in guidance.list_packs(connection):
                _say(
                    f"{pack['id']} {pack['version']}  {pack['title']}  "
                    f"({pack['entries']} entries, {pack['licence']}, from {pack['source']})"
                )
        elif args.pack_command == "import":
            result = guidance.import_pack(connection, Path(args.file).expanduser())
            state = "installed" if result["changed"] else "already installed"
            _say(f"{result['id']} {result['version']} {state} ({result['entries']} entries).")
        else:
            removed = guidance.remove_pack(connection, args.id)
            _say(f"Removed {args.id} and its {removed} guidance entries.")
    finally:
        connection.close()
    return 0


def _indented(text: str) -> str:
    return "\n".join(f"    {line}" for line in text.rstrip().splitlines())


def _print_lesson(lesson: dict[str, Any], language: str | None) -> None:
    _say(f"{lesson['title']}  ({lesson['topic']}, about {lesson['minutes']} minutes)")
    _say("")
    _say(lesson["summary"])
    for section in lesson["sections"]:
        _say(f"\n{section['heading'].upper()}\n")
        _say(section["text"].rstrip())
    if lesson["scenario"]:
        _say(f"\nTHE SCENARIO\n\n{lesson['scenario']['text'].rstrip()}")
        if lesson["scenario"]["code"]:
            _say("")
            for number, line in enumerate(lesson["scenario"]["code"]["text"].splitlines(), 1):
                _say(f"  {number:>3}  {line}")
    for pattern in lesson["patterns"]:
        _say(f"\nPATTERN: {pattern['title']}\n{pattern['why']}")
        for example in pattern["examples"]:
            if language and example["language"] != language:
                continue
            _say(f"\n  {lessons.LANGUAGES[example['language']]}, avoid:")
            _say(_indented(example["avoid"]))
            _say(f"\n  {lessons.LANGUAGES[example['language']]}, prefer:")
            _say(_indented(example["prefer"]))
    _say("\nWHEN REVIEWING CODE, ASK\n")
    for question in lesson["review"]:
        _say(f"  - {question}")
    _say("\nWHAT THE STANDARDS SAY\n")
    for requirement in lesson["requirements"]:
        _say(f"  {_citation(requirement['id'])}  {requirement['text']}")
    _say(f"\n{len(lesson['questions'])} questions to check your understanding are in the "
         "browser: kotidam start, then Learn.")  # fmt: skip
    _say(f"{lesson['source']} Licence {lesson['licence']}. General teaching material; "
         "the examples are invented.")  # fmt: skip


def _citation(requirement_id: str) -> str:
    from kotidam.standards import parse_requirement_id

    return parse_requirement_id(requirement_id).citation()


def cmd_learn(args: argparse.Namespace) -> int:
    _, connection = _prepared(args)
    try:
        if args.learn_command == "show":
            try:
                lesson = lessons.get_lesson(connection, args.lesson)
            except lessons.NoSuchLesson:
                raise CliError(
                    f"There is no lesson called '{args.lesson}'. Run 'kotidam learn list'."
                ) from None
            _print_lesson(lesson, args.language)
        elif args.learn_command == "for":
            project_id = _find_project(connection, args.project)
            suggested = lessons.recommend(connection, project_id)
            if not suggested:
                _say("Nothing in this project points to a particular lesson yet. "
                     "Run 'kotidam learn list' to see them all.")  # fmt: skip
            for item in suggested:
                _say(f"{item['id']}  {item['title']}")
                for reason in item["reasons"]:
                    _say(f"    {reason}")
        else:
            for item in lessons.list_lessons(connection):
                done = (f"  [quiz: {item['result']['correct']} of {item['result']['total']}]"
                        if item["result"] else "")  # fmt: skip
                _say(f"{item['id']:<28}{item['title']}  ({item['minutes']} min){done}")
            _say("\nRead one with: kotidam learn show <id>")
    finally:
        connection.close()
    return 0


def cmd_next(args: argparse.Namespace) -> int:
    _, connection = _prepared(args)
    try:
        path = pathway.pathway(connection, _find_project(connection, args.project))
    finally:
        connection.close()
    marks = {"done": "done ", "todo": "to do", "attention": "LOOK "}
    for number, stage in enumerate(path["stages"], 1):
        pointer = ">" if stage["current"] else " "
        _say(f"{pointer} {number}. [{marks[stage['state']]}] {stage['title']}: {stage['detail']}")
    _say(f"\nNext: {path['next']['action']}. {path['next']['detail']}")
    return 0


POLICY_TEMPLATE = """\
# Kotidam release policy. Every setting is optional; these are the defaults.
# Check a project:   kotidam gate "My project" --policy kotidam-policy.yaml
# Exit codes:        0 passes, 1 blocked, 3 cannot say yet, 2 could not run
format: kotidam-policy
schema_version: 1

findings:
  # Findings rated this or worse block a release until they have a settled decision.
  # One of: critical, high, medium, low, none. Unknown severity counts as serious.
  block_severity: high
  # A risk accepted by a named person until a date does not block. It is still listed.
  allow_accepted_risk: true

requirements:
  # Requirements that must be recorded as met, with evidence. Write identifiers in full.
  required: []
  #  - asvs:5.0.0:V6.2.1
  block_not_met: true
  # Set to true to wait until every applicable requirement has been assessed.
  require_all_assessed: false

threats:
  require_design: false

scans:
  # With no scan at all, the gate says "cannot say yet". It never says "pass".
  require: true
  max_age_days: 30
  # Results imported from a file count, and are pointed out. Kotidam cannot tell which code
  # they looked at. Set to false to accept only scans Kotidam ran itself (Linux).
  accept_imported: true

record:
  # When checking an exported record: how old it may be.
  max_age_days: 30

# A check may be excepted for a while. Each needs a reason, an owner and an end date
# at most a year away. After that date the check counts again.
exceptions: []
#  - check: scans.current
#    reason: The scanner licence is being renewed this week.
#    owner: Ana
#    expires: 2027-01-31
"""


def _policy(args: argparse.Namespace) -> gate.Policy:
    if not args.policy:
        return gate.default_policy()
    return gate.load_policy(Path(args.policy).expanduser())


def _read_record(name: str) -> bytes:
    source = Path(name).expanduser()
    if not source.is_file():
        raise CliError(f"{source} is not a file.")
    if source.stat().st_size > assurance.MAX_RECORD_BYTES:
        raise CliError("That file is too large to be a Kotidam assurance record.")
    return source.read_bytes()


def _print_gate(result: dict[str, Any]) -> None:
    marks = {"pass": "ok  ", "fail": "FAIL", "incomplete": "??  ", "excepted": "exc ",
             "skipped": "-   "}  # fmt: skip
    for check in result["checks"]:
        if check["outcome"] == "skipped":
            continue
        _say(f"[{marks[check['outcome']]}] {check['title']}")
        if check["outcome"] != "pass" or check["items"]:
            _say(f"       {check['detail']}")
        for item in check["items"][:10]:
            _say(f"         - {item}")
        if len(check["items"]) > 10:
            _say(f"         ... and {len(check['items']) - 10} more")
        if "exception" in check:
            e = check["exception"]
            _say(f"       Excepted until {e['expires']} by {e['owner']}: {e['reason']}")
    _say(f"\n{result['outcome_word']}. {result['summary']}")
    _say(result["notice"])


def cmd_gate(args: argparse.Namespace) -> int:
    if args.print_policy:
        if args.project or args.record or args.policy:
            # Otherwise a pipeline line with this flag left in would "pass" having checked nothing.
            raise CliError(
                "--print-policy prints a starting policy and checks nothing. Use it alone."
            )
        sys.stdout.write(POLICY_TEMPLATE)
        return 0
    policy = _policy(args)
    if args.record:
        if args.project:
            raise CliError("Give a project or --record, not both.")
        # Checking a record needs no data folder, so a build server can run this as it is.
        result = assurance.check(_read_record(args.record), policy)
    else:
        if not args.project:
            raise CliError("Name a project, or check an exported record with --record FILE.")
        _, connection = _prepared(args)
        try:
            result = gate.check_project(connection, _find_project(connection, args.project), policy)
        finally:
            connection.close()
    if args.json:
        import json

        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    else:
        _print_gate(result)
    return int(result["exit_code"])


def cmd_evidence(args: argparse.Namespace) -> int:
    if args.evidence_command == "verify":
        content = assurance.verify(_read_record(args.file))
        _say(f"The checksum matches. Project '{content['project']['name']}', written "
             f"{content['generated_at']} by Kotidam {content['kotidam_version']}.")  # fmt: skip
        _say("A checksum shows the file was not changed by accident. It is not a signature.")
        return 0
    policy = _policy(args)
    _, connection = _prepared(args)
    try:
        record = assurance.build(connection, _find_project(connection, args.project), policy)
    finally:
        connection.close()
    text = assurance.dumps(record) if args.format == "json" else assurance.markdown(record)
    if args.output:
        target = Path(args.output).expanduser()
        if target.exists() and not args.force:
            raise CliError(f"{target} already exists. Add --force to replace it.")
        paths.write_private_file(target, text.encode("utf-8"))
        _say(f"Wrote {target}")
        _say(f"Release gate: {record['content']['gate']['outcome_word']}.")
    else:
        sys.stdout.write(text)
    return 0


def _check_model(connection: sqlite3.Connection, adapter: Any, reuse: bool) -> dict[str, Any]:
    """Run the acceptance check on a model, or reuse what is on record for the same file.

    A failure on record stands: passing on a later try does not undo it.
    """
    from kotidam.ai import acceptance

    digest = adapter.status().digest
    before = acceptance.standing(connection, digest)
    if reuse and before is not None:
        if before["passed"]:
            _say(f"This exact model file passed Kotidam's check on {before['last_run'][:10]}.")
            return {"passed": True, "reasons": [], "cautions": []}
        return {
            "passed": False,
            "reasons": [f"this exact model file failed Kotidam's check on "
                        f"{before['last_failed'][:10]}"],
            "cautions": [],
        }  # fmt: skip
    _say(f"Checking the model with {len(acceptance.CASES)} test questions. "
         "This can take a few minutes.")  # fmt: skip
    try:
        result = acceptance.run(connection, adapter)
    except acceptance.CheckFailed as exc:
        raise CliError(str(exc)) from exc
    acceptance.record(connection, result)
    audit.record(
        connection, "ai.model_checked", where="cli", model=result["model"],
        model_digest=result["model_digest"], suite_version=result["suite_version"],
        passed=result["passed"], reasons=result["reasons"],
    )  # fmt: skip
    if result["passed"] and before is not None and not before["passed"]:
        return {
            "passed": False,
            "reasons": [
                f"it passed this time, but the same model file failed on "
                f"{before['last_failed'][:10]}. A model that fails some of the time is "
                "treated as failing"
            ],
            "cautions": result["cautions"],
        }
    return {"passed": result["passed"], "reasons": result["reasons"],
            "cautions": result["cautions"]}  # fmt: skip


FEEDBACK_URL = "https://github.com/kademoslabs/kotidam/issues/new/choose"


def _model_report(connection: sqlite3.Connection) -> str:
    """How the approved model did in the check: numbers only, nothing about any project."""
    import json
    import platform

    from kotidam.ai import acceptance

    model = settings.get(connection, settings.AI_MODEL)
    digest = settings.get(connection, settings.AI_MODEL_DIGEST)
    last = acceptance.latest(connection, digest) if digest else None
    standing = acceptance.standing(connection, digest) if digest else None
    if last is None or standing is None:
        raise CliError(
            "No model has been checked with this version of Kotidam yet. "
            "Run: kotidam ai enable --model NAME"
        )
    report = {
        "kotidam": kotidam.__version__,
        "check_version": acceptance.SUITE_VERSION,
        "system": platform.system(),
        "model": model,
        "model_digest": digest,
        "result": "passed" if standing["passed"] else "failed",
        "runs": standing["runs"],
        "failed_runs": standing["failures"],
        "last_run": {"date": last["at"][:10], "counts": last["summary"]["counts"],
                     "reasons": last["summary"]["reasons"]},
    }  # fmt: skip
    return (
        "This holds the model's name and file digest and the counts from the check. It holds "
        "nothing about your projects.\nTo help others choose a model, share it at "
        f"{FEEDBACK_URL} (choose 'Model report').\n\n" + json.dumps(report, indent=2)
    )


def cmd_feedback(args: argparse.Namespace) -> int:
    import platform

    _say("Kotidam sends nothing by itself, so we only hear what you choose to tell us.")
    _say(f"Feedback, problems and ideas: {FEEDBACK_URL}")
    _say("Security problems, privately: see SECURITY.md in the repository.")
    _say()
    _say("Safe to paste into a report:")
    _say(f"  Kotidam {kotidam.__version__}, Python {platform.python_version()}, "
         f"{platform.system()} {platform.machine()}")  # fmt: skip
    _say("Please leave out project names, source code, scan results and anything confidential.")
    return 0


def cmd_ai(args: argparse.Namespace) -> int:
    from kotidam.ai import usage
    from kotidam.ai.ollama import OllamaAdapter, valid_model_name
    from kotidam.web.app import adapter_from_settings, ai_state

    _, connection = _prepared(args)
    try:
        if args.ai_command == "enable":
            if not valid_model_name(args.model):
                raise CliError(
                    f"'{args.model}' is not a model that runs on this computer. "
                    "Cloud models are not supported."
                )
            candidate = OllamaAdapter(args.model, args.port)
            status = candidate.status()
            if not status.ready:
                raise CliError(status.detail)
            checked = _check_model(connection, candidate, reuse=True)
            for caution in checked["cautions"]:
                _say(f"Note: {caution}")
            if not checked["passed"]:
                _say("The model did not pass:")
                for reason in checked["reasons"]:
                    _say(f"  - {reason}")
                if not args.accept_failed_check:
                    raise CliError(
                        "The AI assistant was not switched on. Try another model, or, if you "
                        "accept a model that failed the check, repeat the command with "
                        "--accept-failed-check"
                    )
            was_on = settings.get(connection, settings.AI_ENABLED) == "true"
            model_before = settings.get(connection, settings.AI_MODEL) or ""
            settings.put(connection, settings.AI_MODEL, args.model)
            settings.put(connection, settings.AI_PORT, str(args.port))
            settings.put(connection, settings.AI_MODEL_DIGEST, status.digest)
            settings.put(connection, settings.AI_MODEL_CHECKED, str(checked["passed"]).lower())
            settings.put(connection, settings.AI_CHANGE_SEEN, "")
            settings.put(connection, settings.AI_ENABLED, "true")
            # Which model may speak, and when that changed, belongs in the audit trail.
            audit.record(
                connection, "ai.enabled", where="cli", model=args.model, port=args.port,
                model_digest=status.digest, was_on=was_on, model_before=model_before,
                check_passed=checked["passed"],
            )  # fmt: skip
            _say(f"The AI assistant is on, using the local model {args.model}.")
            if not checked["passed"]:
                _say("It is marked as having failed Kotidam's check wherever it is shown.")
            _say("It explains requirements. It never decides anything for you.")
        elif args.ai_command == "disable":
            was_on = settings.get(connection, settings.AI_ENABLED) == "true"
            settings.put(connection, settings.AI_ENABLED, "false")
            audit.record(connection, "ai.disabled", where="cli", was_on=was_on)
            _say("The AI assistant is off.")
        elif args.ai_command == "report":
            _say(_model_report(connection))
        elif args.ai_command == "check":
            adapter = adapter_from_settings(connection)
            status = adapter.status()
            if not status.ready:
                raise CliError(status.detail)
            checked = _check_model(connection, adapter, reuse=False)
            settings.put(connection, settings.AI_MODEL_CHECKED, str(checked["passed"]).lower())
            for caution in checked["cautions"]:
                _say(f"Note: {caution}")
            if checked["passed"]:
                _say(f"The model {status.model} passed.")
            else:
                _say(f"The model {status.model} did not pass:")
                for reason in checked["reasons"]:
                    _say(f"  - {reason}")
                _say("It stays switched on. To switch it off: kotidam ai disable")
                return 1
        else:
            state = ai_state(connection, adapter_from_settings(connection))
            _say(state["detail"])
            if state["enabled"]:
                _say(f"Approved model file: {state['digest'] or 'none'}")
                _say(usage.sentence(state["usage"]))
                if state["usage"]["warning"]:
                    _say(state["usage"]["warning"])
    finally:
        connection.close()
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    home = runtime.Home(_home(args) or paths.default_home())
    if not home.root.exists():
        _say("There is no Kotidam data to delete.")
        return 0
    if runtime.running_server(home):
        raise CliError("Stop Kotidam first: kotidam stop")
    if not home.database.exists():
        raise CliError(f"{home.root} does not look like a Kotidam data folder; nothing deleted.")
    if not args.yes:
        _say(f"This deletes every project, backup and setting in {home.root}.")
        if input("Type 'delete' to continue: ").strip() != "delete":
            _say("Nothing was deleted.")
            return 1
    # Only what Kotidam itself puts there is deleted, never a whole folder on trust.
    for entry in sorted(home.root.iterdir()):
        if entry.name.startswith(home.database.name) and not entry.is_dir():
            entry.unlink()
        elif entry in (home.run_dir, home.backups):
            if entry.is_symlink():
                entry.unlink()
            else:
                shutil.rmtree(entry)
    left = [] if home.root.is_symlink() else sorted(e.name for e in home.root.iterdir())
    if not left and not home.root.is_symlink():
        home.root.rmdir()
        _say(f"Deleted {home.root}.")
    else:
        _say(f"Deleted Kotidam's data in {home.root}.")
        if left:
            _say(f"The folder also holds files that are not Kotidam's ({', '.join(left[:5])}"
                 f"{', ...' if len(left) > 5 else ''}). They were left alone.")  # fmt: skip
    _say(
        "To remove the program itself, use the tool that installed it, "
        "for example 'pip uninstall kotidam', or delete the unpacked package folder."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kotidam",
        description="A private, local-first application security workspace.",
        epilog="New here? Just run: kotidam start",
    )
    parser.add_argument("--version", action="version", version=f"kotidam {kotidam.__version__}")
    parser.add_argument("--home", help="data folder to use (default: your private app-data folder)")
    commands = parser.add_subparsers(dest="command", metavar="command")

    def add(
        name: str, handler: Callable[[argparse.Namespace], int], text: str
    ) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.set_defaults(handler=handler)
        return sub

    start = add("start", cmd_start, "Start Kotidam and open it in your browser")
    start.add_argument("--port", type=int, default=security.DEFAULT_PORT)
    start.add_argument("--host", default=security.DEFAULT_HOST, help=argparse.SUPPRESS)
    start.add_argument("--no-browser", action="store_true", help="only print the sign-in link")
    opener = add("open", cmd_open, "Get a new sign-in link for the running server")
    opener.add_argument("--no-browser", action="store_true", help="only print the sign-in link")
    add("stop", cmd_stop, "Stop the running server")
    add("doctor", cmd_doctor, "Check that everything is set up correctly")
    add("feedback", cmd_feedback, "Say where to send feedback, and what is safe to include")
    init = add("init", cmd_init, "Prepare the data folder without starting the server")
    init.add_argument("--sample", action="store_true", help="also create the sample project")
    add("projects", cmd_projects, "List your projects")
    export = add("export", cmd_export, "Export a project's requirements record")
    export.add_argument("project", help="project name or id")
    export.add_argument("--format", choices=["markdown", "json"], default="markdown")
    export.add_argument("--output", "-o", help="file to write (default: print)")
    export.add_argument("--force", action="store_true", help="replace an existing file")
    importer = add("import", cmd_import, "Create a project from an exported JSON file")
    importer.add_argument("file")
    designs = add("design", cmd_design, "List, export or import a project's designs")
    design_commands = designs.add_subparsers(dest="design_command", required=True)
    design_list = design_commands.add_parser("list", help="show a project's designs")
    design_list.add_argument("project", help="project name or id")
    design_export = design_commands.add_parser("export", help="write a design and its threats")
    design_export.add_argument("project", help="project name or id")
    design_export.add_argument("design", help="design name or id")
    design_export.add_argument("--format", choices=["markdown", "json"], default="markdown")
    design_export.add_argument("--output", "-o", help="file to write (default: print)")
    design_export.add_argument("--force", action="store_true", help="replace an existing file")
    design_import = design_commands.add_parser("import", help="add a design from a JSON file")
    design_import.add_argument("project", help="project name or id")
    design_import.add_argument("file")
    scans = add("scan", cmd_scan, "Run security scanners on your code, or import their results")
    scan_commands = scans.add_subparsers(dest="scan_command", required=True)
    scan_commands.add_parser("tools", help="show which scanners can be used on this computer")
    scan_folder = scan_commands.add_parser("folder", help="show or set where a project's code is")
    scan_folder.add_argument("project", help="project name or id")
    scan_folder.add_argument("path", nargs="?", help="full path of the folder to scan")
    scan_folder.add_argument("--forget", action="store_true", help="remove the saved folder")
    scan_run = scan_commands.add_parser(
        "run", help="scan the project's folder (exit code 1 if any scan did not finish)"
    )
    scan_run.add_argument("project", help="project name or id")
    scan_run.add_argument(
        "--check", action="append", choices=sorted(adapters.TOOLS),
        help="run only this check (repeatable; default: every available one)",
    )  # fmt: skip
    scan_import = scan_commands.add_parser("import", help="add a SARIF or CycloneDX JSON file")
    scan_import.add_argument("project", help="project name or id")
    scan_import.add_argument("file")
    for name, text in (("list", "show a project's scans"), ("findings", "show what was found")):
        scan_commands.add_parser(name, help=text).add_argument("project", help="project name or id")
    scan_decide = scan_commands.add_parser("decide", help="record your decision about a finding")
    scan_decide.add_argument("project", help="project name or id")
    scan_decide.add_argument("finding", help="the id shown by: kotidam scan findings")
    scan_decide.add_argument("--as", dest="state", required=True, choices=sorted(triage.STATES))
    scan_decide.add_argument("--why", required=True, help="your reason, in a sentence")
    scan_decide.add_argument("--checked", default="", help="what you checked (false alarm or fix)")
    scan_decide.add_argument("--owner", default="", help="who accepts the risk")
    scan_decide.add_argument("--until", help="YYYY-MM-DD, when an accepted risk ends")
    scan_decide.add_argument("--same-as", help="for a duplicate: the id of the other finding")
    scan_decide.add_argument(
        "--carry", action="store_true", help="copy this finding's decision to the other one"
    )
    scan_reopen = scan_commands.add_parser("reopen", help="withdraw a decision about a finding")
    scan_reopen.add_argument("project", help="project name or id")
    scan_reopen.add_argument("finding", help="the id shown by: kotidam scan findings")
    scan_export = scan_commands.add_parser("export", help="write scans and findings to a file")
    scan_export.add_argument("project", help="project name or id")
    scan_export.add_argument("--format", choices=["json", "sarif"], default="json")
    scan_export.add_argument("--output", "-o", help="file to write (default: print)")
    scan_export.add_argument("--force", action="store_true", help="replace an existing file")
    backup = add("backup", cmd_backup, "Save a copy of all your data")
    backup.add_argument("file", nargs="?", help="where to write it (default: the backups folder)")
    restore = add("restore", cmd_restore, "Replace your data with a backup")
    restore.add_argument("file")
    pack = add("pack", cmd_pack, "Manage plain-language guidance packs")
    pack_commands = pack.add_subparsers(dest="pack_command", required=True)
    pack_commands.add_parser("list", help="show installed packs")
    pack_import = pack_commands.add_parser("import", help="install a pack from a local file")
    pack_import.add_argument("file")
    pack_remove = pack_commands.add_parser("remove", help="remove a pack and its guidance")
    pack_remove.add_argument("id")
    learn = add("learn", cmd_learn, "Read short security lessons, offline")
    learn_commands = learn.add_subparsers(dest="learn_command")
    learn_commands.add_parser("list", help="show every lesson and exercise")
    learn_show = learn_commands.add_parser("show", help="print one lesson")
    learn_show.add_argument("lesson", help="an id shown by: kotidam learn list")
    learn_show.add_argument("--language", choices=sorted(lessons.LANGUAGES),
                            help="show code examples in this language only")  # fmt: skip
    learn_for = learn_commands.add_parser("for", help="lessons that fit what a project has open")
    learn_for.add_argument("project", help="project name or id")
    following = add("next", cmd_next, "Show where a project stands and what to do next")
    following.add_argument("project", help="project name or id")
    gate_parser = add("gate", cmd_gate, "Check a project against a release policy")
    gate_parser.add_argument("project", nargs="?", help="project name or id")
    gate_parser.add_argument("--record", help="check an exported assurance record instead")
    gate_parser.add_argument("--policy", help="policy file (default: the built-in policy)")
    gate_parser.add_argument("--json", action="store_true", help="print the result as JSON")
    gate_parser.add_argument("--print-policy", action="store_true",
                             help="print a policy file to start from")  # fmt: skip
    evidence_parser = add("evidence", cmd_evidence, "Write or check a project's assurance record")
    evidence_commands = evidence_parser.add_subparsers(dest="evidence_command", required=True)
    evidence_export = evidence_commands.add_parser("export", help="write the assurance record")
    evidence_export.add_argument("project", help="project name or id")
    evidence_export.add_argument("--format", choices=["json", "markdown"], default="json")
    evidence_export.add_argument("--policy", help="policy file (default: the built-in policy)")
    evidence_export.add_argument("--output", "-o", help="file to write (default: print)")
    evidence_export.add_argument("--force", action="store_true", help="replace an existing file")
    evidence_verify = evidence_commands.add_parser("verify", help="check a record's checksum")
    evidence_verify.add_argument("file")
    ai = add("ai", cmd_ai, "Switch the optional local AI assistant on or off")
    ai_commands = ai.add_subparsers(dest="ai_command", required=True)
    ai_commands.add_parser("status", help="show whether the assistant can be used")
    ai_enable = ai_commands.add_parser("enable", help="use a model already installed in Ollama")
    ai_enable.add_argument("--model", required=True, help="a name shown by 'ollama list'")
    ai_enable.add_argument("--port", type=int, default=settings.DEFAULT_AI_PORT)
    ai_enable.add_argument(
        "--accept-failed-check",
        action="store_true",
        help="switch on a model even though it failed Kotidam's check (this is recorded)",
    )
    ai_commands.add_parser("check", help="test the model in use again")
    ai_commands.add_parser(
        "report", help="print how your model did in the check, in a form that is safe to share"
    )
    ai_commands.add_parser("disable", help="switch the assistant off")
    uninstall = add("uninstall", cmd_uninstall, "Delete all Kotidam data from this computer")
    uninstall.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    return parser


_EXPECTED = (
    CliError,
    security.NonLoopbackBind,
    paths.InsecurePermissions,
    MigrationError,
    ManifestError,
    CatalogueConflict,
    projects.NotFound,
    projects.Invalid,
    exchange.ImportRejected,
    guidance.PackError,
    lessons.LessonError,
    gate.PolicyError,
    assurance.RecordRejected,
    FileExistsError,
)


def _use_utf8_output() -> None:
    """Print in UTF-8 everywhere.

    When output is sent to a file or another program on Windows, Python would
    otherwise use an older encoding that cannot represent every character in
    the standards, and an export would stop halfway with an error.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(encoding="utf-8", errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line. Returns the process exit code."""
    _use_utf8_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "handler", None):
        parser.print_help()
        return 0
    real_stdout = sys.stdout
    sys.stdout = _UntilReaderLeaves(real_stdout)
    try:
        code = int(args.handler(args))
        sys.stdout.flush()
        return code
    except _EXPECTED as exc:
        sys.stderr.write(f"kotidam: {exc}\n")
        return 2
    except KeyboardInterrupt:
        return 130
    except (sqlite3.Error, OSError) as exc:
        # A locked, read-only or full disk, and the like: say it plainly, without a traceback.
        sys.stderr.write(f"kotidam: could not read or write its files: {exc}\n")
        return 2
    except Exception as exc:
        # Never exit with 1 by accident: for the release check, 1 means "blocked".
        if os.environ.get("KOTIDAM_DEBUG"):
            raise
        sys.stderr.write(
            f"kotidam: something went wrong that Kotidam did not expect ({type(exc).__name__}: "
            f"{exc}). Run again with KOTIDAM_DEBUG=1 for details, and please report it.\n"
        )
        return 2
    finally:
        sys.stdout = real_stdout


class _UntilReaderLeaves:
    """Standard output that goes quiet when whoever was reading it stops.

    "kotidam gate ... | head -1" closes the pipe early. The command still runs to its end and
    returns its real exit code, instead of stopping halfway with a code that means "passed".
    """

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._gone = False

    def _left(self) -> None:
        self._gone = True
        # Point the real descriptor somewhere harmless so the final flush at exit is quiet too.
        with contextlib.suppress(OSError, ValueError, AttributeError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), self._stream.fileno())

    def write(self, text: str) -> int:
        if not self._gone:
            try:
                return int(self._stream.write(text))
            except BrokenPipeError:
                self._left()
        return len(text)

    def flush(self) -> None:
        if not self._gone:
            try:
                self._stream.flush()
            except BrokenPipeError:
                self._left()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)
