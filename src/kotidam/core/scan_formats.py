"""Read scanner result files: SARIF 2.1.0 and CycloneDX JSON.

A result file is untrusted. It may come from a tool that analysed hostile code,
or from anywhere. So the readers here are bounded (size, counts, text length),
never open a file or an address named inside the document, never keep code
snippets, and pass every message through secret redaction before it is stored.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from kotidam.ai.redaction import redact

MAX_SCAN_BYTES = 20 * 1024 * 1024
MAX_RUNS = 20
MAX_RESULTS = 20_000
MAX_COMPONENTS = 20_000
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")

# Control characters, and lone surrogates (which cannot be stored or sent as UTF-8).
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")
_CUT_END = re.compile(r"[\w+/=-]{1,200}\Z")
_CWE = re.compile(r"\bCWE-(\d{1,5})\b", re.I)
_ADVISORY = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[0-9a-z]{4}){3})$", re.I)
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]{1,20}):")
_KNOWN_TOOLS = {"gitleaks": "gitleaks", "semgrep oss": "semgrep", "semgrep": "semgrep",
                "trivy": "trivy"}  # fmt: skip
_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


class ScanRejected(Exception):
    """Raised when a file is not a result file Kotidam can safely read."""


@dataclass
class ParsedFinding:
    tool: str
    rule_id: str
    kind: str
    title: str
    message: str
    severity: str
    cwe: str = ""
    cve: str = ""
    path: str = ""
    line: int | None = None
    package: str = ""
    package_version: str = ""
    fixed_version: str = ""

    def fingerprint(self) -> str:
        """The same finding from a repeated scan or import gets the same fingerprint."""
        parts = [self.tool, self.rule_id, self.path, self.line, self.package, self.package_version]
        return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()


@dataclass
class ParsedComponent:
    name: str
    version: str = ""
    type: str = ""
    purl: str = ""
    licences: str = ""


@dataclass
class ParsedScan:
    format: str
    tool: str
    tool_version: str = ""
    findings: list[ParsedFinding] = field(default_factory=list)
    components: list[ParsedComponent] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tool_reported_problem: bool = False


def _text(value: object, limit: int) -> str:
    """Plain text of bounded length, with likely secrets and control characters removed."""
    if not isinstance(value, str):
        return ""
    piece = value[: limit * 4]
    if len(value) > len(piece):
        # Cut in the middle of something: drop the cut-off end, so that half a secret is not
        # left looking like an ordinary short word.
        piece = _CUT_END.sub("", piece)
    cleaned = redact(_CONTROL.sub(" ", piece))[0]
    cleaned = " ".join(cleaned.split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _plain(value: object, limit: int) -> str:
    """Short identifier-like text: bounded and without control characters, not redacted."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    return " ".join(_CONTROL.sub(" ", str(value)[:limit]).split())


def _get(value: object, *keys: str) -> Any:
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _load(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_SCAN_BYTES:
        raise ScanRejected("the file is too large (limit 20 MB)")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ScanRejected("the file is not readable JSON") from exc
    if not isinstance(document, dict):
        raise ScanRejected("the file is not a scan result")
    return document


def _path(uri: object, notes: dict[str, int]) -> str:
    """A location as display text. An address is never kept and never fetched."""
    text = _plain(uri, 400)
    if not text:
        return ""
    scheme = _SCHEME.match(text)
    if text.startswith("file://"):
        text = text[7:]
    elif scheme and len(scheme.group(1)) > 1:  # a single letter is a Windows drive
        notes["address"] = notes.get("address", 0) + 1
        return ""
    for prefix in ("/work/", "./"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    if ".." in text.replace("\\", "/").split("/"):
        notes["outside"] = notes.get("outside", 0) + 1
        return ""
    return text[:300]


def _severity(rule: dict[str, Any], result: dict[str, Any], tool: str) -> str:
    properties = _get(rule, "properties") or {}
    tags = properties.get("tags") if isinstance(properties, dict) else None
    for tag in tags if isinstance(tags, list) else []:
        if isinstance(tag, str) and tag.lower() in SEVERITIES[:4]:
            return tag.lower()
    score = properties.get("security-severity") if isinstance(properties, dict) else None
    try:
        number = float(score) if score is not None else None
    except (TypeError, ValueError):
        number = None
    if number is not None:
        return ("critical" if number >= 9 else "high" if number >= 7
                else "medium" if number >= 4 else "low" if number > 0 else "info")  # fmt: skip
    level = result.get("level") or _get(rule, "defaultConfiguration", "level")
    if isinstance(level, str) and level in _LEVELS:
        return _LEVELS[level]
    # A leaked secret is serious whatever the tool calls it; otherwise say we do not know.
    return "high" if tool == "gitleaks" else "unknown"


def _cwe(rule: dict[str, Any], result: dict[str, Any]) -> str:
    candidates: list[object] = []
    for holder in (rule, result):
        properties = _get(holder, "properties")
        if isinstance(properties, dict):
            candidates.append(properties.get("cwe"))
            tags = properties.get("tags")
            candidates.extend(tags if isinstance(tags, list) else [])
    for candidate in candidates:
        for item in candidate if isinstance(candidate, list) else [candidate]:
            found = _CWE.search(item) if isinstance(item, str) else None
            if found:
                return f"CWE-{found.group(1)}"
    return ""


def _field(message: str, label: str) -> str:
    found = re.search(rf"{label}:[ \t]*([^\n|]+)", message)
    return found.group(1).strip()[:80] if found else ""


def parse_sarif(
    raw: bytes, *, keep_suppressed: bool = False, document: dict[str, Any] | None = None
) -> ParsedScan:
    """Read a SARIF 2.1.0 file. Several runs must come from one tool.

    A result the tool marked as suppressed (by a comment in the code, say) is left out and
    counted, because whoever ran the tool chose that. For scans Kotidam runs itself,
    ``keep_suppressed`` reports them: the project being checked does not get to choose.
    """
    document = _load(raw) if document is None else document
    if document.get("version") != "2.1.0" or not isinstance(document.get("runs"), list):
        raise ScanRejected("not a SARIF 2.1.0 file")
    runs = document["runs"]
    if not runs or len(runs) > MAX_RUNS:
        raise ScanRejected("the SARIF file has no runs, or too many")
    parsed: ParsedScan | None = None
    counts: dict[str, int] = {}
    total = 0
    for run in runs:
        driver = _get(run, "tool", "driver")
        name = _plain(_get(driver, "name"), 80)
        if not name:
            raise ScanRejected("the SARIF file does not name the tool that produced it")
        tool = _KNOWN_TOOLS.get(name.lower()) or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        version = _plain(_get(driver, "semanticVersion") or _get(driver, "version"), 40)
        if parsed is None:
            parsed = ParsedScan(format="sarif-2.1.0", tool=tool or "unknown", tool_version=version)
        elif parsed.tool != tool:
            raise ScanRejected("the SARIF file mixes results from different tools")
        rules: dict[str, dict[str, Any]] = {}
        listed = _get(driver, "rules")
        for rule in listed if isinstance(listed, list) else []:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                rules[rule["id"]] = rule
        for invocation in (
            run.get("invocations") if isinstance(run.get("invocations"), list) else []
        ):
            notifications = _get(invocation, "toolExecutionNotifications")
            errors = [n for n in notifications if _get(n, "level") == "error"] if isinstance(
                notifications, list) else []  # fmt: skip
            if _get(invocation, "executionSuccessful") is False or errors:
                parsed.tool_reported_problem = True
        results = run.get("results")
        if not isinstance(results, list):
            raise ScanRejected("a SARIF run has no results list")
        total += len(results)
        if total > MAX_RESULTS:
            raise ScanRejected(f"the file has more than {MAX_RESULTS} results")
        for result in results:
            if not isinstance(result, dict):
                continue
            if result.get("kind") in ("pass", "notApplicable", "informational"):
                counts["passing"] = counts.get("passing", 0) + 1
                continue
            suppressed = isinstance(result.get("suppressions"), list) and result["suppressions"]
            if suppressed and not keep_suppressed:
                counts["suppressed"] = counts.get("suppressed", 0) + 1
                continue
            rule_id = _plain(result.get("ruleId") or _get(result, "rule", "id"), 200)
            if not rule_id:
                counts["no_rule"] = counts.get("no_rule", 0) + 1
                continue
            rule = rules.get(str(result.get("ruleId")), {})
            if (
                "." in rule_id and ".kotidam." in f".{rule_id}"
            ):  # drop the folder prefix a tool adds
                rule_id = "kotidam." + rule_id.split("kotidam.", 1)[1]
            locations = result.get("locations")
            physical = _get(locations[0], "physicalLocation") if isinstance(
                locations, list) and locations else None  # fmt: skip
            line = _get(physical, "region", "startLine")
            raw_message = _get(result, "message", "text")
            message = _text(raw_message, 600)
            if isinstance(run.get("externalPropertyFileReferences"), dict):
                counts["external"] = 1
            short = _text(_get(rule, "shortDescription", "text"), 160)
            if not short or short.startswith("Semgrep Finding:"):
                short = message[:160]
            cve = rule_id.upper() if _ADVISORY.match(rule_id) else ""
            is_dependency = (
                bool(cve) or _get(rule, "name") == "LanguageSpecificPackageVulnerability"
            )
            lines = raw_message.replace("\n", " | ") if isinstance(raw_message, str) else ""
            if is_dependency:  # the rule's description says what is wrong; the message is a table
                message = _text(_get(rule, "fullDescription", "text"), 600) or short or message
            parsed.findings.append(
                ParsedFinding(
                    tool=parsed.tool,
                    rule_id=rule_id,
                    kind="dependency" if is_dependency
                    else "secret" if parsed.tool == "gitleaks" else "code",
                    title=short or rule_id,
                    message=message,
                    severity=_severity(rule, result, parsed.tool),
                    cwe=_cwe(rule, result),
                    cve=cve,
                    path=_path(_get(physical, "artifactLocation", "uri"), counts),
                    line=line if isinstance(line, int) and 0 < line < 10_000_000 else None,
                    package=_field(lines, "Package") if is_dependency else "",
                    package_version=_field(lines, "Installed Version") if is_dependency else "",
                    fixed_version=_field(lines, "Fixed Version") if is_dependency else "",
                )
            )  # fmt: skip
    if parsed is None:  # unreachable: there is at least one run
        raise ScanRejected("the SARIF file has no runs")
    _notes(parsed, counts)
    return parsed


def _notes(parsed: ParsedScan, counts: dict[str, int]) -> None:
    texts = {
        "address": "{n} location(s) pointed at an address instead of a file. They were removed; "
                   "Kotidam never opens addresses found in a result file.",
        "outside": "{n} location(s) pointed outside the project folder and were removed.",
        "passing": "{n} result(s) marked as passing or informational were left out.",
        "suppressed": "{n} result(s) the tool marked as suppressed were left out.",
        "no_rule": "{n} result(s) without a rule identifier were left out.",
        "no_name": "{n} component(s) without a name were left out.",
        "external": "The file refers to further result files elsewhere. They were not fetched.",
    }  # fmt: skip
    parsed.notes += [texts[key].format(n=n) for key, n in sorted(counts.items()) if key in texts]


def parse_cyclonedx(raw: bytes, document: dict[str, Any] | None = None) -> ParsedScan:
    """Read a CycloneDX JSON inventory, and any vulnerabilities listed in it."""
    document = _load(raw) if document is None else document
    if document.get("bomFormat") != "CycloneDX":
        raise ScanRejected("not a CycloneDX JSON file")
    version = _plain(document.get("specVersion"), 10)
    if not re.fullmatch(r"1\.[0-9]", version):
        raise ScanRejected("unsupported CycloneDX version")
    tools = _get(document, "metadata", "tools")
    listed = tools.get("components") if isinstance(tools, dict) else tools
    first = listed[0] if isinstance(listed, list) and listed else {}
    tool = _plain(_get(first, "name"), 80).lower() or "unknown"
    parsed = ParsedScan(
        format=f"cyclonedx-{version}",
        tool=_KNOWN_TOOLS.get(tool, re.sub(r"[^a-z0-9]+", "-", tool).strip("-") or "unknown"),
        tool_version=_plain(_get(first, "version"), 40),
    )
    counts: dict[str, int] = {}
    components = document.get("components", [])
    if not isinstance(components, list) or len(components) > MAX_COMPONENTS:
        raise ScanRejected(f"the inventory has more than {MAX_COMPONENTS} components")
    by_ref: dict[str, ParsedComponent] = {}
    for item in components:
        name = _plain(_get(item, "name"), 200)
        if not name:
            counts["no_name"] = counts.get("no_name", 0) + 1
            continue
        if _get(item, "type") == "application" and not _get(item, "version"):
            continue  # a manifest file, not a third-party part
        licences = []
        for entry in item.get("licenses") if isinstance(item.get("licenses"), list) else []:
            licences.append(
                _plain(_get(entry, "license", "id") or _get(entry, "license", "name")
                       or _get(entry, "expression"), 60)
            )  # fmt: skip
        component = ParsedComponent(
            name=name,
            version=_plain(_get(item, "version"), 80),
            type=_plain(_get(item, "type"), 40),
            purl=_plain(_get(item, "purl"), 300),
            licences=", ".join(sorted({x for x in licences if x}))[:200],
        )
        parsed.components.append(component)
        if isinstance(_get(item, "bom-ref"), str):
            by_ref[item["bom-ref"]] = component
    vulnerabilities = document.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > MAX_RESULTS:
        raise ScanRejected(f"the file has more than {MAX_RESULTS} vulnerabilities")
    for item in vulnerabilities:
        identifier = _plain(_get(item, "id"), 80)
        if not identifier:
            counts["no_rule"] = counts.get("no_rule", 0) + 1
            continue
        ratings = _get(item, "ratings")
        severity = "unknown"
        for rating in ratings if isinstance(ratings, list) else []:
            word = _get(rating, "severity")
            if isinstance(word, str) and word.lower() in SEVERITIES[:5]:
                severity = word.lower()
                break
        affects = _get(item, "affects")
        refs = [_get(a, "ref") for a in affects] if isinstance(affects, list) else []
        for ref in [r for r in refs if isinstance(r, str)][:50] or [""]:
            affected = by_ref.get(ref)
            parsed.findings.append(
                ParsedFinding(
                    tool=parsed.tool,
                    rule_id=identifier,
                    kind="dependency",
                    title=_text(_get(item, "description"), 160) or identifier,
                    message=_text(_get(item, "description"), 600) or identifier,
                    severity=severity,
                    cwe=f"CWE-{item['cwes'][0]}" if isinstance(item.get("cwes"), list)
                    and item["cwes"] and isinstance(item["cwes"][0], int) else "",
                    cve=identifier.upper() if _ADVISORY.match(identifier) else "",
                    package=affected.name if affected else "",
                    package_version=affected.version if affected else "",
                )
            )  # fmt: skip
    _notes(parsed, counts)
    return parsed


def parse(raw: bytes, *, keep_suppressed: bool = False) -> ParsedScan:
    """Work out which supported format a file is, from its content, and read it."""
    document = _load(raw)
    if document.get("bomFormat") == "CycloneDX":
        return parse_cyclonedx(raw, document)  # read once: a large file is costly to hold twice
    if "runs" in document and "version" in document:
        return parse_sarif(raw, keep_suppressed=keep_suppressed, document=document)
    raise ScanRejected("not a SARIF 2.1.0 or CycloneDX JSON file")
