"""The Kotidam web application.

Every request passes the local security profile first (Host, Origin, size),
then, for anything under ``/api`` except the health check and sign-in, must
carry a valid session token. Handlers are thin: they validate input, call the
domain logic in ``kotidam.core`` and return its result.
"""

import re
import sqlite3
import threading
import traceback
import uuid
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

import kotidam
from kotidam.ai import acceptance, assistant, finding_explainer, threat_review, usage
from kotidam.ai.adapter import ModelAdapter, NullAdapter, UnapprovedAdapter
from kotidam.ai.ollama import OllamaAdapter
from kotidam.core import (
    assurance,
    audit,
    catalogue_store,
    design,
    design_exchange,
    evidence,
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
    threats,
    triage,
)
from kotidam.core.design_templates import TEMPLATES, list_templates, template_graph
from kotidam.core.profile import Profile, questionnaire, suggest_level
from kotidam.core.scan_formats import MAX_SCAN_BYTES, ScanRejected
from kotidam.core.search import MAX_QUERY_CHARS, search_requirements
from kotidam.runner import adapters, broker, sandbox
from kotidam.standards import InvalidRequirementId, parse_requirement_id
from kotidam.storage import connect
from kotidam.storage.database import utc_now
from kotidam.web import security
from kotidam.web.sessions import (
    ABSOLUTE_TIMEOUT_SECONDS,
    IDLE_TIMEOUT_SECONDS,
    MAX_SESSIONS,
    SessionStore,
)

UI_DIR = Path(__file__).parent / "ui"
_MEDIA_TYPES = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml; charset=utf-8",
}
# Model calls are slow. Only this many run at once; another is asked to wait and try again.
MAX_MODEL_CALLS = 2
# At most this many refusals are written to the security log each minute, so that a hostile
# page or program cannot fill the disk. What was left out is counted in the next entry.
MAX_REFUSALS_LOGGED_PER_MINUTE = 30
_OPEN_API_PATHS = frozenset({"/api/health", "/api/session"})
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

PRIVACY_STATEMENT = (
    "Everything stays on this computer. Kotidam has no account, sends no usage data and "
    "makes no connection to the internet while it runs. The AI assistant is off unless you "
    "switch it on, and then it only talks to a model running on this computer."
)


@dataclass
class AppConfig:
    """What the application needs to run."""

    database: Path
    run_dir: Path
    port: int = security.DEFAULT_PORT
    instance_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    adapter_factory: Callable[[sqlite3.Connection], ModelAdapter] | None = None


def ai_state(connection: sqlite3.Connection, adapter: ModelAdapter) -> dict[str, Any]:
    """What the pages and the terminal say about the assistant: on or off, checked or not."""
    status = adapter.status()
    digest = settings.get(connection, settings.AI_MODEL_DIGEST)
    checked = settings.get(connection, settings.AI_MODEL_CHECKED) == "true"
    detail = status.detail
    if status.enabled and status.ready and not checked:
        detail += (
            " This model did not pass Kotidam's check and was switched on anyway, so treat "
            "what it says with extra care."
        )
    elif status.enabled and status.ready and acceptance.standing(connection, digest) is None:
        # The check itself changed in a newer Kotidam: the old pass says nothing about it.
        checked = False
        detail += (
            " This model has not been through the check that this version of Kotidam uses. "
            "To run it: kotidam ai check"
        )
    return {
        "enabled": status.enabled,
        "ready": status.ready,
        "model": status.model,
        "detail": detail,
        "digest": digest if status.enabled else "",
        "checked": checked if status.enabled else None,
        "usage": usage.summary(connection) if status.enabled else None,
    }


def adapter_from_settings(connection: sqlite3.Connection) -> ModelAdapter:
    """The model adapter the user has configured: none, unless they switched it on."""
    if settings.get(connection, settings.AI_ENABLED) != "true":
        return NullAdapter()
    model = settings.get(connection, settings.AI_MODEL)
    port = int(settings.get(connection, settings.AI_PORT, str(settings.DEFAULT_AI_PORT)))
    approved = settings.get(connection, settings.AI_MODEL_DIGEST)
    if not approved:
        return UnapprovedAdapter(model)

    def changed(seen: str) -> None:
        # One entry for each different file seen, not one for every refused call.
        if settings.get(connection, settings.AI_CHANGE_SEEN) != seen:
            settings.put(connection, settings.AI_CHANGE_SEEN, seen)
            audit.record(
                connection, "ai.model_changed", actor="system", model=model,
                approved_digest=approved, seen_digest=seen,
            )  # fmt: skip

    return OllamaAdapter(model, port, expected_digest=approved, on_change=changed)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SessionRequest(_Strict):
    code: str = Field(min_length=20, max_length=100)


class ProjectCreate(_Strict):
    name: str = Field(min_length=1, max_length=projects.MAX_NAME)
    description: str = Field(default="", max_length=projects.MAX_TEXT)
    profile: Profile
    target_level: Literal[1, 2, 3] | None = None


class ProjectUpdate(_Strict):
    profile: Profile | None = None
    target_level: Literal[1, 2, 3] | None = None


class LevelRequest(_Strict):
    profile: Profile


class ApplicabilityUpdate(_Strict):
    applicability: Literal["applicable", "not_applicable", "unknown"]
    rationale: str = Field(default="", max_length=projects.MAX_TEXT)


class VerificationUpdate(_Strict):
    status: Literal["not_assessed", "pass", "fail"]
    method: Literal["automated_test", "manual_review", "design_evidence"] | None = None
    evidence: str = Field(default="", max_length=projects.MAX_TEXT)


class DesignCreate(_Strict):
    name: str = Field(min_length=1, max_length=projects.MAX_NAME)
    template: str | None = Field(default=None, max_length=40)


class DesignSave(_Strict):
    name: str | None = Field(default=None, min_length=1, max_length=projects.MAX_NAME)
    graph: dict[str, Any]


class SnapshotCreate(_Strict):
    note: str = Field(default="", max_length=300)


class ThreatCreate(_Strict):
    category: str = Field(max_length=40)
    title: str = Field(min_length=5, max_length=160)
    description: str = Field(default="", max_length=800)
    target_kind: Literal["element", "flow"]
    target_id: str = Field(max_length=40)


class ThreatReview(_Strict):
    disposition: Literal["open", "mitigate", "accept", "not_relevant"]
    rationale: str = Field(default="", max_length=projects.MAX_TEXT)
    owner: str = Field(default="", max_length=80)
    likelihood: Literal["low", "medium", "high"] | None = None
    impact: Literal["low", "medium", "high"] | None = None


class ThreatLink(_Strict):
    requirement: str = Field(max_length=40)


class TaskCreate(_Strict):
    method: Literal["automated_test", "manual_review", "evidence_collection"]
    description: str = Field(min_length=1, max_length=600)
    expected_evidence: str = Field(min_length=1, max_length=600)
    requirement: str | None = Field(default=None, max_length=40)


class SourceFolder(_Strict):
    path: str = Field(min_length=1, max_length=1000)


class ScanStart(_Strict):
    tool: str = Field(min_length=1, max_length=40)


class FindingDecision(_Strict):
    state: Literal[
        "needs_investigation", "confirmed", "mitigated", "false_positive", "accepted_risk",
        "duplicate",
    ]  # fmt: skip
    rationale: str = Field(max_length=1000)
    evidence: str = Field(default="", max_length=1000)
    owner: str = Field(default="", max_length=80)
    expires_on: str | None = Field(default=None, max_length=10)
    duplicate_of: str | None = Field(default=None, max_length=36)
    carry_decision: bool = False


class LessonAnswers(_Strict):
    answers: list[int] = Field(min_length=1, max_length=8)


class AskRequest(_Strict):
    question: str = Field(min_length=2, max_length=MAX_QUERY_CHARS)


def _error(status: int, message: str) -> JSONResponse:
    response = JSONResponse({"error": message}, status_code=status)
    response.headers.update(security.SECURITY_HEADERS)
    return response


def _bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and 20 <= len(token) <= 100 else ""


def create_app(config: AppConfig) -> FastAPI:
    """Build the application for one data directory and port."""
    hosts = security.allowed_hosts(config.port)
    origins = security.allowed_origins(config.port)
    sessions = SessionStore(config.run_dir)
    make_adapter = config.adapter_factory or adapter_from_settings
    ui_files = (
        {p.name: p for p in UI_DIR.iterdir() if p.suffix in _MEDIA_TYPES} if UI_DIR.is_dir() else {}
    )
    # No /docs, /redoc or /openapi.json: nothing is exposed that the UI does not need.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.sessions = sessions
    model_calls = threading.BoundedSemaphore(MAX_MODEL_CALLS)
    refusal_minute = [""]
    counts = [0, 0]  # refusals written this minute; refusals left out since the last one written
    refusals_lock = threading.Lock()

    def security_event(action: str, **detail: Any) -> None:
        """Write one entry to the security log (the audit trail, actor 'system').

        Never given a token, a code or request content. Failing to log must not break
        the request, so a storage problem here is swallowed.
        """
        if not config.database.is_file():
            return
        try:
            connection = connect(config.database)
            try:
                audit.record(connection, action, actor="system", where="web", **detail)
            finally:
                connection.close()
        except sqlite3.Error:
            return

    def refused(request: Request, status: int, message: str, reason: str) -> JSONResponse:
        """Refuse a request and note it in the security log, within the per-minute limit."""
        minute = utc_now()[:16]
        with refusals_lock:
            if refusal_minute[0] != minute:
                refusal_minute[0], counts[0] = minute, 0
            write = counts[0] < MAX_REFUSALS_LOGGED_PER_MINUTE
            left_out = counts[1] if write else 0
            if write:
                counts[0], counts[1] = counts[0] + 1, 0
            else:
                counts[1] += 1
        if write:
            security_event(
                "request.refused",
                status=status,
                reason=reason,
                method=request.method[:10],
                path=request.url.path[:200],
                not_logged_before_this=left_out,
            )
        return _error(status, message)

    @app.middleware("http")
    async def enforce_local_profile(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.headers.get("host", "") not in hosts:
            return refused(request, 421, "unrecognised host", "host")
        path = request.url.path
        if request.method not in security.SAFE_METHODS:
            # Browsers always send Origin on cross-site state-changing requests.
            # A missing Origin is refused too, so the check cannot be skipped.
            if request.headers.get("origin") not in origins:
                return refused(request, 403, "cross-origin request refused", "origin")
            # A body must state its size up front so the limit can be applied
            # before anything is read; a request with no body states nothing.
            declared = request.headers.get("content-length", "0")
            if "transfer-encoding" in request.headers or not declared.isdigit():
                return _error(411, "content length required")
            if path == "/api/projects/import":
                limit = security.MAX_IMPORT_BYTES
            elif "/designs" in path:
                limit = design.MAX_DESIGN_BYTES
            elif path.endswith("/scans/import"):
                limit = MAX_SCAN_BYTES
            else:
                limit = security.MAX_BODY_BYTES
            if int(declared) > limit:
                return refused(request, 413, "request body too large", "too_large")
            if int(declared) and not request.headers.get("content-type", "").startswith(
                "application/json"
            ):
                return _error(415, "send JSON")
        if (
            path.startswith("/api/")
            and path not in _OPEN_API_PATHS
            and not sessions.check(_bearer(request))
        ):
            return refused(
                request, 401, "sign in again: run 'kotidam open' for a new link", "no_session"
            )
        try:
            response = await call_next(request)
        except Exception as exc:
            # Details stay out of the reply; they could reveal paths or data. The log keeps
            # only the kind of error and where in Kotidam's own code it happened.
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            security_event(
                "server.error",
                kind=type(exc).__name__,
                method=request.method[:10],
                path=request.url.path[:200],
                at=f"{Path(frame.filename).name}:{frame.lineno}",
            )
            return _error(500, "something went wrong; run 'kotidam doctor'")
        response.headers.update(security.SECURITY_HEADERS)
        return response

    @app.exception_handler(projects.NotFound)
    async def not_found(_: Request, exc: projects.NotFound) -> JSONResponse:
        return _error(404, str(exc))

    @app.exception_handler(lessons.NoSuchLesson)
    async def no_lesson(_: Request, exc: lessons.NoSuchLesson) -> JSONResponse:
        return _error(404, str(exc))

    @app.exception_handler(projects.Invalid)
    async def invalid(request: Request, exc: projects.Invalid) -> JSONResponse:
        return refused(request, 422, str(exc), "rule")

    @app.exception_handler(exchange.ImportRejected)
    async def import_rejected(request: Request, exc: exchange.ImportRejected) -> JSONResponse:
        return refused(request, 422, str(exc), "rule")

    @app.exception_handler(ScanRejected)
    async def scan_rejected(request: Request, exc: ScanRejected) -> JSONResponse:
        return refused(request, 422, f"That file was not imported: {exc}", "rule")

    @app.exception_handler(design.DesignInvalid)
    async def design_invalid(request: Request, exc: design.DesignInvalid) -> JSONResponse:
        return refused(request, 422, str(exc), "rule")

    @app.exception_handler(RequestValidationError)
    async def bad_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"] if part != "body")
        message = f"{where}: {first['msg']}" if where else str(first["msg"])
        # Input the page itself would never send: worth a line in the security log.
        return refused(request, 422, message, "invalid_input")

    def with_model(call: Callable[[], Any]) -> Any:
        """Run one model call, unless as many as allowed are already running."""
        if not model_calls.acquire(blocking=False):
            security_event("request.refused", status=429, reason="model_busy")
            raise HTTPException(
                429, "The AI assistant is busy with another question. Try again in a moment."
            )
        try:
            return call()
        finally:
            model_calls.release()

    def db() -> Iterator[sqlite3.Connection]:
        connection = connect(config.database)
        try:
            yield connection
        finally:
            connection.close()

    Db = Annotated[sqlite3.Connection, Depends(db)]

    def project_id(project: str) -> str:
        if not _UUID.match(project):
            raise projects.NotFound("project not found")
        return project

    ProjectId = Annotated[str, Depends(project_id)]

    def requirement_id(requirement: str) -> str:
        try:
            return str(parse_requirement_id(requirement))
        except InvalidRequirementId:
            raise projects.NotFound("no such requirement") from None

    RequirementIdParam = Annotated[str, Depends(requirement_id)]

    def design_id(design: str) -> str:
        if not _UUID.match(design):
            raise projects.NotFound("design not found in this project")
        return design

    DesignId = Annotated[str, Depends(design_id)]

    def threat_id(threat: str) -> str:
        if not _UUID.match(threat):
            raise projects.NotFound("threat not found in this project")
        return threat

    ThreatId = Annotated[str, Depends(threat_id)]

    def item_id(item: str) -> str:
        if not _UUID.match(item):
            raise projects.NotFound("not found in this project")
        return item

    ItemId = Annotated[str, Depends(item_id)]

    def lesson_id(lesson: str) -> str:
        if not re.fullmatch(r"[a-z][a-z0-9-]{2,40}", lesson):
            raise lessons.NoSuchLesson("no such lesson")
        return lesson

    LessonId = Annotated[str, Depends(lesson_id)]

    # Scans run in the background. Each running one has a switch that cancels it.
    kotidam_home = config.database.parent
    cancels: dict[str, threading.Event] = {}
    app.state.scan_threads = []
    if config.database.is_file():
        startup = connect(config.database)
        try:
            # A scan still marked "running" belongs to a server that has since stopped.
            findings.abandon_running(startup)
        finally:
            startup.close()

    def run_scan(pid: str, scan_id: str, cancel: threading.Event) -> None:
        connection = connect(config.database)
        try:
            broker.execute(connection, kotidam_home, pid, scan_id, cancel)
        finally:
            cancels.pop(scan_id, None)
            connection.close()

    def checked_requirement(value: str) -> str:
        try:
            return str(parse_requirement_id(value))
        except InvalidRequirementId:
            raise projects.NotFound("no such requirement") from None

    # --- pages and static files -------------------------------------------------

    @app.get("/")
    def index() -> Response:
        page = ui_files.get("index.html")
        if page is None:
            return PlainTextResponse("The Kotidam UI files are missing. Reinstall Kotidam.", 500)
        return FileResponse(page, media_type="text/html")

    @app.get("/ui/{name}")
    def ui_file(name: str) -> Response:
        # Only names found on disk at start-up are served, so no path can be smuggled in.
        path = ui_files.get(name)
        if path is None or name == "index.html":
            raise HTTPException(404)
        return FileResponse(path, media_type=_MEDIA_TYPES[path.suffix])

    # --- no session needed ------------------------------------------------------

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": kotidam.__version__, "instance": config.instance_id}

    @app.post("/api/session")
    def sign_in(request: Request, body: SessionRequest) -> dict[str, Any]:
        token, reason = sessions.exchange_explained(body.code)
        if token is None:
            security_event("session.refused", reason=reason)
            raise HTTPException(401, "That link has expired or was already used.")
        # A tab that signs in again gives up the session it held before.
        replaced = sessions.end(_bearer(request))
        security_event("session.started", replaced_earlier_session=replaced)
        # The forwarding page that carried the code has done its job.
        (config.run_dir / "open.html").unlink(missing_ok=True)
        return {"token": token, "idle_minutes": IDLE_TIMEOUT_SECONDS // 60}

    @app.delete("/api/session", status_code=204)
    def sign_out(request: Request) -> Response:
        if sessions.end(_bearer(request)):
            security_event("session.ended", reason="signed_out")
        return Response(status_code=204)

    @app.get("/api/sessions")
    def list_sessions(request: Request) -> Any:
        return {
            "sessions": sessions.listing(_bearer(request)),
            "limit": MAX_SESSIONS,
            "idle_minutes": IDLE_TIMEOUT_SECONDS // 60,
            "longest_hours": ABSOLUTE_TIMEOUT_SECONDS // 3600,
        }

    @app.delete("/api/sessions/others")
    def end_other_sessions(request: Request) -> Any:
        ended = sessions.end_others(_bearer(request))
        if ended:
            security_event("session.ended", reason="ended_from_another_session", count=ended)
        return {"ended": ended}

    # --- catalogue and settings -------------------------------------------------

    @app.get("/api/meta")
    def meta(connection: Db) -> dict[str, Any]:
        adapter = make_adapter(connection)
        return {
            "version": kotidam.__version__,
            "privacy": PRIVACY_STATEMENT,
            "standards": catalogue_store.list_standards(connection),
            "packs": guidance.list_packs(connection),
            "questionnaire": questionnaire(),
            "ai": ai_state(connection, adapter),
        }

    @app.post("/api/suggest-level")
    def level(body: LevelRequest) -> dict[str, Any]:
        suggested, rationale = suggest_level(body.profile)
        return {"suggested_level": suggested, "rationale": rationale}

    @app.get("/api/search")
    def search(connection: Db, q: Annotated[str, Query(max_length=MAX_QUERY_CHARS)]) -> Any:
        return search_requirements(connection, q, limit=20)

    # --- projects ---------------------------------------------------------------

    @app.get("/api/projects")
    def list_projects(connection: Db) -> Any:
        listed = projects.list_projects(connection)
        for project in listed:
            project["pathway"] = pathway.pathway(connection, project["id"])
        return listed

    @app.post("/api/projects", status_code=201)
    def create_project(connection: Db, body: ProjectCreate) -> Any:
        return projects.create_project(
            connection,
            body.name,
            body.profile,
            description=body.description,
            target_level=body.target_level,
        )

    @app.post("/api/projects/sample", status_code=201)
    def create_sample(connection: Db) -> Any:
        return sample.create_sample_project(connection)

    @app.post("/api/projects/import", status_code=201)
    async def import_project(request: Request) -> Any:
        raw = await request.body()
        connection = connect(config.database)
        try:
            return exchange.import_json(connection, raw)
        finally:
            connection.close()

    @app.get("/api/projects/{project}")
    def get_project(connection: Db, pid: ProjectId) -> Any:
        return {
            **projects.get_project(connection, pid),
            "summary": projects.summary(connection, pid),
        }

    @app.patch("/api/projects/{project}")
    def update_project(connection: Db, pid: ProjectId, body: ProjectUpdate) -> Any:
        return projects.update_project(
            connection, pid, profile=body.profile, target_level=body.target_level
        )

    @app.delete("/api/projects/{project}", status_code=204)
    def delete_project(connection: Db, pid: ProjectId) -> Response:
        projects.delete_project(connection, pid)
        return Response(status_code=204)

    @app.get("/api/projects/{project}/requirements")
    def list_requirements(
        connection: Db,
        pid: ProjectId,
        applicability: Literal["applicable", "not_applicable", "unknown"] | None = None,
        verification: Literal["not_assessed", "pass", "fail", "stale"] | None = None,
    ) -> Any:
        return projects.list_requirements(
            connection, pid, applicability=applicability, verification=verification
        )

    @app.get("/api/projects/{project}/requirements/{requirement}")
    def get_requirement(connection: Db, pid: ProjectId, rid: RequirementIdParam) -> Any:
        requirement = projects.get_project_requirement(connection, pid, rid)
        lesson = lessons.for_requirement(rid)
        requirement["lesson"] = lessons.title_of(lesson) if lesson else None
        return requirement

    @app.put("/api/projects/{project}/requirements/{requirement}/applicability")
    def set_applicability(
        connection: Db, pid: ProjectId, rid: RequirementIdParam, body: ApplicabilityUpdate
    ) -> Any:
        return projects.set_applicability(connection, pid, rid, body.applicability, body.rationale)

    @app.put("/api/projects/{project}/requirements/{requirement}/verification")
    def set_verification(
        connection: Db, pid: ProjectId, rid: RequirementIdParam, body: VerificationUpdate
    ) -> Any:
        return projects.set_verification(
            connection, pid, rid, body.status, body.method, body.evidence
        )

    @app.get("/api/projects/{project}/activity")
    def activity(connection: Db, pid: ProjectId) -> Any:
        projects.get_project(connection, pid)
        return audit.events(connection, pid, limit=100)

    @app.get("/api/projects/{project}/export")
    def export(connection: Db, pid: ProjectId, format: Literal["json", "markdown"]) -> Response:
        if format == "json":
            body = exchange.dumps(exchange.export_json(connection, pid))
            media, name = "application/json", "kotidam-requirements.json"
        else:
            body = exchange.export_markdown(connection, pid)
            media, name = "text/markdown; charset=utf-8", "kotidam-requirements.md"
        return Response(
            body,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.post("/api/projects/{project}/ask")
    def ask(connection: Db, pid: ProjectId, body: AskRequest) -> Any:
        return with_model(
            lambda: assistant.ask(connection, pid, body.question, make_adapter(connection))
        )

    # --- designs and threats ----------------------------------------------------

    @app.get("/api/design-templates")
    def design_templates() -> Any:
        return {"templates": list_templates(), "categories": threats.CATEGORIES}

    @app.get("/api/projects/{project}/designs")
    def list_designs(connection: Db, pid: ProjectId) -> Any:
        return design.list_designs(connection, pid)

    @app.post("/api/projects/{project}/designs", status_code=201)
    def create_design(connection: Db, pid: ProjectId, body: DesignCreate) -> Any:
        if body.template is None:
            graph, source = design.Graph(), ""
        elif body.template in TEMPLATES:
            graph, source = template_graph(body.template), f"template:{body.template}"
        else:
            raise projects.Invalid("unknown starter diagram")
        return design.create_design(connection, pid, body.name, graph, source=source)

    @app.post("/api/projects/{project}/designs/import", status_code=201)
    async def import_design(request: Request, project: str) -> Any:
        raw = await request.body()
        connection = connect(config.database)
        try:
            return design_exchange.import_json(connection, project_id(project), raw)
        finally:
            connection.close()

    @app.get("/api/projects/{project}/designs/{design}")
    def get_design(connection: Db, pid: ProjectId, did: DesignId) -> Any:
        return {
            **design.get_design(connection, pid, did),
            "summary": threats.summary(connection, pid, did),
            "snapshots": design.list_snapshots(connection, pid, did),
        }

    @app.put("/api/projects/{project}/designs/{design}")
    def save_design(connection: Db, pid: ProjectId, did: DesignId, body: DesignSave) -> Any:
        graph = design.parse_graph(body.graph)
        return design.save_design(connection, pid, did, graph, name=body.name)

    @app.delete("/api/projects/{project}/designs/{design}", status_code=204)
    def delete_design(connection: Db, pid: ProjectId, did: DesignId) -> Response:
        design.delete_design(connection, pid, did)
        return Response(status_code=204)

    @app.post("/api/projects/{project}/designs/{design}/snapshots", status_code=201)
    def create_snapshot(connection: Db, pid: ProjectId, did: DesignId, body: SnapshotCreate) -> Any:
        return design.create_snapshot(connection, pid, did, body.note)

    @app.get("/api/projects/{project}/designs/{design}/compare")
    def compare_design(
        connection: Db,
        pid: ProjectId,
        did: DesignId,
        before: Annotated[int, Query(ge=1, le=100000)],
        after: Annotated[int | None, Query(ge=1, le=100000)] = None,
    ) -> Any:
        return design.compare(connection, pid, did, before, after)

    @app.get("/api/projects/{project}/designs/{design}/export")
    def export_design(
        connection: Db, pid: ProjectId, did: DesignId, format: Literal["json", "markdown"]
    ) -> Response:
        if format == "json":
            body = exchange.dumps(design_exchange.export_json(connection, pid, did))
            media, name = "application/json", "kotidam-design.json"
        else:
            body = design_exchange.export_markdown(connection, pid, did)
            media, name = "text/markdown; charset=utf-8", "kotidam-design.md"
        return Response(
            body,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.post("/api/projects/{project}/designs/{design}/ai-review")
    def ai_review(connection: Db, pid: ProjectId, did: DesignId) -> Any:
        return with_model(
            lambda: threat_review.suggest(connection, pid, did, make_adapter(connection))
        )

    @app.get("/api/projects/{project}/designs/{design}/threats")
    def list_threats(connection: Db, pid: ProjectId, did: DesignId) -> Any:
        return threats.list_threats(connection, pid, did)

    @app.post("/api/projects/{project}/designs/{design}/threats", status_code=201)
    def add_threat(connection: Db, pid: ProjectId, did: DesignId, body: ThreatCreate) -> Any:
        return threats.add_threat(
            connection, pid, did, category=body.category, title=body.title,
            description=body.description, target_kind=body.target_kind, target_id=body.target_id,
        )  # fmt: skip

    @app.put("/api/projects/{project}/threats/{threat}/review")
    def review_threat(connection: Db, pid: ProjectId, tid: ThreatId, body: ThreatReview) -> Any:
        return threats.review(
            connection, pid, tid, body.disposition, rationale=body.rationale, owner=body.owner,
            likelihood=body.likelihood, impact=body.impact,
        )  # fmt: skip

    @app.delete("/api/projects/{project}/threats/{threat}", status_code=204)
    def delete_threat(connection: Db, pid: ProjectId, tid: ThreatId) -> Response:
        threats.delete_threat(connection, pid, tid)
        return Response(status_code=204)

    @app.post("/api/projects/{project}/threats/{threat}/requirements")
    def link_requirement(connection: Db, pid: ProjectId, tid: ThreatId, body: ThreatLink) -> Any:
        return threats.link_requirement(connection, pid, tid, checked_requirement(body.requirement))

    @app.delete("/api/projects/{project}/threats/{threat}/requirements/{requirement}")
    def unlink_requirement(
        connection: Db, pid: ProjectId, tid: ThreatId, rid: RequirementIdParam
    ) -> Any:
        return threats.unlink_requirement(connection, pid, tid, rid)

    @app.post("/api/projects/{project}/threats/{threat}/checks", status_code=201)
    def add_check(connection: Db, pid: ProjectId, tid: ThreatId, body: TaskCreate) -> Any:
        requirement = None if body.requirement is None else checked_requirement(body.requirement)
        return threats.add_task(
            connection, pid, tid, method=body.method, description=body.description,
            expected_evidence=body.expected_evidence, requirement_id=requirement,
        )  # fmt: skip

    @app.delete("/api/projects/{project}/threats/{threat}/checks/{check}")
    def delete_check(connection: Db, pid: ProjectId, tid: ThreatId, check: str) -> Any:
        if not _UUID.match(check):
            raise projects.NotFound("no such check")
        return threats.delete_task(connection, pid, tid, check)

    # --- scans and findings -----------------------------------------------------

    @app.get("/api/projects/{project}/checks")
    def checks(connection: Db, pid: ProjectId) -> Any:
        projects.get_project(connection, pid)
        ready, reason = sandbox.availability()
        return {
            "source": sources.get_source(connection, pid),
            "sandbox": {"ready": ready, "reason": reason},
            "tools": adapters.describe(),
            "summary": triage.summary(connection, pid),
            "scans": findings.list_scans(connection, pid),
        }

    @app.put("/api/projects/{project}/source")
    def set_source(connection: Db, pid: ProjectId, body: SourceFolder) -> Any:
        return sources.set_source(connection, pid, body.path, kotidam_home)

    @app.delete("/api/projects/{project}/source", status_code=204)
    def clear_source(connection: Db, pid: ProjectId) -> Response:
        sources.clear_source(connection, pid)
        return Response(status_code=204)

    @app.post("/api/projects/{project}/scans", status_code=202)
    def start_scan(connection: Db, pid: ProjectId, body: ScanStart) -> Any:
        scan_id = broker.start(connection, pid, body.tool)
        cancel = cancels[scan_id] = threading.Event()
        thread = threading.Thread(target=run_scan, args=(pid, scan_id, cancel), daemon=True)
        app.state.scan_threads.append(thread)
        thread.start()
        return findings.get_scan(connection, pid, scan_id)

    @app.post("/api/projects/{project}/scans/import", status_code=201)
    async def import_scan(request: Request, project: str) -> Any:
        raw = await request.body()
        connection = connect(config.database)
        try:
            return findings.import_scan(connection, project_id(project), raw)
        finally:
            connection.close()

    @app.get("/api/projects/{project}/scans/{item}")
    def get_scan(connection: Db, pid: ProjectId, sid: ItemId) -> Any:
        return findings.get_scan(connection, pid, sid)

    @app.post("/api/projects/{project}/scans/{item}/cancel")
    def cancel_scan(connection: Db, pid: ProjectId, sid: ItemId) -> Any:
        scan = findings.get_scan(connection, pid, sid)
        if scan["status"] == "running" and sid in cancels:
            cancels[sid].set()
        return scan

    @app.delete("/api/projects/{project}/scans/{item}", status_code=204)
    def delete_scan(connection: Db, pid: ProjectId, sid: ItemId) -> Response:
        findings.delete_scan(connection, pid, sid)
        return Response(status_code=204)

    @app.get("/api/projects/{project}/findings")
    def list_findings(connection: Db, pid: ProjectId) -> Any:
        return triage.list_findings(connection, pid)

    @app.get("/api/projects/{project}/findings/export")
    def export_findings(connection: Db, pid: ProjectId, format: Literal["json", "sarif"]) -> Any:
        if format == "sarif":
            document, name = triage.export_sarif(connection, pid), "kotidam-findings.sarif"
        else:
            document, name = triage.export_json(connection, pid), "kotidam-findings.json"
        # Always saved as a file, never shown as a page.
        return JSONResponse(
            document, headers={"Content-Disposition": f'attachment; filename="{name}"'}
        )

    @app.get("/api/projects/{project}/inventory")
    def inventory(connection: Db, pid: ProjectId) -> Any:
        return findings.inventory(connection, pid)

    @app.post("/api/projects/{project}/findings/{item}/requirements")
    def link_finding(connection: Db, pid: ProjectId, fid: ItemId, body: ThreatLink) -> Any:
        return findings.link_requirement(
            connection, pid, fid, checked_requirement(body.requirement)
        )

    @app.delete("/api/projects/{project}/findings/{item}/requirements/{requirement}")
    def unlink_finding(connection: Db, pid: ProjectId, fid: ItemId, rid: RequirementIdParam) -> Any:
        return findings.unlink_requirement(connection, pid, fid, rid)

    # --- deciding about findings ------------------------------------------------

    @app.get("/api/projects/{project}/findings/{item}/evidence")
    def finding_evidence(connection: Db, pid: ProjectId, fid: ItemId) -> Any:
        return evidence.gather(connection, pid, fid)

    @app.put("/api/projects/{project}/findings/{item}/review")
    def decide_finding(connection: Db, pid: ProjectId, fid: ItemId, body: FindingDecision) -> Any:
        other = None if body.duplicate_of is None else item_id(body.duplicate_of)
        return triage.decide(
            connection, pid, fid, body.state, body.rationale, evidence=body.evidence,
            owner=body.owner, expires_on=body.expires_on, duplicate_of=other,
            carry_decision=body.carry_decision,
        )  # fmt: skip

    @app.delete("/api/projects/{project}/findings/{item}/review")
    def reopen_finding(connection: Db, pid: ProjectId, fid: ItemId) -> Any:
        return triage.reopen(connection, pid, fid)

    @app.post("/api/projects/{project}/findings/{item}/explain")
    def explain_finding(connection: Db, pid: ProjectId, fid: ItemId) -> Any:
        return with_model(
            lambda: finding_explainer.explain(connection, pid, fid, make_adapter(connection))
        )

    # --- lessons and the guided path ---------------------------------------------

    @app.get("/api/lessons")
    def list_lessons(connection: Db) -> Any:
        return lessons.list_lessons(connection)

    @app.delete("/api/lessons/results")
    def forget_lesson_results(connection: Db) -> Any:
        return {"forgotten": lessons.forget_results(connection)}

    @app.get("/api/lessons/{lesson}")
    def get_lesson(connection: Db, lesson: LessonId) -> Any:
        return lessons.get_lesson(connection, lesson)

    @app.post("/api/lessons/{lesson}/answers")
    def answer_lesson(connection: Db, lesson: LessonId, body: LessonAnswers) -> Any:
        return lessons.answer(connection, lesson, body.answers)

    @app.get("/api/projects/{project}/lessons")
    def project_lessons(connection: Db, pid: ProjectId) -> Any:
        return lessons.recommend(connection, pid)

    # --- review: the release gate and the assurance record ---------------------------------

    @app.get("/api/projects/{project}/gate")
    def project_gate(connection: Db, pid: ProjectId) -> Any:
        return gate.check_project(connection, pid)

    @app.get("/api/projects/{project}/assurance")
    def project_assurance(
        connection: Db, pid: ProjectId, format: Literal["json", "markdown"]
    ) -> Response:
        record = assurance.build(connection, pid)
        if format == "json":
            body, media, name = assurance.dumps(record), "application/json", "json"
        else:
            body, media, name = assurance.markdown(record), "text/markdown; charset=utf-8", "md"
        return Response(
            body,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="kotidam-assurance.{name}"'},
        )

    @app.get("/api/projects/{project}/pathway")
    def project_pathway(connection: Db, pid: ProjectId) -> Any:
        return pathway.pathway(connection, pid)

    return app
