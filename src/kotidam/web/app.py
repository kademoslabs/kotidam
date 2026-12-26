"""The Kotidam web application.

Every request passes the local security profile first (Host, Origin, size),
then, for anything under ``/api`` except the health check and sign-in, must
carry a valid session token. Handlers are thin: they validate input, call the
domain logic in ``kotidam.core`` and return its result.
"""

import re
import sqlite3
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
from kotidam.ai import assistant
from kotidam.ai.adapter import ModelAdapter, NullAdapter
from kotidam.ai.ollama import OllamaAdapter
from kotidam.core import audit, catalogue_store, exchange, guidance, projects, sample, settings
from kotidam.core.profile import Profile, questionnaire, suggest_level
from kotidam.core.search import MAX_QUERY_CHARS, search_requirements
from kotidam.standards import InvalidRequirementId, parse_requirement_id
from kotidam.storage import connect
from kotidam.web import security
from kotidam.web.sessions import IDLE_TIMEOUT_SECONDS, SessionStore

UI_DIR = Path(__file__).parent / "ui"
_MEDIA_TYPES = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
}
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


def adapter_from_settings(connection: sqlite3.Connection) -> ModelAdapter:
    """The model adapter the user has configured: none, unless they switched it on."""
    if settings.get(connection, settings.AI_ENABLED) != "true":
        return NullAdapter()
    model = settings.get(connection, settings.AI_MODEL)
    port = int(settings.get(connection, settings.AI_PORT, str(settings.DEFAULT_AI_PORT)))
    return OllamaAdapter(model, port)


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

    @app.middleware("http")
    async def enforce_local_profile(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.headers.get("host", "") not in hosts:
            return _error(421, "unrecognised host")
        path = request.url.path
        if request.method not in security.SAFE_METHODS:
            # Browsers always send Origin on cross-site state-changing requests.
            # A missing Origin is refused too, so the check cannot be skipped.
            if request.headers.get("origin") not in origins:
                return _error(403, "cross-origin request refused")
            # A body must state its size up front so the limit can be applied
            # before anything is read; a request with no body states nothing.
            declared = request.headers.get("content-length", "0")
            if "transfer-encoding" in request.headers or not declared.isdigit():
                return _error(411, "content length required")
            limit = (
                security.MAX_IMPORT_BYTES
                if path == "/api/projects/import"
                else security.MAX_BODY_BYTES
            )
            if int(declared) > limit:
                return _error(413, "request body too large")
            if int(declared) and not request.headers.get("content-type", "").startswith(
                "application/json"
            ):
                return _error(415, "send JSON")
        if (
            path.startswith("/api/")
            and path not in _OPEN_API_PATHS
            and not sessions.check(_bearer(request))
        ):
            return _error(401, "sign in again: run 'kotidam open' for a new link")
        try:
            response = await call_next(request)
        except Exception:
            # Details stay out of the reply; they could reveal paths or data.
            return _error(500, "something went wrong; run 'kotidam doctor'")
        response.headers.update(security.SECURITY_HEADERS)
        return response

    @app.exception_handler(projects.NotFound)
    async def not_found(_: Request, exc: projects.NotFound) -> JSONResponse:
        return _error(404, str(exc))

    @app.exception_handler(projects.Invalid)
    async def invalid(_: Request, exc: projects.Invalid) -> JSONResponse:
        return _error(422, str(exc))

    @app.exception_handler(exchange.ImportRejected)
    async def import_rejected(_: Request, exc: exchange.ImportRejected) -> JSONResponse:
        return _error(422, str(exc))

    @app.exception_handler(RequestValidationError)
    async def bad_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"] if part != "body")
        return _error(422, f"{where}: {first['msg']}" if where else str(first["msg"]))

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
    def sign_in(body: SessionRequest) -> dict[str, Any]:
        token = sessions.exchange(body.code)
        if token is None:
            raise HTTPException(401, "That link has expired or was already used.")
        # The forwarding page that carried the code has done its job.
        (config.run_dir / "open.html").unlink(missing_ok=True)
        return {"token": token, "idle_minutes": IDLE_TIMEOUT_SECONDS // 60}

    @app.delete("/api/session", status_code=204)
    def sign_out(request: Request) -> Response:
        sessions.end(_bearer(request))
        return Response(status_code=204)

    # --- catalogue and settings -------------------------------------------------

    @app.get("/api/meta")
    def meta(connection: Db) -> dict[str, Any]:
        status = make_adapter(connection).status()
        return {
            "version": kotidam.__version__,
            "privacy": PRIVACY_STATEMENT,
            "standards": catalogue_store.list_standards(connection),
            "packs": guidance.list_packs(connection),
            "questionnaire": questionnaire(),
            "ai": {
                "enabled": status.enabled,
                "ready": status.ready,
                "model": status.model,
                "detail": status.detail,
            },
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
        return projects.list_projects(connection)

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
        return projects.get_project_requirement(connection, pid, rid)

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
        return assistant.ask(connection, pid, body.question, make_adapter(connection))

    return app
