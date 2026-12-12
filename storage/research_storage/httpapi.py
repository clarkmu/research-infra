"""HTTP binding of the storage API (FastAPI; RI-3b). Served only on a Unix socket.

Request handling, in order:

1. the connection was accepted only from a permitted peer uid (``server.PeerCredProtocol``,
   ``SO_PEERCRED``), whose credentials arrive in ``scope["extensions"]["ri.peer"]``;
2. a request id (``X-Request-Id`` if well formed, else generated) is attached and echoed;
3. header policy: ``X-Research-Principal`` and ``X-Request-Id`` are the only ``X-Research-*``
   / request headers the API reads; any other ``X-Research-*`` header (role or ownership
   claims) is refused (``invalid_request``);
4. service authentication: bearer token + peer uid (``serviceauth``), except
   ``/v1/health`` and ``/v1/ready``;
5. delegation: ``act_for_principals`` and a verified active principal (``principals``);
6. request validation: unknown query parameters and unknown body fields are refused;
7. the operation (``api.StorageApi``), which calls ``authz.access`` for each location.

Every error leaves as the contract ``error`` body (``StorageError.to_contract``): stable
code, category, message, ``retryable``. Nothing in a response or a log names a host path,
a token or another principal's metadata. Unknown routes are ``not_found``.
"""
from __future__ import annotations

import json
import logging
import queue
import re
import time
import uuid
from typing import Literal, Optional

import anyio
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import api as core
from .errors import StorageError

log = logging.getLogger("research_storage.http")
REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
PRINCIPAL_HEADER = "x-research-principal"
ALLOWED_RESEARCH_HEADERS = {PRINCIPAL_HEADER}
B64 = r"^[A-Za-z0-9_-]*$"
SPACE = r"^(personal|project|generated|home):[0-9a-f]{32}$"
HEX32 = r"^[0-9a-f]{32}$"
REF = r"^f_[0-9a-f]{20}$"


# ------------------------------------------------------------------ models ---

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class FsPath(Strict):
    raw: str = Field(pattern=B64, max_length=8192)
    text: Optional[str] = Field(default=None, max_length=8192)


class Identity(Strict):
    fsid: str = Field(pattern=r"^[0-9a-f]+:[0-9a-f]+$")
    handle_type: int = Field(ge=0)
    handle: str = Field(pattern=r"^[A-Za-z0-9_-]+$", max_length=256)
    inode: int = Field(ge=0)


class OperationBody(Strict):
    op: Literal["mkdir", "rename", "move", "copy"]
    path: FsPath
    target_space_id: Optional[str] = Field(default=None, pattern=SPACE)
    target_path: Optional[FsPath] = None
    expected_identity: Optional[Identity] = None
    parents: Optional[bool] = None


class ProjectCreate(Strict):
    name: str = Field(max_length=1000)
    description: Optional[str] = Field(default=None, max_length=10000)


class ProjectUpdate(Strict):
    name: Optional[str] = Field(default=None, max_length=1000)
    description: Optional[str] = Field(default=None, max_length=10000)
    expected_grants_version: Optional[int] = Field(default=None, ge=1)


class MemberChange(Strict):
    principal_id: str = Field(pattern=HEX32)
    role: Literal["owner", "member", "removed"]


class MembersBody(Strict):
    changes: list[MemberChange] = Field(max_length=core.MAX_CHANGES)
    expected_grants_version: Optional[int] = Field(default=None, ge=1)


class ShareCreate(Strict):
    """RI-3c: ``ref_id``, or ``space_id`` + ``path`` (the reference is created or reused)."""
    ref_id: Optional[str] = Field(default=None, pattern=REF)
    space_id: Optional[str] = Field(default=None, pattern=SPACE)
    path: Optional[FsPath] = None
    recipient_principal_id: str = Field(pattern=HEX32)
    expected_identity: Optional[Identity] = None


class RefCreate(Strict):
    space_id: str = Field(pattern=SPACE)
    path: FsPath
    expected_identity: Optional[Identity] = None


class RefReconfirm(Strict):
    expected_identity: Identity
    resume_shares: bool = False


class RefOperation(Strict):
    op: Literal["copy"]
    path: Optional[FsPath] = None
    target_space_id: str = Field(pattern=SPACE)
    target_path: FsPath


class TrashCreate(Strict):
    space_id: str = Field(pattern=SPACE)
    path: FsPath
    expected_identity: Optional[Identity] = None


class TrashRestore(Strict):
    target_path: Optional[FsPath] = None
    on_conflict: Literal["fail", "keep_both"] = "fail"


class UploadCreate(Strict):
    space_id: str = Field(pattern=SPACE)
    path: FsPath
    name: FsPath
    length: int = Field(ge=0, le=1 << 50)
    on_conflict: Literal["fail", "keep_both"] = "fail"
    sha256: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class UploadComplete(Strict):
    name: Optional[FsPath] = None
    on_conflict: Optional[Literal["fail", "keep_both"]] = None


def dump(model: BaseModel) -> dict:
    return model.model_dump(exclude_none=True)


# -------------------------------------------------------------- middleware ---

class RequestContext:
    """Pure ASGI: request id, timing, Server-Timing, one structured log line."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        given = headers.get("x-request-id", "")
        request_id = given if REQUEST_ID.fullmatch(given) else uuid.uuid4().hex
        timing = {}
        token = core.TIMING.set(timing)
        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id
        scope["state"]["timing"] = timing
        started = time.perf_counter()
        info = {"status": None}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                info["status"] = message["status"]
                total = (time.perf_counter() - started) * 1000
                server_timing = f"total;dur={total:.2f}"
                for key in ("status", "authz"):
                    if key in timing:
                        server_timing += f", {key};dur={timing[key] * 1000:.3f}"
                extra = [(b"x-request-id", request_id.encode()), (b"server-timing", server_timing.encode()),
                         (b"cache-control", b"no-store")]
                message = {**message, "headers": list(message.get("headers", [])) + extra}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            core.TIMING.reset(token)
            route = scope.get("route")
            peer = scope.get("extensions", {}).get("ri.peer", {})
            log.info(json.dumps({
                "event": "request", "request_id": request_id, "method": scope.get("method"),
                "route": getattr(route, "path", "unmatched"), "status": info["status"],
                "ms": round((time.perf_counter() - started) * 1000, 3),
                "authz_ms": round(timing.get("authz", 0) * 1000, 3), "status_ms": round(timing.get("status", 0) * 1000, 3),
                "client": scope["state"].get("client_id"), "principal": scope["state"].get("principal_id"),
                "peer_uid": peer.get("uid"), "error": scope["state"].get("error_code")}, sort_keys=True))


def error_response(request: Request, exc: StorageError) -> JSONResponse:
    request.scope.setdefault("state", {})["error_code"] = exc.code
    log.info(json.dumps({"event": "error", "request_id": request.scope.get("state", {}).get("request_id"),
                         **exc.to_log()}, sort_keys=True))
    return JSONResponse(exc.to_contract(), status_code=exc.status)


# ---------------------------------------------------------------------- app ---

def create_app(service: core.StorageApi, clients) -> FastAPI:
    app = FastAPI(title="research-storage", version=core.SERVICE_VERSION, docs_url=None, redoc_url=None,
                  openapi_url=None)

    @app.exception_handler(StorageError)
    async def storage_error(request: Request, exc: StorageError):
        return error_response(request, exc)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        fields = sorted({".".join(str(p) for p in e.get("loc", ())[1:]) or "body" for e in exc.errors()})
        return error_response(request, StorageError("invalid_request", "fields:" + ",".join(fields)[:200]))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        code = "not_found" if exc.status_code == 404 else "invalid_request"
        return error_response(request, StorageError(code, f"http_{exc.status_code}"))

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log.exception("unexpected error")
        return error_response(request, StorageError("operation_failed", type(exc).__name__))

    # -- dependencies -----------------------------------------------------------------------
    def peer_uid(request: Request) -> int | None:
        return request.scope.get("extensions", {}).get("ri.peer", {}).get("uid")

    def header_policy(request: Request, *, delegated: bool) -> None:
        for name in request.headers.keys():
            if name.startswith("x-research-") and name not in ALLOWED_RESEARCH_HEADERS:
                raise StorageError("invalid_request", "unexpected header")
        if not delegated and PRINCIPAL_HEADER in request.headers:
            raise StorageError("invalid_request", "X-Research-Principal not accepted here")

    def only_query(request: Request, allowed: set[str]) -> None:
        params = request.query_params
        if set(params.keys()) - allowed or any(len(params.getlist(k)) > 1 for k in params.keys()):
            raise StorageError("invalid_request", "unexpected query parameter")

    def authenticate(request: Request, *, delegated: bool):
        header_policy(request, delegated=delegated)
        caller = clients.authenticate(request.headers.get("authorization"), peer_uid(request))
        request.scope["state"]["client_id"] = caller.client_id
        return caller

    def caller_dep(request: Request):
        return authenticate(request, delegated=False)

    def actor_dep(request: Request):
        caller = authenticate(request, delegated=True)
        actor = service.actor(caller, request.headers.get(PRINCIPAL_HEADER))
        request.scope["state"]["principal_id"] = actor.principal_id
        return actor

    def ok(body, status: int = 200) -> JSONResponse:
        return JSONResponse(body, status_code=status)

    # -- health -------------------------------------------------------------------------------
    @app.get("/v1/health")
    def health(request: Request):
        only_query(request, set())
        header_policy(request, delegated=False)
        return ok(service.health())

    @app.get("/v1/ready")
    def ready(request: Request):
        only_query(request, set())
        header_policy(request, delegated=False)
        body = service.health()
        return ok(body, 503 if body["status"] == "unavailable" else 200)

    # -- spaces and files ---------------------------------------------------------------------
    @app.get("/v1/spaces")
    def list_spaces(request: Request, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.list_spaces(actor))

    @app.post("/v1/spaces/provision")
    def provision(request: Request, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.provision(actor))

    @app.get("/v1/spaces/{space_id}/entries")
    def entries(request: Request, space_id: str, actor=Depends(actor_dep)):
        only_query(request, {"path"})
        return ok(service.list_entries(actor, space_id, request.query_params.get("path")))

    @app.get("/v1/spaces/{space_id}/metadata")
    def metadata(request: Request, space_id: str, actor=Depends(actor_dep)):
        only_query(request, {"path"})
        return ok(service.metadata(actor, space_id, request.query_params.get("path")))

    @app.get("/v1/spaces/{space_id}/content")
    def read_content(request: Request, space_id: str, actor=Depends(actor_dep)):
        only_query(request, {"path"})
        reader = service.open_content(actor, space_id, request.query_params.get("path"))
        request_id = request.scope["state"]["request_id"]

        def body():
            try:
                yield from reader.chunks()
            except StorageError as exc:  # torn read or storage failure mid-stream: truncated
                log.warning(json.dumps({"event": "stream_aborted", "request_id": request_id, **exc.to_log()}))
                raise
            finally:
                reader.close()
        return StreamingResponse(body(), media_type="application/octet-stream",
                                 headers={"content-length": str(reader.meta["size"])})

    async def streamed(request: Request, limit: int, consume_fn):
        """Feed the request body to ``consume_fn(source)`` on a worker thread through a small
        bounded queue (bounded memory; nothing is buffered beyond 8 chunks). A body beyond
        ``limit`` or a client that goes away ends the source with an error."""
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > limit):
            raise StorageError("payload_too_large")
        chunks: queue.Queue = queue.Queue(maxsize=8)
        done = anyio.Event()
        end = object()

        def source():
            while True:
                item = chunks.get()
                if item is end:
                    return
                if isinstance(item, BaseException):
                    raise item
                yield item

        async def put(item) -> bool:
            while not done.is_set():
                try:
                    chunks.put_nowait(item)
                    return True
                except queue.Full:
                    await anyio.sleep(0.002)
            return False

        async def produce():
            total = 0
            try:
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > limit:
                        await put(StorageError("payload_too_large"))
                        return
                    if chunk and not await put(chunk):
                        return
                await put(end)
            except Exception as exc:  # noqa: BLE001 - client went away: abort the create
                await put(StorageError("operation_failed", f"upload_interrupted:{type(exc).__name__}"))

        result = {}

        async def consume(group):
            try:
                result["value"] = await anyio.to_thread.run_sync(lambda: consume_fn(source()))
            except Exception as exc:  # noqa: BLE001 - re-raised below
                result["error"] = exc
            finally:
                done.set()
                group.cancel_scope.cancel()  # stop reading a body nobody consumes

        async with anyio.create_task_group() as group:
            group.start_soon(produce)
            group.start_soon(consume, group)
        if "error" in result:
            raise result["error"]
        return result["value"]

    @app.put("/v1/spaces/{space_id}/content")
    async def create_content(request: Request, space_id: str):
        only_query(request, {"path"})
        actor = await anyio.to_thread.run_sync(actor_dep, request)
        value = await streamed(request, service.settings.max_put_bytes,
                               lambda source: service.create_file(actor, space_id, request.query_params.get("path"),
                                                                  source))
        return ok(value, 201)

    @app.post("/v1/spaces/{space_id}/operations")
    def operation(request: Request, space_id: str, body: OperationBody, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.operation(actor, space_id, dump(body)))

    # -- projects ------------------------------------------------------------------------------
    @app.get("/v1/projects")
    def list_projects(request: Request, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.list_projects(actor))

    @app.post("/v1/projects")
    def create_project(request: Request, body: ProjectCreate, actor=Depends(actor_dep)):
        only_query(request, set())
        project, created = service.create_project(actor, body.name, body.description,
                                                  request.headers.get("idempotency-key"))
        return ok(project, 201 if created else 200)

    @app.get("/v1/projects/{project_id}")
    def get_project(request: Request, project_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.get_project(actor, project_id))

    @app.patch("/v1/projects/{project_id}")
    def update_project(request: Request, project_id: str, body: ProjectUpdate, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.update_project(actor, project_id, body.name, body.description, body.expected_grants_version))

    # -- people (INT-2) ------------------------------------------------------------------------
    @app.get("/v1/people")
    def people(request: Request, actor=Depends(actor_dep)):
        params = request.query_params
        if set(params.keys()) - {"q", "username", "principal_id", "limit"} or any(
                len(params.getlist(k)) > 1 for k in params.keys() if k != "principal_id"):
            raise StorageError("invalid_request", "unexpected query parameter")
        limit = params.get("limit", "50")
        if not re.fullmatch(r"[0-9]{1,2}", limit):
            raise StorageError("invalid_request", "limit")
        ids = params.getlist("principal_id") or None
        return ok(service.people(actor, params.get("q"), params.get("username"), ids, int(limit)))

    @app.put("/v1/projects/{project_id}/members")
    def set_members(request: Request, project_id: str, body: MembersBody, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.set_members(actor, project_id, [dump(c) for c in body.changes], body.expected_grants_version))

    @app.post("/v1/projects/{project_id}/archive")
    def archive(request: Request, project_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.set_archived(actor, project_id, True))

    @app.post("/v1/projects/{project_id}/unarchive")
    def unarchive(request: Request, project_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.set_archived(actor, project_id, False))

    # -- shares --------------------------------------------------------------------------------
    @app.get("/v1/shares")
    def list_shares(request: Request, actor=Depends(actor_dep)):
        only_query(request, {"role"})
        return ok(service.list_shares(actor, request.query_params.get("role", "recipient")))

    @app.post("/v1/shares")
    def create_share(request: Request, body: ShareCreate, actor=Depends(actor_dep)):
        only_query(request, set())
        share, created = service.create_share(actor, body.space_id, dump(body.path) if body.path else None,
                                              body.recipient_principal_id,
                                              dump(body.expected_identity) if body.expected_identity else None,
                                              ref_id=body.ref_id)
        return ok(share, 201 if created else 200)

    @app.get("/v1/shares/{share_id}")
    def get_share(request: Request, share_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.get_share(actor, share_id))

    @app.delete("/v1/shares/{share_id}")
    def revoke_share(request: Request, share_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.revoke_share(actor, share_id))

    # -- references (RI-3c) ---------------------------------------------------------------------
    @app.post("/v1/refs")
    def create_ref(request: Request, body: RefCreate, actor=Depends(actor_dep)):
        only_query(request, set())
        ref, created = service.create_ref(actor, body.space_id, dump(body.path),
                                          dump(body.expected_identity) if body.expected_identity else None)
        return ok(ref, 201 if created else 200)

    @app.get("/v1/refs/{ref_id}")
    def get_ref(request: Request, ref_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.get_ref(actor, ref_id))

    @app.get("/v1/refs/{ref_id}/entries")
    def ref_entries(request: Request, ref_id: str, actor=Depends(actor_dep)):
        only_query(request, {"path"})
        return ok(service.ref_entries(actor, ref_id, request.query_params.get("path")))

    @app.get("/v1/refs/{ref_id}/metadata")
    def ref_metadata(request: Request, ref_id: str, actor=Depends(actor_dep)):
        only_query(request, {"path"})
        return ok(service.ref_metadata(actor, ref_id, request.query_params.get("path")))

    @app.get("/v1/refs/{ref_id}/content")
    def ref_content(request: Request, ref_id: str, actor=Depends(actor_dep)):
        only_query(request, {"path"})
        reader = service.open_ref_content(actor, ref_id, request.query_params.get("path"))
        request_id = request.scope["state"]["request_id"]

        def body():
            try:
                yield from reader.chunks()
            except StorageError as exc:
                log.warning(json.dumps({"event": "stream_aborted", "request_id": request_id, **exc.to_log()}))
                raise
            finally:
                reader.close()
        return StreamingResponse(body(), media_type="application/octet-stream",
                                 headers={"content-length": str(reader.meta["size"])})

    @app.post("/v1/refs/{ref_id}/operations")
    def ref_operation(request: Request, ref_id: str, body: RefOperation, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.ref_operation(actor, ref_id, dump(body)))

    @app.post("/v1/refs/{ref_id}/reconfirm")
    def reconfirm_ref(request: Request, ref_id: str, body: RefReconfirm, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.reconfirm_ref(actor, ref_id, dump(body.expected_identity), body.resume_shares))

    # -- trash (RI-3d) ------------------------------------------------------------------------------
    @app.post("/v1/trash")
    def trash_item(request: Request, body: TrashCreate, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.trash_item(actor, body.space_id, dump(body.path),
                                     dump(body.expected_identity) if body.expected_identity else None), 201)

    @app.get("/v1/trash")
    def list_trash(request: Request, actor=Depends(actor_dep)):
        only_query(request, {"space_id"})
        space_id = request.query_params.get("space_id")
        if not space_id or not re.fullmatch(SPACE, space_id):
            raise StorageError("invalid_request", "space_id")
        return ok(service.list_trash(actor, space_id))

    @app.post("/v1/trash/{trash_id}/restore")
    def restore_trash(request: Request, trash_id: str, body: Optional[TrashRestore] = None, actor=Depends(actor_dep)):
        only_query(request, set())
        body = body or TrashRestore()
        return ok(service.restore_trash(actor, trash_id, dump(body.target_path) if body.target_path else None,
                                        body.on_conflict))

    @app.delete("/v1/trash/{trash_id}")
    def purge_trash(request: Request, trash_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.purge_trash(actor, trash_id))

    # -- resumable uploads (RI-3d; tus 1.0.0 semantics) --------------------------------------------
    def upload_headers(doc: dict) -> dict:
        return {"tus-resumable": "1.0.0", "upload-offset": str(doc.get("offset", 0)),
                "upload-length": str(doc.get("length", 0))}

    @app.post("/v1/uploads")
    def create_upload(request: Request, body: UploadCreate, actor=Depends(actor_dep)):
        only_query(request, set())
        doc = service.uploads.create(actor, body.space_id, dump(body.path), dump(body.name), body.length,
                                     body.on_conflict, body.sha256)
        return JSONResponse(doc, status_code=201, headers=upload_headers(doc))

    @app.get("/v1/uploads")
    def list_uploads(request: Request, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.uploads.list(actor))

    @app.get("/v1/uploads/{upload_id}")
    def get_upload(request: Request, upload_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        doc = service.uploads.get(actor, upload_id)
        return JSONResponse(doc, headers=upload_headers(doc))

    @app.patch("/v1/uploads/{upload_id}")
    async def append_upload(request: Request, upload_id: str):
        only_query(request, set())
        actor = await anyio.to_thread.run_sync(actor_dep, request)
        if request.headers.get("content-type") != "application/offset+octet-stream":
            raise StorageError("invalid_request", "Content-Type must be application/offset+octet-stream")
        offset = request.headers.get("upload-offset", "")
        if not offset.isdigit():
            raise StorageError("invalid_request", "Upload-Offset")
        checksum = request.headers.get("upload-checksum")
        doc = await streamed(request, 1 << 50, lambda source: service.uploads.append(actor, upload_id, int(offset),
                                                                                     source, checksum))
        return JSONResponse(doc, headers=upload_headers(doc))

    @app.get("/v1/uploads/{upload_id}/prefix")
    def upload_prefix(request: Request, upload_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.uploads.prefix(actor, upload_id))

    @app.post("/v1/uploads/{upload_id}/complete")
    def complete_upload(request: Request, upload_id: str, body: Optional[UploadComplete] = None,
                        actor=Depends(actor_dep)):
        only_query(request, set())
        body = body or UploadComplete()
        return ok(service.uploads.complete(actor, upload_id, dump(body.name) if body.name else None, body.on_conflict))

    @app.delete("/v1/uploads/{upload_id}")
    def cancel_upload(request: Request, upload_id: str, actor=Depends(actor_dep)):
        only_query(request, set())
        return ok(service.uploads.cancel(actor, upload_id))

    # -- administration and events ---------------------------------------------------------------
    @app.post("/v1/principals/{principal_id}/status/invalidate")
    def invalidate(request: Request, principal_id: str, caller=Depends(caller_dep)):
        only_query(request, set())
        return ok(service.invalidate_status(caller, principal_id))

    @app.get("/v1/principals/{principal_id}/mount-plan")
    def mount_plan(request: Request, principal_id: str, caller=Depends(caller_dep)):
        only_query(request, {"application"})
        return ok(service.mount_plan(caller, principal_id, request.query_params.get("application")))

    @app.get("/v1/events")
    def events(request: Request, caller=Depends(caller_dep)):
        only_query(request, {"after", "limit"})
        limit = request.query_params.get("limit", "100")
        if not limit.isdigit():
            raise StorageError("invalid_request", "limit")
        return ok(service.events(caller, request.query_params.get("after"), int(limit)))

    return RequestContext(app)
