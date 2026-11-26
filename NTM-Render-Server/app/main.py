"""NTM Mesh Controller - FastAPI control plane + live dashboard feed."""
import asyncio
import hmac
import json
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import mesh_routes
from .config import get_settings
from .database import get_database
from .features import router as features_router
from .mesh_routes import API_LOG, api_defender, classify_request, mesh, node_router, register_errors, router as mesh_router
from .schemas import Heartbeat, NodeCreate, NodeUpdate
from .security import digest_secret, new_secret, require_admin, require_node

log = logging.getLogger("ntm.controller")
settings = get_settings()
LOOPBACK = {"127.0.0.1", "::1", "testclient", "localhost"}


class WebSocketHub:
    def __init__(self):
        self.clients: set = set()

    def disconnect(self, ws) -> None:
        self.clients.discard(ws)

    async def broadcast(self, payload: dict) -> None:
        dead = set()
        text = json.dumps(payload, ensure_ascii=False, default=str)
        for ws in tuple(self.clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.add(ws)
        self.clients.difference_update(dead)


realtime = WebSocketHub()
mesh_routes.set_broadcaster(realtime.broadcast)


async def maintenance() -> None:
    """Replays what nodes stored while we were closed, then keeps pulling; keeps the signed dataset from lapsing."""
    first, last_refresh = True, time.time()
    while True:
        try:
            if mesh().ensure_backend():
                res = await asyncio.to_thread(mesh().pull_remote)
                mailbox = await asyncio.to_thread(mesh().process_mailbox)
                dataset_transport = await asyncio.to_thread(mesh().process_dataset_transport)
                if res.get("events") or first:
                    await realtime.broadcast({"type": "storage.replayed", **res})
                if mailbox.get("processed"):
                    await realtime.broadcast({"type": "mailbox.processed", **mailbox})
                if dataset_transport.get("status_reports") or dataset_transport.get("task_results"):
                    await realtime.broadcast({"type": "dataset.transport", **dataset_transport})
            first = False
            if time.time() - last_refresh > settings.dataset_ttl_hours * 3600 / 3:
                await asyncio.to_thread(mesh().refresh_expiry)
                last_refresh = time.time()
        except Exception as exc:                      # never let the loop die
            log.warning("maintenance error: %s", type(exc).__name__)
        await asyncio.sleep(settings.storage_pull_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.production and not settings.admin_token:
        raise RuntimeError("NTM_ADMIN_TOKEN must be configured in production")
    get_database()
    mesh()
    task = asyncio.create_task(maintenance())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(
    title=settings.app_name,
    description="NTM Mesh controller: enrollment, private DNS, tunnels, ACL, signed network dataset, telemetry.",
    version="0.5.0",
    docs_url="/docs" if settings.docs_enabled else None,
    redoc_url="/redoc" if settings.docs_enabled else None,
    openapi_url="/openapi.json" if settings.docs_enabled else None,
    lifespan=lifespan,
)
register_errors(app)
app.include_router(features_router)
app.include_router(mesh_router)
app.include_router(node_router)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
if settings.allowed_hosts:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)


@app.websocket("/ws/status")
async def status_socket(websocket: WebSocket):
    remote=(websocket.client.host if websocket.client else "unknown") not in LOOPBACK
    forwarded=(websocket.headers.get("x-forwarded-proto","").lower()=="https")
    if settings.production and remote and websocket.url.scheme!="wss" and not forwarded:
        await websocket.close(code=4403); return
    await websocket.accept()
    try:
        # Authenticate with the first frame; never place credentials in URL/query strings.
        supplied = await asyncio.wait_for(websocket.receive_text(), 10)
        if not settings.admin_token or not hmac.compare_digest(supplied, settings.admin_token):
            await websocket.close(code=4401)
            return
        realtime.clients.add(websocket)
        await websocket.send_json({"type": "authenticated"})
        while True:
            await websocket.receive_text()
    except (WebSocketDisconnect, asyncio.TimeoutError):
        realtime.disconnect(websocket)


@app.middleware("http")
async def guard_and_observe(request: Request, call_next):
    ip = request.client.host if request.client else "unknown"
    path = request.url.path
    exempt = ip in LOOPBACK
    forwarded_proto=request.headers.get("x-forwarded-proto","").lower()
    secure=request.url.scheme=="https" or forwarded_proto=="https"
    if settings.production and not exempt and not secure:
        return JSONResponse({"detail":"HTTPS is required for remote access"},status_code=400)
    if not exempt:
        ok, why = api_defender.admit(ip)
        if not ok:
            entry = classify_request(ip, request.method, path, 429, False, False)
            entry.update(reason=why)
            API_LOG.append(entry)
            await realtime.broadcast({"type": "api", **entry})
            return JSONResponse({"detail": "Too many requests"}, status_code=429)
    response = await call_next(request)
    status = response.status_code
    has_node, has_enroll = "x-node-token" in request.headers, "x-enroll-token" in request.headers
    if not exempt and status >= 400:
        api_defender.note(ip, "denied" if status in (401, 403) else "suspicious")
    entry = classify_request(ip, request.method, path, status, has_node, has_enroll)
    if entry and path.startswith(("/api/", "/ws")):
        API_LOG.append(entry)
        await realtime.broadcast({"type": "api", **entry})
        try:
            mesh().ingest([{"id": uuid4().hex, "ts": entry["ts"], "src": ip, "dst": "controller", "kind": "api",
                            "verdict": entry["verdict"], "reason": f"{entry['method']} {entry['path']} -> {status}: {entry['reason']}",
                            "detail": {"status": status, "actor": entry["actor"]}}], "controller")
        except Exception:
            pass
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    websocket_scheme="wss:" if secure else "ws:"
    response.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                   f"connect-src 'self' {websocket_scheme}; img-src 'self' data:; frame-ancestors 'none'")
    if secure: response.headers["Strict-Transport-Security"]="max-age=31536000; includeSubDomains"
    return response


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse("app/static/index.html", media_type="text/html")


@app.get("/health")
def health():
    return {"status": "ok", "service": settings.app_name, "time": datetime.now(timezone.utc).isoformat()}


@app.get("/api/v1/overview", dependencies=[Depends(require_admin)])
def overview():
    m = mesh()
    nodes = m.nodes()
    legacy = get_database().list_nodes(include_revoked=True)
    mesh_ids = {n["id"] for n in nodes}
    legacy_only = [n for n in legacy if n["id"] not in mesh_ids]
    timeout = settings.heartbeat_timeout_seconds
    now = time.time()
    legacy_active = [n for n in legacy_only if not n["revoked"]]
    def is_online_legacy(n):
        try:
            seen = datetime.fromisoformat(n["last_seen"]).timestamp() if n["last_seen"] else 0
            return bool(seen) and now - seen <= timeout
        except (TypeError, ValueError):
            return False
    legacy_online = sum(is_online_legacy(n) for n in legacy_active)
    return {"nodes_total": len(nodes) + len(legacy_only),
            "nodes_active": sum(n["status"] == "active" for n in nodes) + len(legacy_active),
            "nodes_online": sum(n["online"] for n in nodes) + legacy_online,
            "nodes_offline": sum(n["status"] == "active" and not n["online"] for n in nodes) + len(legacy_active) - legacy_online,
            "nodes_revoked": sum(n["status"] == "revoked" for n in nodes) + sum(n["revoked"] for n in legacy_only),
            "nodes_quarantined": sum(n["status"] == "quarantined" for n in nodes),
            "legacy_nodes": len(legacy), "heartbeat_timeout_seconds": timeout, "dataset_version": int(m.meta("dataset_version", "0")),
            "storage_connected": m.ensure_backend() is not None}


# ------------------------------------------------------------ legacy node API (kept for existing agents / tooling)
@app.post("/api/v1/nodes", status_code=201, dependencies=[Depends(require_admin)])
def create_node(payload: NodeCreate):
    db = get_database()
    if any(n["name"].lower() == payload.name.lower() for n in db.list_nodes(include_revoked=True)):
        raise HTTPException(409, "A node with this name already exists")
    token = new_secret("ntmnode")
    node_id = str(uuid4())
    db.create_node({"id": node_id, **payload.model_dump(), "token_hash": digest_secret(token)})
    return {"node": db.get_node(node_id), "node_token": token, "warning": "Save this token now. It is shown only once."}


@app.get("/api/v1/nodes", dependencies=[Depends(require_admin)])
def list_nodes(include_revoked: bool = False):
    return {"nodes": get_database().list_nodes(include_revoked=include_revoked)}


@app.get("/api/v1/nodes/{node_id}", dependencies=[Depends(require_admin)])
def get_node(node_id: str):
    node = get_database().get_node(node_id)
    if not node:
        raise HTTPException(404, "Node not found")
    return node


@app.patch("/api/v1/nodes/{node_id}", dependencies=[Depends(require_admin)])
def update_node(node_id: str, payload: NodeUpdate):
    node = get_database().update_node(node_id, payload.model_dump(exclude_unset=True))
    if not node:
        raise HTTPException(404, "Active node not found")
    return node


@app.post("/api/v1/nodes/{node_id}/rotate-token", dependencies=[Depends(require_admin)])
def rotate_node_token(node_id: str):
    token = new_secret("ntmnode")
    if not get_database().rotate_token(node_id, digest_secret(token)):
        raise HTTPException(404, "Active node not found")
    return {"node_id": node_id, "node_token": token, "warning": "The previous token is now invalid. Shown only once."}


@app.delete("/api/v1/nodes/{node_id}", dependencies=[Depends(require_admin)])
def revoke_node(node_id: str):
    if not get_database().revoke_node(node_id):
        raise HTTPException(404, "Active node not found")
    try:
        mesh().set_node_status(node_id, "revoked")
    except Exception:
        pass
    return {"status": "revoked", "node_id": node_id}


@app.post("/api/v1/nodes/heartbeat")
async def node_heartbeat(payload: Heartbeat, request: Request, node=Depends(require_node)):
    ip = request.client.host if request.client else ""
    get_database().heartbeat(node["id"], ip, payload.metadata)
    return {"status": "accepted", "node_id": node["id"], "server_time": datetime.now(timezone.utc).isoformat()}


@app.get("/api/v1/events", dependencies=[Depends(require_admin)])
def audit_events(limit: int = 100):
    if not 1 <= limit <= 500:
        raise HTTPException(422, "limit must be between 1 and 500")
    return {"events": get_database().events(limit)}


@app.get("/api/v1/me")
def node_identity(node=Depends(require_node)):
    return {"id": node["id"], "name": node["name"], "role": node["role"], "revoked": node["revoked"]}
