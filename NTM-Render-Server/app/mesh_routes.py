"""FastAPI surface for the mesh engine. Thin on purpose: all rules live in mesh_service.MeshService."""
from __future__ import annotations

import hashlib
import re
import time
from collections import deque
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from ntm_mesh.mesh import names
from ntm_mesh.mesh.defender import Defender
from ntm_mesh.mesh.names import ZoneBook

from .config import get_settings
from .database import get_database
from .mesh_service import MeshError, MeshService
from .security import require_admin, require_node

router = APIRouter(prefix="/api/v1")
node_router = APIRouter(prefix="/api/v1")           # token-scoped, unauthenticated-by-admin endpoints
_svc: MeshService | None = None
API_LOG: deque = deque(maxlen=400)                  # live API request feed (dashboard)
api_defender = Defender(max_conn_per_min=900, deny_threshold=12, window=60, block_seconds=300)
_broadcast = None                                   # set by main: async fn(payload)


def set_broadcaster(fn) -> None:
    global _broadcast
    _broadcast = fn


def mesh() -> MeshService:
    global _svc
    if _svc is None or _svc.path != get_settings().database_path:
        s = get_settings()
        _svc = MeshService(s.database_path, s.master_key_file, overlay_cidr=s.overlay_cidr,
                           dataset_ttl_hours=s.dataset_ttl_hours, legacy=get_database())
        _svc.ensure_backend()
    return _svc


def reset_mesh() -> None:
    global _svc
    _svc = None


def register_errors(app: FastAPI) -> None:
    @app.exception_handler(MeshError)
    async def _mesh_error(_: Request, exc: MeshError):
        return JSONResponse({"detail": str(exc)}, status_code=exc.status)


def audit(action: str, node_id: str | None = None, **details) -> None:
    get_database().event("admin", action, node_id, details)


A = [Depends(require_admin)]


# ---------------------------------------------------------------- models
class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=1, max_length=80)
    ttl_minutes: int = Field(default=30, ge=1, le=1440)


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: str = Field(min_length=8, max_length=128)
    name: str = Field(min_length=2, max_length=63)
    server_type: str = Field(default="other", pattern=r"^(cloud|private|local|virtual_machine|other)$")
    internal_address: str = Field(min_length=3, max_length=64)
    peer_port: int = Field(default=7443, ge=1, le=65535)
    requested_permissions: list[str] = Field(default_factory=list, max_length=20)
    csr_pem: str = Field(min_length=100, max_length=4000)
    identity_payload: dict


class ProofIn(BaseModel):
    signature: str = Field(min_length=20, max_length=200)


class TldIn(BaseModel):
    tld: str = Field(min_length=2, max_length=16)


class RecordIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=253)
    type: str = Field(default="A", pattern=r"^(A|AAAA|CNAME|TXT)$")
    value: str = Field(max_length=255)
    ttl: int = Field(default=300, ge=30, le=86400)


class RecordPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str | None = Field(default=None, max_length=255)
    ttl: int | None = Field(default=None, ge=30, le=86400)


class AssignIn(BaseModel):
    name: str = Field(max_length=253)
    node_id: str
    ttl: int = Field(default=300, ge=30, le=86400)


class ServiceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=63)
    node_id: str
    port: int = Field(ge=1, le=65535)
    domain: str | None = Field(default=None, max_length=253)


class TunnelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=63, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    from_node: str
    to_node: str
    listen_port: int = Field(ge=1, le=65535)
    target_port: int = Field(ge=1, le=65535)
    listen_host: str = "127.0.0.1"


class AclIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src: str
    dst: str
    port: int | None = Field(default=None, ge=1, le=65535)
    action: str = Field(pattern=r"^(allow|deny)$")
    expires_at: str | None = None
    note: str = Field(default="", max_length=200)


class EndpointIn(BaseModel):
    host: str
    port: int = Field(ge=1, le=65535)


class StorageIn(BaseModel):
    repo_id: str = Field(max_length=200)
    token: str = Field(min_length=10, max_length=300)


class EnabledIn(BaseModel):
    enabled: bool


class RollbackIn(BaseModel):
    version: int = Field(ge=1)


class SyncIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    dataset_version: int = 0
    dataset_state: str = ""
    dataset_error: str = ""
    hf_rev: str = ""
    events: list[dict] = Field(default_factory=list, max_length=500)
    metrics: dict = Field(default_factory=dict)
    task_results: list[dict] = Field(default_factory=list, max_length=20)


# ---------------------------------------------------------------- enrollment (token scoped)
@node_router.post("/enrollments", status_code=202)
def submit_enrollment(body: EnrollIn, request: Request, x_enroll_token: str | None = Header(default=None)):
    ip = request.client.host if request.client else ""
    res = mesh().submit_enrollment(x_enroll_token or "", body.model_dump(), ip)
    get_database().event("node", "enrollment.requested", body.node_id, {"request_id": res["request_id"], "name": body.name})
    return res


@node_router.post("/enrollments/{request_id}/verify")
def verify_enrollment(request_id: str, body: ProofIn, x_claim_secret: str = Header(default="")):
    res = mesh().verify_proof(request_id, x_claim_secret, body.signature)
    get_database().event("node", "enrollment.proof_verified", None, {"request_id": request_id})
    return res


@node_router.get("/enrollments/{request_id}/bundle")
def enrollment_bundle(request_id: str, x_claim_secret: str = Header(default="")):
    b = mesh().claim_bundle(request_id, x_claim_secret)
    if b is None:
        return JSONResponse({"status": "pending"}, status_code=202)
    get_database().event("node", "enrollment.bundle_claimed", b["node_id"], {})
    return b


@node_router.post("/node/sync")
async def node_sync(body: SyncIn, node=Depends(require_node)):
    from .features import accept_node_results, dispatch_node_jobs
    body_data = body.model_dump()
    results = body_data.pop("task_results", [])
    if isinstance(results, list): accept_node_results(node["id"], results)
    res = mesh().sync(node["id"], body_data)
    res["tasks"] = dispatch_node_jobs(node["id"])
    if _broadcast and body.events:
        await _broadcast({"type": "events", "events": body.events[:200], "reporter": node["id"]})
    if _broadcast:
        await _broadcast({"type": "node.sync", "node_id": node["id"], "ts": time.time()})
    return res


# ---------------------------------------------------------------- admin: tokens / enrollments / nodes
@router.post("/enroll-tokens", status_code=201, dependencies=A)
def create_token(body: TokenIn, request: Request):
    token, rec = mesh().create_enroll_token(body.label, body.ttl_minutes)
    base = (get_settings().public_url or str(request.base_url)).rstrip("/")
    audit("enroll_token.created", None, label=body.label, ttl=body.ttl_minutes)
    return {**rec, "token": token, "warning": "Shown once. Works for ONE enrollment request only.",
            "install_command": f"curl -fsSL {base}/api/v1/install.sh | NTM_ENROLL_TOKEN='{token}' NTM_NODE_NAME='<node-name>' NTM_ADVERTISE_HOST='<this-machine-ip>' sh",
            "join_command": f"ntm-mesh join --server {base} --token {token} --name <node-name> --advertise-host <this-machine-ip>"}


@router.get("/enroll-tokens", dependencies=A)
def list_tokens():
    return {"tokens": mesh().list_enroll_tokens()}


@router.delete("/enroll-tokens/{token_id}", dependencies=A)
def revoke_token(token_id: str):
    if not mesh().revoke_enroll_token(token_id):
        raise HTTPException(404, "Unused token not found")
    audit("enroll_token.revoked", None, id=token_id)
    return {"status": "revoked"}


@router.get("/enrollments", dependencies=A)
def list_enrollments(status: str | None = None):
    if status and status not in {"pending", "approved", "rejected"}:
        raise HTTPException(422, "invalid status")
    return {"enrollments": mesh().list_enrollments(status)}


@router.post("/enrollments/{request_id}/approve", dependencies=A)
def approve(request_id: str):
    res = mesh().approve(request_id, "admin")
    audit("enrollment.approved", res["node_id"], overlay_ip=res["overlay_ip"])
    return res


@router.post("/enrollments/{request_id}/reject", dependencies=A)
def reject(request_id: str):
    if not mesh().reject(request_id):
        raise HTTPException(404, "Pending enrollment not found")
    audit("enrollment.rejected", None, request_id=request_id)
    return {"status": "rejected"}


@router.get("/mesh/nodes", dependencies=A)
def mesh_nodes():
    return {"nodes": mesh().nodes()}


@router.post("/mesh/nodes/{node_id}/{action}", dependencies=A)
def node_action(node_id: str, action: str):
    status = {"quarantine": "quarantined", "restore": "active", "revoke": "revoked"}.get(action)
    if not status:
        raise HTTPException(422, "action must be quarantine, restore or revoke")
    mesh().set_node_status(node_id, status)
    audit(f"node.{action}", node_id)
    return {"status": status, "note": "Takes effect on each node at its next dataset sync; offline nodes keep the old dataset until it expires."}


@router.put("/mesh/nodes/{node_id}/endpoint", dependencies=A)
def node_endpoint(node_id: str, body: EndpointIn):
    mesh().update_endpoint(node_id, body.host, body.port)
    audit("node.endpoint", node_id, host=body.host, port=body.port)
    return {"status": "ok"}


@router.get("/mesh/info", dependencies=A)
def mesh_info():
    s = get_settings()
    m = mesh()
    return {**{k: v for k, v in m.public_info.items() if k != "ca_pem"}, "dataset_version": int(m.meta("dataset_version", "0")),
            "dataset_ttl_hours": s.dataset_ttl_hours, "storage": {"repo_id": m.meta("hf_repo", ""), "connected": m.ensure_backend() is not None},
            "limits": ["TCP only; no kernel TUN/overlay device", "application-layer firewall, not an OS firewall",
                       "revocation reaches offline nodes only when they sync or the dataset expires"]}


# ---------------------------------------------------------------- DNS
@router.get("/mesh/tlds", dependencies=A)
def get_tlds():
    return {"tlds": mesh().tlds(), "reserved_examples": sorted(names.RESERVED_TLDS)[:12]}


@router.post("/mesh/tlds", status_code=201, dependencies=A)
def add_tld(body: TldIn):
    t = mesh().add_tld(body.tld)
    audit("dns.tld.added", None, tld=t)
    return {"tld": t}


@router.delete("/mesh/tlds/{tld}", dependencies=A)
def del_tld(tld: str):
    mesh().remove_tld(tld)
    audit("dns.tld.removed", None, tld=tld)
    return {"status": "deleted"}


@router.get("/mesh/dns", dependencies=A)
def get_records():
    return {"records": mesh().records()}


@router.post("/mesh/dns", status_code=201, dependencies=A)
def add_record(body: RecordIn):
    r = mesh().add_record(body.name, body.type, body.value, body.ttl)
    audit("dns.record.added", None, name=r["name"], type=r["type"])
    return r


@router.patch("/mesh/dns/{rec_id}", dependencies=A)
def patch_record(rec_id: str, body: RecordPatch):
    mesh().update_record(rec_id, body.value, body.ttl)
    audit("dns.record.updated", None, id=rec_id)
    return {"status": "ok"}


@router.delete("/mesh/dns/{rec_id}", dependencies=A)
def del_record(rec_id: str):
    mesh().delete_record(rec_id)
    audit("dns.record.deleted", None, id=rec_id)
    return {"status": "deleted"}


@router.post("/mesh/dns/assign", status_code=201, dependencies=A)
def assign_domain(body: AssignIn):
    r = mesh().assign_domain(body.name, body.node_id, body.ttl)
    audit("dns.assign", body.node_id, name=r["name"])
    return r


@router.get("/mesh/dns/resolve", dependencies=A)
def test_resolution(name: str, type: str = "A"):
    m = mesh()
    parts = m._payload_parts()
    ans = ZoneBook(parts["tlds"], parts["records"]).resolve(name, type.upper())
    return {"name": name, "rcode": ans.rcode, "answers": [{"name": n, "type": t, "ttl": ttl, "value": v} for n, t, ttl, v in ans.records]}


# ---------------------------------------------------------------- services, tunnels, ACL
@router.get("/mesh/services", dependencies=A)
def get_services():
    return {"services": mesh().services()}


@router.post("/mesh/services", status_code=201, dependencies=A)
def add_service(body: ServiceIn):
    r = mesh().add_service(body.name, body.node_id, body.port, body.domain)
    audit("service.created", body.node_id, name=r["name"])
    return r


@router.post("/mesh/services/{sid}/enabled", dependencies=A)
def service_enabled(sid: str, body: EnabledIn):
    mesh().set_service_enabled(sid, body.enabled)
    audit("service.toggled", None, id=sid, enabled=body.enabled)
    return {"status": "ok"}


@router.delete("/mesh/services/{sid}", dependencies=A)
def del_service(sid: str):
    mesh().delete_service(sid)
    audit("service.deleted", None, id=sid)
    return {"status": "deleted"}


@router.get("/mesh/tunnels", dependencies=A)
def get_tunnels():
    return {"tunnels": mesh().tunnels()}


@router.post("/mesh/tunnels", status_code=201, dependencies=A)
def add_tunnel(body: TunnelIn):
    r = mesh().add_tunnel(body.name, body.from_node, body.to_node, body.listen_port, body.target_port, body.listen_host)
    audit("tunnel.created", body.from_node, name=r["name"], to=body.to_node)
    return {**r, "note": "An allow rule for this exact path was added automatically; nodes apply it at next sync."}


@router.post("/mesh/tunnels/{tid}/enabled", dependencies=A)
def tunnel_enabled(tid: str, body: EnabledIn):
    mesh().set_tunnel_enabled(tid, body.enabled)
    audit("tunnel.toggled", None, id=tid, enabled=body.enabled)
    return {"status": "ok"}


@router.delete("/mesh/tunnels/{tid}", dependencies=A)
def del_tunnel(tid: str):
    mesh().delete_tunnel(tid)
    audit("tunnel.deleted", None, id=tid)
    return {"status": "deleted"}


@router.get("/mesh/acl", dependencies=A)
def get_acl():
    return {"default": "deny", "rules": mesh().acl()}


@router.post("/mesh/acl", status_code=201, dependencies=A)
def add_acl(body: AclIn):
    r = mesh().add_acl(body.src, body.dst, body.port, body.action, body.expires_at, body.note)
    audit("acl.created", None, action=body.action)
    return r


@router.delete("/mesh/acl/{rid}", dependencies=A)
def del_acl(rid: str):
    mesh().delete_acl(rid)
    audit("acl.deleted", None, id=rid)
    return {"status": "deleted"}


# ---------------------------------------------------------------- dataset / storage
@router.get("/mesh/dataset", dependencies=A)
def dataset_history():
    m = mesh()
    return {"current": int(m.meta("dataset_version", "0")), "history": m.history(),
            "nodes": [{"name": n["name"], "version": n["dataset_version"], "state": n["dataset_state"], "error": n["dataset_error"],
                       "online": n["online"]} for n in m.nodes()]}


@router.post("/mesh/dataset/publish", dependencies=A)
def dataset_publish():
    v = mesh().publish("manual publish")
    audit("dataset.published", None, version=v)
    return {"version": v}


@router.post("/mesh/dataset/rollback", dependencies=A)
def dataset_rollback(body: RollbackIn):
    v = mesh().rollback(body.version)
    audit("dataset.rollback", None, to=body.version, new_version=v)
    return {"version": v}


@router.get("/mesh/storage", dependencies=A)
def storage_status():
    m = mesh()
    connected=m.ensure_backend() is not None
    info=m.mailbox_info() if connected else None
    return {"repo_id": m.meta("hf_repo", ""), "connected": connected,
            "segments_ingested": len(m.q("SELECT 1 FROM mesh_segments")),
            "mailbox": {"enabled":connected,"public_key":info.get("controller_mailbox_pub") if info else None,
                        "path":"mailbox/controller.json","description":"Dataset mailbox encryption public key; no private key/token included"}}


@router.put("/mesh/storage", dependencies=A)
def storage_set(body: StorageIn):
    try:
        res = mesh().configure_storage(body.repo_id.strip(), body.token.strip())
    except MeshError:
        raise
    except Exception as exc:
        raise HTTPException(502, f"Could not reach Hugging Face with this token/repo ({type(exc).__name__}). Check the token has WRITE access.")
    audit("storage.configured", None, repo=body.repo_id)
    return {**res, "note": "Controller-only HF credentials. Mailbox enrollment is available through the private Dataset; notebook nodes use their own repo-scoped Dataset token stored as a runtime secret."}


@router.delete("/mesh/storage", dependencies=A)
def storage_clear():
    mesh().clear_storage()
    audit("storage.cleared")
    return {"status": "cleared"}


@router.post("/mesh/storage/pull", dependencies=A)
def storage_pull():
    return mesh().pull_remote()


# ---------------------------------------------------------------- telemetry
@router.get("/mesh/stats", dependencies=A)
def mesh_stats(window: int = 3600):
    return mesh().stats(max(60, min(window, 86400 * 7)))


@router.get("/mesh/events", dependencies=A)
def mesh_events(limit: int = 200, since: float | None = None):
    return {"events": mesh().recent_events(max(1, min(limit, 1000)), since)}


@router.get("/mesh/topology", dependencies=A)
def topology(window: int = 900):
    m = mesh()
    return {"nodes": [{"id": n["node_id"], "name": n["name"], "overlay_ip": n["overlay_ip"], "status": n["status"], "online": n["online"],
                       "provider": n["metrics"].get("provider", "unknown"), "runtime": n["metrics"].get("runtime", "unknown"),
                       "capabilities": n["metrics"].get("capabilities", []), "last_seen": n["last_seen"],
                       "metrics": {k: n["metrics"].get(k) for k in ("active_sessions", "bytes_total", "throughput_bps", "bindings", "storage", "peers", "defender", "dns_queries", "spooled")},
                       "dataset_version": n["dataset_version"], "dataset_state": n["dataset_state"]} for n in m.nodes()],
            "links": m.links(max(60, min(window, 86400))),
            "tunnels": [{"id": t["id"], "name": t["name"], "from": t["from_node"], "to": t["to_node"], "enabled": bool(t["enabled"])} for t in m.tunnels()],
            "server_time": time.time()}


@router.get("/mesh/alerts", dependencies=A)
def get_alerts(status: str | None = None):
    return {"alerts": mesh().alerts(status)}


@router.post("/mesh/alerts/{aid}/ack", dependencies=A)
def ack_alert(aid: str):
    mesh().ack_alert(aid)
    audit("alert.acknowledged", None, id=aid)
    return {"status": "acknowledged"}


@router.get("/mesh/defender", dependencies=A)
def defender_state():
    return api_defender.snapshot()


@router.post("/mesh/defender/unblock", dependencies=A)
def defender_unblock(source: str):
    return {"unblocked": api_defender.unblock(source)}


@router.get("/mesh/api-requests", dependencies=A)
def api_requests(limit: int = 200):
    return {"requests": list(API_LOG)[-max(1, min(limit, 400)):][::-1]}


@router.get("/mesh/api-map", dependencies=A)
def api_map(request: Request):
    """The FastAPI route table, for the dashboard's API panel."""
    out = []
    for r in request.app.routes:
        methods = getattr(r, "methods", None)
        path = getattr(r, "path", "")
        if not methods or not path.startswith("/api/"):
            continue
        try:
            deps = " ".join(getattr(d.call, "__name__", "") for d in r.dependant.dependencies)
        except AttributeError:
            deps = ""
        auth = "admin" if "require_admin" in deps else "node" if "require_node" in deps else "token" if "enroll" in path else "public"
        for m in sorted(methods - {"HEAD", "OPTIONS"}):
            out.append({"method": m, "path": path, "auth": auth})
    return {"routes": sorted(out, key=lambda x: (x["path"], x["method"]))}


# ---------------------------------------------------------------- installer (served to joining machines)
def _wheel() -> Path | None:
    for d in (Path("dist"), Path("../release-artifacts"), Path("release-artifacts")):
        if d.is_dir():
            w = sorted(d.glob("ntm_mesh-*.whl"))
            if w:
                return w[-1]
    return None


@node_router.get("/dist/{name}", include_in_schema=False)
def dist(name: str):
    w = _wheel()
    if not w or name != w.name or not re.fullmatch(r"[A-Za-z0-9._-]+\.whl", name):
        raise HTTPException(404, "not found")
    return FileResponse(w, media_type="application/octet-stream")


@node_router.get("/install.sh", response_class=PlainTextResponse, include_in_schema=False)
def install_script(request: Request):
    w = _wheel()
    if not w:
        raise HTTPException(503, "Library wheel not available on this controller")
    base = (get_settings().public_url or str(request.base_url)).rstrip("/")
    digest = hashlib.sha256(w.read_bytes()).hexdigest()
    return f"""#!/bin/sh
# NTM Mesh node installer. Needs: python3 >= 3.12, curl. The enrollment token is read from the environment.
set -eu
: "${{NTM_ENROLL_TOKEN:?set NTM_ENROLL_TOKEN}}" "${{NTM_NODE_NAME:?set NTM_NODE_NAME}}" "${{NTM_ADVERTISE_HOST:?set NTM_ADVERTISE_HOST}}"
SERVER="{base}"
HOME_DIR="${{NTM_HOME:-$HOME/.config/ntm}}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$SERVER/api/v1/dist/{w.name}" -o "$TMP/{w.name}"
echo "{digest}  $TMP/{w.name}" | sha256sum -c - >/dev/null || {{ echo "wheel checksum mismatch - aborting"; exit 1; }}
python3 -c 'import sys; sys.exit(sys.version_info < (3,12))' || {{ echo "Python 3.12+ required"; exit 1; }}
python3 -m venv "$HOME/.ntm-venv"
"$HOME/.ntm-venv/bin/pip" install --quiet "$TMP/{w.name}"
"$HOME/.ntm-venv/bin/ntm-mesh" join --server "$SERVER" --token "$NTM_ENROLL_TOKEN" --name "$NTM_NODE_NAME" --advertise-host "$NTM_ADVERTISE_HOST" --home "$HOME_DIR"
echo "Request sent. After the administrator approves it, start the node with:"
echo "  $HOME/.ntm-venv/bin/ntm-mesh run --home $HOME_DIR"
"""


# ---------------------------------------------------------------- request classification (controller-side defender)
def classify_request(ip: str, method: str, path: str, status: int, has_node: bool, has_enroll: bool) -> dict | None:
    """Return a feed entry for the dashboard; admin dashboard polling is not logged."""
    if status < 400 and method == "GET" and not has_node and not has_enroll and not path.startswith("/api/v1/install"):
        return None
    if status in (401, 403):
        verdict, reason = "denied", "credentials missing or invalid"
    elif status == 429:
        verdict, reason = "blocked", "rate limit"
    elif status == 404 and path.startswith("/api/"):
        verdict, reason = "suspicious", "probing unknown API path"
    elif status in (400, 413, 422):
        verdict, reason = "suspicious", "malformed request"
    elif status >= 500:
        verdict, reason = "denied", "server error"
    else:
        verdict, reason = "accepted", "ok"
    return {"ts": time.time(), "ip": ip, "method": method, "path": path[:120], "status": status, "verdict": verdict,
            "reason": reason, "actor": "node" if has_node else "enroll-token" if has_enroll else "admin/anon"}
