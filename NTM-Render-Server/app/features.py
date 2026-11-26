"""Integrated NTM naming, messaging, file vault and controlled job queue."""
import hashlib, json, re, sqlite3, uuid, os
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets
from .security import get_master_key
from pydantic import BaseModel, Field
from .config import get_settings
from .database import get_database
from .security import require_admin, require_node

router = APIRouter(prefix="/api/v1")
NAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ntm$")

def now(): return datetime.now(timezone.utc).isoformat()

def encrypt_blob(data: bytes, file_id: str) -> bytes:
    nonce=secrets.token_bytes(12)
    return b"NTMF1"+nonce+AESGCM(get_master_key()).encrypt(nonce,data,file_id.encode())

def decrypt_blob(blob: bytes, file_id: str) -> bytes:
    if not blob.startswith(b"NTMF1") or len(blob)<33: raise HTTPException(500,"Encrypted file format invalid")
    try: return AESGCM(get_master_key()).decrypt(blob[5:17],blob[17:],file_id.encode())
    except Exception: raise HTTPException(500,"Stored file authentication failed")
@contextmanager
def conn():
    path = Path(get_settings().database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(path), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS ntm_names(name TEXT PRIMARY KEY, node_id TEXT NOT NULL, service TEXT NOT NULL DEFAULT '', endpoint_host TEXT NOT NULL DEFAULT '', endpoint_port INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, FOREIGN KEY(node_id) REFERENCES nodes(id));
        CREATE INDEX IF NOT EXISTS idx_ntm_names_node ON ntm_names(node_id);
        CREATE TABLE IF NOT EXISTS ntm_messages(id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, recipient_id TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL, acknowledged_at TEXT, FOREIGN KEY(sender_id) REFERENCES nodes(id), FOREIGN KEY(recipient_id) REFERENCES nodes(id));
        CREATE INDEX IF NOT EXISTS idx_ntm_msg_recipient ON ntm_messages(recipient_id, created_at);
        CREATE TABLE IF NOT EXISTS ntm_files(id TEXT PRIMARY KEY, filename TEXT NOT NULL, stored_name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, owner_id TEXT, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ntm_jobs(id TEXT PRIMARY KEY, task_type TEXT NOT NULL, target_node TEXT, payload TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, result TEXT);
        """)
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

class NameCreate(BaseModel):
    name: str = Field(min_length=6, max_length=253)
    node_id: str
    service: str = Field(default="", max_length=80)
    endpoint_host: str = Field(default="", max_length=253)
    endpoint_port: int | None = Field(default=None, ge=1, le=65535)
class NameUpdate(BaseModel):
    node_id: str | None = None
    service: str | None = Field(default=None, max_length=80)
    endpoint_host: str | None = Field(default=None, max_length=253)
    endpoint_port: int | None = Field(default=None, ge=1, le=65535)
class MessageCreate(BaseModel):
    recipient_id: str
    payload: dict = Field(max_length=64)
class JobCreate(BaseModel):
    task_type: str = Field(pattern=r"^[a-z][a-z0-9_.-]{1,63}$")
    target_node: str | None = None
    payload: dict = Field(default_factory=dict, max_length=64)

@router.post("/names", status_code=201, dependencies=[Depends(require_admin)])
def create_name(body: NameCreate):
    name=body.name.strip().lower().rstrip(".")
    if not NAME_RE.fullmatch(name): raise HTTPException(422,"Invalid .ntm name")
    db=get_database(); node=db.get_node(body.node_id)
    if not node or node["revoked"]: raise HTTPException(404,"Active node not found")
    with conn() as c:
        try:
            c.execute("INSERT INTO ntm_names VALUES(?,?,?,?,?,?,?)",(name,body.node_id,body.service,body.endpoint_host,body.endpoint_port,now(),now()))
        except sqlite3.IntegrityError: raise HTTPException(409,"Name already registered or invalid device")
    db.event("admin","name.created",body.node_id,{"name":name})
    return {"name":name,"node_id":body.node_id,"service":body.service,"endpoint_host":body.endpoint_host,"endpoint_port":body.endpoint_port}

@router.get("/names", dependencies=[Depends(require_admin)])
def list_names():
    with conn() as c: rows=c.execute("SELECT n.*, d.name AS device_name, d.last_ip, d.revoked FROM ntm_names n JOIN nodes d ON d.id=n.node_id ORDER BY n.name").fetchall()
    return {"names":[dict(r) for r in rows]}

@router.get("/names/{name}")
def resolve_name(name: str, node=Depends(require_node)):
    name=name.lower().rstrip(".")
    if not NAME_RE.fullmatch(name): raise HTTPException(422,"Invalid .ntm name")
    with conn() as c: row=c.execute("SELECT n.*,d.last_ip,d.revoked,d.last_seen FROM ntm_names n JOIN nodes d ON d.id=n.node_id WHERE n.name=?",(name,)).fetchone()
    if not row or row["revoked"]: raise HTTPException(404,"Unknown or unavailable NTM name")
    host=row["endpoint_host"] or row["last_ip"]
    return {"name":name,"node_id":row["node_id"],"service":row["service"],"endpoint":{"host":host,"port":row["endpoint_port"]},"last_seen":row["last_seen"],"available":bool(row["last_seen"])}

@router.patch("/names/{name}", dependencies=[Depends(require_admin)])
def update_name(name: str, body: NameUpdate):
    key=name.lower().rstrip(".")
    if not NAME_RE.fullmatch(key): raise HTTPException(422,"Invalid .ntm name")
    fields=body.model_dump(exclude_unset=True)
    if "node_id" in fields:
        target=get_database().get_node(fields["node_id"])
        if not target or target["revoked"]: raise HTTPException(404,"Active node not found")
    if not fields: raise HTTPException(400,"No fields supplied")
    fields["updated_at"]=now()
    with conn() as c:
        cur=c.execute("UPDATE ntm_names SET "+",".join(f"{k}=?" for k in fields)+" WHERE name=?",(*fields.values(),key))
        if not cur.rowcount: raise HTTPException(404,"Name not found")
        row=c.execute("SELECT * FROM ntm_names WHERE name=?",(key,)).fetchone()
    get_database().event("admin","name.updated",row["node_id"],{"name":key,"fields":list(fields)})
    return dict(row)

@router.delete("/names/{name}", dependencies=[Depends(require_admin)])
def delete_name(name: str):
    with conn() as c: cur=c.execute("DELETE FROM ntm_names WHERE name=?",(name.lower().rstrip("."),))
    if not cur.rowcount: raise HTTPException(404,"Name not found")
    get_database().event("admin","name.deleted",details={"name":name})
    return {"status":"deleted","name":name}

@router.post("/messages", status_code=202)
def send_message(body: MessageCreate, node=Depends(require_node)):
    target=get_database().get_node(body.recipient_id)
    if not target or target["revoked"]: raise HTTPException(404,"Recipient unavailable")
    raw=json.dumps(body.payload,ensure_ascii=False)
    if len(raw.encode())>65536: raise HTTPException(413,"Message too large")
    mid=str(uuid.uuid4())
    with conn() as c: c.execute("INSERT INTO ntm_messages(id,sender_id,recipient_id,payload,created_at) VALUES(?,?,?,?,?)",(mid,node["id"],body.recipient_id,raw,now()))
    return {"message_id":mid,"status":"queued"}

@router.get("/messages/inbox")
def inbox(limit: int=50,node=Depends(require_node)):
    if not 1<=limit<=200: raise HTTPException(422,"limit must be 1..200")
    with conn() as c: rows=c.execute("SELECT * FROM ntm_messages WHERE recipient_id=? AND acknowledged_at IS NULL ORDER BY created_at LIMIT ?",(node["id"],limit)).fetchall()
    return {"messages":[{**dict(r),"payload":json.loads(r["payload"])} for r in rows]}

@router.post("/messages/{message_id}/ack")
def ack_message(message_id: str,node=Depends(require_node)):
    with conn() as c: cur=c.execute("UPDATE ntm_messages SET acknowledged_at=? WHERE id=? AND recipient_id=? AND acknowledged_at IS NULL",(now(),message_id,node["id"]))
    if not cur.rowcount: raise HTTPException(404,"Message not found or already acknowledged")
    return {"status":"acknowledged","message_id":message_id}

@router.put("/files/{filename}")
async def upload_file(filename: str, request: Request, node=Depends(require_node)):
    safe=Path(filename).name
    if safe!=filename or "/" in filename or "\\" in filename or safe in (".","..") or len(safe)>180: raise HTTPException(400,"Unsafe filename")
    cfg=get_settings(); limit=getattr(cfg,"max_file_size",50*1024*1024)
    declared=request.headers.get("content-length")
    if declared and (not declared.isdigit() or int(declared)>limit): raise HTTPException(413,"File exceeds configured limit")
    file_id=str(uuid.uuid4()); digest=hashlib.sha256(); total=0
    root=Path(getattr(cfg,"file_storage_dir",str(Path(cfg.database_path).parent/"files"))).resolve(); root.mkdir(parents=True,exist_ok=True)
    stored=f"{file_id}.blob"; temp=root/f".{stored}.tmp"; final=root/stored
    try:
        fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as stream:
            async for chunk in request.stream():
                total += len(chunk)
                if total>limit: raise HTTPException(413,"File exceeds configured limit")
                digest.update(chunk); stream.write(chunk)
        if total==0: raise HTTPException(400,"File is empty")
        plaintext=temp.read_bytes()
        temp.write_bytes(encrypt_blob(plaintext,file_id)); temp.replace(final)
        with conn() as c: c.execute("INSERT INTO ntm_files VALUES(?,?,?,?,?,?,?)",(file_id,safe,stored,total,digest.hexdigest(),node["id"],now()))
    except Exception:
        temp.unlink(missing_ok=True); final.unlink(missing_ok=True); raise
    return {"file_id":file_id,"filename":safe,"size":total,"sha256":digest.hexdigest()}

@router.get("/files", dependencies=[Depends(require_admin)])
def list_files():
    with conn() as c: rows=c.execute("SELECT id,filename,size,sha256,owner_id,created_at FROM ntm_files ORDER BY created_at DESC").fetchall()
    return {"files":[dict(r) for r in rows]}

@router.get("/files/{file_id}")
def download_file(file_id: str,node=Depends(require_node)):
    with conn() as c: row=c.execute("SELECT * FROM ntm_files WHERE id=?",(file_id,)).fetchone()
    if not row: raise HTTPException(404,"File not found")
    if row["owner_id"] != node["id"]: raise HTTPException(403,"File belongs to another device")
    cfg=get_settings(); root=Path(getattr(cfg,"file_storage_dir",str(Path(cfg.database_path).parent/"files"))).resolve()
    path=(root/row["stored_name"]).resolve()
    if path.parent!=root or not path.is_file(): raise HTTPException(404,"Stored file unavailable")
    data=decrypt_blob(path.read_bytes(),file_id)
    if hashlib.sha256(data).hexdigest()!=row["sha256"]: raise HTTPException(500,"Stored file integrity check failed")
    from urllib.parse import quote
    return Response(data,media_type="application/octet-stream",headers={"Content-Disposition":f"attachment; filename*=UTF-8''{quote(row['filename'])}"})


@router.post("/admin/files", dependencies=[Depends(require_admin)], status_code=201)
async def admin_upload(request: Request):
    from urllib.parse import unquote
    filename=unquote(request.headers.get("x-filename","")).strip(); safe=Path(filename).name
    if not filename or safe!=filename or safe in (".","..") or len(safe)>180: raise HTTPException(400,"Unsafe filename")
    limit=get_settings().max_file_size; total=0; digest=hashlib.sha256(); chunks=[]
    async for chunk in request.stream():
        total+=len(chunk)
        if total>limit: raise HTTPException(413,"File exceeds configured limit")
        digest.update(chunk); chunks.append(chunk)
    if total==0: raise HTTPException(400,"File is empty")
    file_id=str(uuid.uuid4()); stored=f"{file_id}.blob"; root=Path(get_settings().file_storage_dir).resolve(); root.mkdir(parents=True,exist_ok=True)
    path=root/stored; path.write_bytes(encrypt_blob(b"".join(chunks),file_id)); os.chmod(path,0o600)
    with conn() as c: c.execute("INSERT INTO ntm_files VALUES(?,?,?,?,?,?,?)",(file_id,safe,stored,total,digest.hexdigest(),"admin",now()))
    get_database().event("admin","file.uploaded",details={"file_id":file_id,"filename":safe,"size":total})
    return {"file_id":file_id,"filename":safe,"size":total,"sha256":digest.hexdigest()}

@router.get("/admin/files/{file_id}", dependencies=[Depends(require_admin)])
def admin_download(file_id: str):
    with conn() as c: row=c.execute("SELECT * FROM ntm_files WHERE id=?",(file_id,)).fetchone()
    if not row: raise HTTPException(404,"File not found")
    root=Path(get_settings().file_storage_dir).resolve(); path=(root/row["stored_name"]).resolve()
    if path.parent!=root or not path.is_file(): raise HTTPException(404,"Stored file unavailable")
    data=decrypt_blob(path.read_bytes(),file_id)
    if hashlib.sha256(data).hexdigest()!=row["sha256"]: raise HTTPException(500,"Stored file integrity check failed")
    from urllib.parse import quote
    return Response(data,media_type="application/octet-stream",headers={"Content-Disposition":f"attachment; filename*=UTF-8''{quote(row['filename'])}"})


def dispatch_node_jobs(node_id: str, limit: int = 10) -> list[dict]:
    """Atomically lease allow-listed jobs to a specific authenticated node."""
    with conn() as c:
        rows = c.execute("SELECT * FROM ntm_jobs WHERE state='queued' AND target_node=? ORDER BY created_at LIMIT ?", (node_id, limit)).fetchall()
        out=[]
        for r in rows:
            cur=c.execute("UPDATE ntm_jobs SET state='dispatched',updated_at=? WHERE id=? AND state='queued'", (now(),r['id']))
            if cur.rowcount:
                out.append({"id":r['id'],"task_type":r['task_type'],"payload":json.loads(r['payload'])})
    return out


def outstanding_node_jobs(node_id: str, limit: int = 10) -> list[dict]:
    with conn() as c:
        rows=c.execute("SELECT id,task_type,payload FROM ntm_jobs WHERE state='dispatched' AND target_node=? ORDER BY created_at LIMIT ?",(node_id,limit)).fetchall()
    return [{"id":r["id"],"task_type":r["task_type"],"payload":json.loads(r["payload"])} for r in rows]


def accept_node_results(node_id: str, results: list[dict]) -> int:
    accepted=0
    with conn() as c:
        for item in results[:20]:
            jid=str(item.get('id','')); state=item.get('state')
            if state not in {'completed','failed'}: continue
            result=json.dumps({k:v for k,v in item.items() if k not in {'id','state'}}, ensure_ascii=False)[:10000]
            cur=c.execute("UPDATE ntm_jobs SET state=?,updated_at=?,result=? WHERE id=? AND target_node=? AND state='dispatched'", (state,now(),result,jid,node_id))
            accepted+=cur.rowcount
    if accepted: get_database().event('node','jobs.completed',node_id,{'count':accepted})
    return accepted

@router.post("/jobs",status_code=202,dependencies=[Depends(require_admin)])
def submit_job(body: JobCreate):
    # Allowlisted tasks are dispatched to the node agent; arbitrary shell execution is forbidden.
    if body.task_type not in {"hash_file","system_info","render_placeholder"}: raise HTTPException(422,"Task type is not registered")
    if body.target_node:
        n=get_database().get_node(body.target_node)
        if not n or n["revoked"]: raise HTTPException(404,"Target node unavailable")
    jid=str(uuid.uuid4()); t=now()
    with conn() as c: c.execute("INSERT INTO ntm_jobs VALUES(?,?,?,?,?,?,?,?)",(jid,body.task_type,body.target_node,json.dumps(body.payload),"queued",t,t,None))
    get_database().event("admin","job.queued",body.target_node,{"job_id":jid,"task_type":body.task_type})
    return {"job_id":jid,"state":"queued","execution":"allowlisted_node_agent_dispatch"}

@router.get("/jobs",dependencies=[Depends(require_admin)])
def list_jobs():
    with conn() as c: rows=c.execute("SELECT * FROM ntm_jobs ORDER BY created_at DESC LIMIT 500").fetchall()
    return {"jobs":[{**dict(r),"payload":json.loads(r["payload"]),"result":json.loads(r["result"]) if r["result"] else None} for r in rows]}
