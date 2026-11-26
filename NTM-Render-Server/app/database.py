import sqlite3
import json
from uuid import uuid4
from pathlib import Path
from datetime import datetime, timezone
from threading import RLock
from .config import get_settings

def utcnow():
    return datetime.now(timezone.utc).isoformat()

class Database:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = RLock()
        with self.connect() as c:
            c.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '', labels TEXT NOT NULL DEFAULT '[]',
                token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, last_seen TEXT, last_ip TEXT,
                metadata TEXT NOT NULL DEFAULT '{}', revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
                actor TEXT NOT NULL, action TEXT NOT NULL, node_id TEXT,
                details TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_events_time ON events(occurred_at DESC);
            CREATE INDEX IF NOT EXISTS idx_nodes_seen ON nodes(last_seen);
            CREATE TABLE IF NOT EXISTS administrators (
                id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL, recovery_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'root',
                permissions TEXT NOT NULL DEFAULT '["*"]',
                active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS enrollment_requests (
                id TEXT PRIMARY KEY, node_id TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL, server_type TEXT NOT NULL,
                internal_address TEXT NOT NULL, proposed_domain TEXT,
                public_address TEXT, requested_permissions TEXT NOT NULL DEFAULT '[]',
                identity_payload TEXT NOT NULL DEFAULT '{}',
                challenge TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                security_flags TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL, decided_at TEXT,
                decided_by TEXT
            );
            CREATE TABLE IF NOT EXISTS dns_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                record_type TEXT NOT NULL DEFAULT 'A', value TEXT NOT NULL,
                node_id TEXT, ttl INTEGER NOT NULL DEFAULT 300,
                enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, UNIQUE(name, record_type, value)
            );
            CREATE TABLE IF NOT EXISTS connections (
                id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
                destination_id TEXT NOT NULL, connection_type TEXT NOT NULL,
                allowed_services TEXT NOT NULL DEFAULT '[]',
                allowed_ports TEXT NOT NULL DEFAULT '[]', direction TEXT NOT NULL DEFAULT 'bidirectional',
                authentication TEXT NOT NULL DEFAULT 'node_token',
                encryption_required INTEGER NOT NULL DEFAULT 1,
                expires_at TEXT, status TEXT NOT NULL DEFAULT 'pending',
                permissions TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tunnels (
                id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
                destination_id TEXT NOT NULL, transport_mode TEXT NOT NULL,
                protocol TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'unknown',
                authentication_status TEXT NOT NULL DEFAULT 'unknown',
                last_handshake TEXT, metadata TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS firewall_policies (
                id TEXT PRIMARY KEY, node_id TEXT, direction TEXT NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'tcp', action TEXT NOT NULL,
                port_start INTEGER, port_end INTEGER, priority INTEGER NOT NULL DEFAULT 100,
                active INTEGER NOT NULL DEFAULT 1, notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS security_alerts (
                id TEXT PRIMARY KEY, occurred_at TEXT NOT NULL,
                source_node TEXT, destination_node TEXT, observed_address TEXT,
                category TEXT NOT NULL, severity TEXT NOT NULL,
                reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
                investigation_notes TEXT NOT NULL DEFAULT '',
                metadata TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS request_paths (
                id TEXT PRIMARY KEY, source_id TEXT, destination_id TEXT,
                request_type TEXT NOT NULL, path TEXT NOT NULL DEFAULT '[]',
                state TEXT NOT NULL DEFAULT 'pending', start_at TEXT NOT NULL,
                complete_at TEXT, response_ms INTEGER, failure_reason TEXT
            );
            """)

    def connect(self):
        c = sqlite3.connect(self.path, timeout=15, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def event(self, actor, action, node_id=None, details=None):
        with self.lock, self.connect() as c:
            c.execute("INSERT INTO events(occurred_at,actor,action,node_id,details) VALUES(?,?,?,?,?)",
                      (utcnow(), actor, action, node_id, json.dumps(details or {}, ensure_ascii=False)))

    def get_administrator(self, username):
        with self.connect() as c:
            r = c.execute("SELECT * FROM administrators WHERE username=?",(username,)).fetchone()
            return dict(r) if r else None

    def create_administrator(self, username, password_hash, recovery_hash):
        with self.lock, self.connect() as c:
            c.execute("""INSERT OR IGNORE INTO administrators
                (id,username,password_hash,recovery_hash,role,permissions,active,created_at,updated_at)
                VALUES(?,?,?,?,?,?,1,?,?)""",
                (str(uuid4()), username, password_hash, recovery_hash, "root",
                 json.dumps(["*"]), utcnow(), utcnow()))
        self.event("system", "administrator.initialized", details={"username":username})

    def create_enrollment(self, payload):
        with self.lock, self.connect() as c:
            c.execute("""INSERT INTO enrollment_requests
                (id,node_id,name,server_type,internal_address,proposed_domain,public_address,
                 requested_permissions,identity_payload,challenge,status,security_flags,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (payload["id"], payload["node_id"], payload["name"], payload["server_type"],
                 payload["internal_address"], payload["proposed_domain"], payload["public_address"],
                 json.dumps(payload["requested_permissions"]), json.dumps(payload["identity_payload"]),
                 payload["challenge"], "pending", json.dumps(payload["security_flags"]), utcnow()))
        self.event("node", "enrollment.requested", payload["node_id"], {"request_id":payload["id"]})

    def enrollment_requests(self, status=None):
        with self.connect() as c:
            q="SELECT * FROM enrollment_requests"
            args=()
            if status:
                q+=" WHERE status=?"; args=(status,)
            q+=" ORDER BY created_at DESC"
            rows=c.execute(q,args).fetchall()
            return [self._json_row(r,("requested_permissions","identity_payload","security_flags")) for r in rows]

    def decide_enrollment(self, request_id, status):
        with self.lock, self.connect() as c:
            cur=c.execute("""UPDATE enrollment_requests SET status=?,decided_at=?,decided_by='admin'
                WHERE id=? AND status='pending'""",(status,utcnow(),request_id))
            if not cur.rowcount: return None
            row=c.execute("SELECT * FROM enrollment_requests WHERE id=?",(request_id,)).fetchone()
        self.event("admin", f"enrollment.{status}", row["node_id"], {"request_id":request_id})
        return self._json_row(row,("requested_permissions","identity_payload","security_flags"))

    @staticmethod
    def _json_row(row, fields):
        data=dict(row)
        for field in fields:
            data[field]=json.loads(data[field])
        return data

    def create_node(self, node):
        with self.lock, self.connect() as c:
            c.execute("""INSERT INTO nodes(id,name,role,description,labels,token_hash,created_at,updated_at,metadata)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (node["id"], node["name"], node["role"], node["description"],
                 json.dumps(node["labels"]), node["token_hash"], utcnow(), utcnow(),
                 json.dumps(node["metadata"], ensure_ascii=False)))
        self.event("admin", "node.created", node["id"], {"name": node["name"], "role": node["role"]})

    def list_nodes(self, include_revoked=False):
        with self.connect() as c:
            q = "SELECT * FROM nodes" + ("" if include_revoked else " WHERE revoked=0") + " ORDER BY created_at"
            return [self._node(r) for r in c.execute(q).fetchall()]

    def get_node(self, node_id):
        with self.connect() as c:
            r = c.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
            return self._node(r) if r else None

    def node_by_token_hash(self, token_hash):
        with self.connect() as c:
            r = c.execute("SELECT * FROM nodes WHERE token_hash=?", (token_hash,)).fetchone()
            return self._node(r) if r else None

    def update_node(self, node_id, fields):
        allowed = {"name", "role", "description", "labels", "metadata"}
        fields = {k:v for k,v in fields.items() if k in allowed and v is not None}
        if not fields: return self.get_node(node_id)
        for k in ("labels", "metadata"):
            if k in fields: fields[k] = json.dumps(fields[k], ensure_ascii=False)
        fields["updated_at"] = utcnow()
        with self.lock, self.connect() as c:
            cur = c.execute("UPDATE nodes SET " + ",".join(f"{k}=?" for k in fields) + " WHERE id=? AND revoked=0",
                            (*fields.values(), node_id))
            if not cur.rowcount: return None
        self.event("admin", "node.updated", node_id, {"fields": list(fields)})
        return self.get_node(node_id)

    def rotate_token(self, node_id, token_hash):
        with self.lock, self.connect() as c:
            cur = c.execute("UPDATE nodes SET token_hash=?,updated_at=? WHERE id=? AND revoked=0",
                            (token_hash, utcnow(), node_id))
            if not cur.rowcount: return False
        self.event("admin", "node.token_rotated", node_id)
        return True

    def revoke_node(self, node_id):
        with self.lock, self.connect() as c:
            cur = c.execute("UPDATE nodes SET revoked=1,updated_at=? WHERE id=? AND revoked=0", (utcnow(), node_id))
            if not cur.rowcount: return False
        self.event("admin", "node.revoked", node_id)
        return True

    def heartbeat(self, node_id, ip, metadata=None):
        with self.lock, self.connect() as c:
            row = c.execute("SELECT metadata FROM nodes WHERE id=? AND revoked=0", (node_id,)).fetchone()
            if not row:
                return
            stored = json.loads(row["metadata"])
            stored["agent_report"] = metadata or {}
            c.execute("UPDATE nodes SET last_seen=?,last_ip=?,metadata=?,updated_at=? WHERE id=? AND revoked=0",
                      (utcnow(), ip or "", json.dumps(stored, ensure_ascii=False), utcnow(), node_id))

    def events(self, limit=100):
        with self.connect() as c:
            rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [{"id":r["id"],"occurred_at":r["occurred_at"],"actor":r["actor"],
                     "action":r["action"],"node_id":r["node_id"],"details":json.loads(r["details"])} for r in rows]

    @staticmethod
    def _node(r):
        return {"id":r["id"],"name":r["name"],"role":r["role"],"description":r["description"],
                "labels":json.loads(r["labels"]),"created_at":r["created_at"],"updated_at":r["updated_at"],
                "last_seen":r["last_seen"],"last_ip":r["last_ip"],"metadata":json.loads(r["metadata"]),
                "revoked":bool(r["revoked"])}

_db = None
def get_database():
    global _db
    if _db is None:
        _db = Database(get_settings().database_path)
    return _db
