"""Controller-side mesh engine (framework-free so it can be tested without FastAPI).

Owns: CA + signing key, enrollment tokens/requests, node inventory + overlay IPs, private TLDs/DNS,
services, tunnels, ACL, signed dataset publication, event ingestion, alerts and Hugging Face replication.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ntm_mesh.mesh import crypto, dataset as dsmod, names, pki
from ntm_mesh.mesh.store import HFBackend, LocalBackend, open_batch

SCHEMA = """
CREATE TABLE IF NOT EXISTS mesh_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS enroll_tokens(id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT, revoked INTEGER NOT NULL DEFAULT 0, request_id TEXT);
CREATE TABLE IF NOT EXISTS mesh_enrollments(request_id TEXT PRIMARY KEY, node_id TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  server_type TEXT NOT NULL, advertise_host TEXT NOT NULL, peer_port INTEGER NOT NULL, csr_pem TEXT NOT NULL,
  ed25519_pub TEXT NOT NULL, challenge TEXT NOT NULL, claim_hash TEXT NOT NULL, proof_ok INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending', token_id TEXT, source_ip TEXT, created_at TEXT NOT NULL, decided_at TEXT,
  bundle_sealed TEXT, claimed_at TEXT);
CREATE TABLE IF NOT EXISTS mesh_nodes(node_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, overlay_ip TEXT NOT NULL UNIQUE,
  endpoint_host TEXT NOT NULL, endpoint_port INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'active', ed25519_pub TEXT NOT NULL,
  cert_fp TEXT NOT NULL, cert_expires TEXT NOT NULL, created_at TEXT NOT NULL, last_seen TEXT, metrics TEXT NOT NULL DEFAULT '{}',
  dataset_version INTEGER NOT NULL DEFAULT 0, dataset_state TEXT NOT NULL DEFAULT 'none', dataset_error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mesh_tlds(tld TEXT PRIMARY KEY, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mesh_records(id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  ttl INTEGER NOT NULL DEFAULT 300, owner_node TEXT, source TEXT NOT NULL DEFAULT 'manual', created_at TEXT NOT NULL,
  UNIQUE(name,type,value));
CREATE TABLE IF NOT EXISTS mesh_services(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, node_id TEXT NOT NULL, port INTEGER NOT NULL,
  proto TEXT NOT NULL DEFAULT 'tcp', domain TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mesh_tunnels(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, from_node TEXT NOT NULL, to_node TEXT NOT NULL,
  listen_host TEXT NOT NULL DEFAULT '127.0.0.1', listen_port INTEGER NOT NULL, target_port INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mesh_acl(id TEXT PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL, port INTEGER, action TEXT NOT NULL,
  expires_at TEXT, note TEXT NOT NULL DEFAULT '', auto_for TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mesh_events(id TEXT PRIMARY KEY, ts REAL NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL,
  verdict TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL DEFAULT 0, latency_ms REAL, detail TEXT NOT NULL DEFAULT '{}',
  reporter TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'live');
CREATE INDEX IF NOT EXISTS idx_mesh_events_ts ON mesh_events(ts DESC);
CREATE TABLE IF NOT EXISTS mesh_alerts(id TEXT PRIMARY KEY, ts REAL NOT NULL, severity TEXT NOT NULL, category TEXT NOT NULL,
  node TEXT, source TEXT, description TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', note TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS mesh_segments(path TEXT PRIMARY KEY, ingested_at TEXT NOT NULL, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mesh_datasets(version INTEGER PRIMARY KEY, created_at TEXT NOT NULL, reason TEXT NOT NULL, snapshot TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mailbox_enrollments(mailbox_id TEXT PRIMARY KEY, request_id TEXT UNIQUE, node_pub TEXT NOT NULL,
  claim_sealed TEXT, state TEXT NOT NULL, last_error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
"""

DEFAULT_TLDS = ("ntm", "api")
MAX_EVENT_BATCH = 500


class MeshError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class MeshService:
    def __init__(self, db_path: str, master_key_file: str, *, overlay_cidr: str = "10.77.0.0/16",
                 dataset_ttl_hours: int = 72, network_name: str = "NTM Mesh", backend=None, legacy=None):
        self.path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.master = self._master(master_key_file)
        self.ttl_hours = dataset_ttl_hours
        self.backend = backend                  # local/HF storage backend (set by configure_storage)
        self.legacy = legacy                    # object with create_node()/revoke_node() for node-token auth
        self._alert_seen: dict[tuple, float] = {}
        with self.cx() as c:
            c.executescript(SCHEMA)
        self._bootstrap(network_name, overlay_cidr)

    # ------------------------------------------------------------ plumbing
    @staticmethod
    def _master(path: str) -> bytes:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            key = p.read_bytes()
            if len(key) != 32:
                raise RuntimeError("master key must be 32 bytes")
            return key
        key = crypto.new_key()
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        return key

    def cx(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=15, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def q(self, sql: str, args=()) -> list[dict]:
        with self.cx() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    def x(self, sql: str, args=()) -> int:
        with self.lock, self.cx() as c:
            return c.execute(sql, args).rowcount

    def meta(self, key: str, default: str | None = None) -> str | None:
        r = self.q("SELECT value FROM mesh_meta WHERE key=?", (key,))
        return r[0]["value"] if r else default

    def set_meta(self, key: str, value: str) -> None:
        self.x("INSERT INTO mesh_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def _sealed(self, key: str, aad: str = "meta") -> bytes:
        return crypto.unseal(self.master, self.meta(key), aad.encode())

    def _bootstrap(self, network_name: str, cidr: str) -> None:
        ipaddress.ip_network(cidr)
        if not self.meta("network_id"):
            ca = pki.CertAuthority.create(network_name)
            skey, spub = crypto.gen_ed25519()
            self.set_meta("network_id", str(uuid.uuid4()))
            self.set_meta("overlay_cidr", cidr)
            self.set_meta("ca_cert", pki.cert_pem(ca.cert))
            self.set_meta("ca_key", crypto.seal(self.master, ca.key_pem(), b"ca"))
            self.set_meta("sign_priv", crypto.seal(self.master, crypto.priv_raw(skey), b"sign"))
            self.set_meta("sign_pub", spub)
            self.set_meta("telemetry_key", crypto.seal(self.master, crypto.new_key(), b"telemetry"))
            self.set_meta("dataset_version", "0")
            self.set_meta("revoked_fps", "[]")
            self.set_meta("hf_repo", "")
        for t in DEFAULT_TLDS:
            self.x("INSERT OR IGNORE INTO mesh_tlds VALUES(?,?)", (t, utcnow()))
        self._load_keys()

    def _load_keys(self) -> None:
        self.ca = pki.CertAuthority.load(crypto.unseal(self.master, self.meta("ca_key"), b"ca"), self.meta("ca_cert"))
        self.sign_key = crypto.load_ed25519(crypto.unseal(self.master, self.meta("sign_priv"), b"sign"))
        self.telemetry_key = crypto.unseal(self.master, self.meta("telemetry_key"), b"telemetry")

    @property
    def network_id(self) -> str:
        return self.meta("network_id")

    @property
    def public_info(self) -> dict:
        return {"network_id": self.network_id, "controller_pub": self.meta("sign_pub"),
                "overlay_cidr": self.meta("overlay_cidr"), "ca_pem": self.meta("ca_cert")}

    # ------------------------------------------------------------ enrollment
    def create_enroll_token(self, label: str, ttl_minutes: int = 30) -> tuple[str, dict]:
        if not 1 <= ttl_minutes <= 1440:
            raise MeshError("ttl_minutes must be 1..1440")
        token = crypto.new_token("ntmenroll")
        rec = {"id": str(uuid.uuid4()), "label": label[:80], "created_at": utcnow(),
               "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).isoformat()}
        self.x("INSERT INTO enroll_tokens(id,token_hash,label,created_at,expires_at) VALUES(?,?,?,?,?)",
               (rec["id"], _h(token), rec["label"], rec["created_at"], rec["expires_at"]))
        return token, rec

    def list_enroll_tokens(self) -> list[dict]:
        rows = self.q("SELECT id,label,created_at,expires_at,used_at,revoked,request_id FROM enroll_tokens ORDER BY created_at DESC LIMIT 100")
        now = utcnow()
        for r in rows:
            r["state"] = ("revoked" if r["revoked"] else "used" if r["used_at"] else "expired" if r["expires_at"] < now else "active")
        return rows

    def revoke_enroll_token(self, token_id: str) -> bool:
        return self.x("UPDATE enroll_tokens SET revoked=1 WHERE id=? AND used_at IS NULL", (token_id,)) > 0

    def submit_enrollment(self, token: str, p: dict, source_ip: str) -> dict:
        """The temporary token can do exactly one thing: submit this request. It is consumed atomically."""
        if not token:
            raise MeshError("enrollment token required", 401)
        t = self.q("SELECT revoked,used_at,expires_at FROM enroll_tokens WHERE token_hash=?", (_h(token),))
        if not t or t[0]["revoked"] or t[0]["used_at"] or t[0]["expires_at"] < utcnow():
            raise MeshError("enrollment token invalid, expired or already used", 401)
        try:
            ip = ipaddress.ip_address(p["internal_address"])
        except (ValueError, KeyError):
            raise MeshError("internal_address must be a valid IP")
        if ip.is_global or ip.is_multicast or ip.is_unspecified:
            raise MeshError("internal_address must be private/loopback/link-local")
        if not names.LABEL_RE.fullmatch(str(p.get("name", "")).lower()) or "*" in p["name"]:
            raise MeshError("name must be a valid DNS label (a-z, 0-9, hyphen)")
        idk = (p.get("identity_payload") or {}).get("ed25519_public_key", "")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(crypto.b64d(idk))
            from cryptography import x509
            csr = x509.load_pem_x509_csr(str(p.get("csr_pem", "")).encode())
            if not csr.is_signature_valid:
                raise ValueError
        except Exception:
            raise MeshError("valid Ed25519 public key and a signed CSR are required")
        port = int(p.get("peer_port", 7443))
        if not 1 <= port <= 65535:
            raise MeshError("peer_port out of range")
        rid, claim = str(uuid.uuid4()), secrets.token_urlsafe(32)
        with self.lock, self.cx() as c:
            tok = c.execute("SELECT * FROM enroll_tokens WHERE token_hash=?", (_h(token),)).fetchone()
            if not tok or tok["revoked"] or tok["used_at"] or tok["expires_at"] < utcnow():
                raise MeshError("enrollment token invalid, expired or already used", 401)
            if c.execute("SELECT 1 FROM mesh_nodes WHERE name=?", (p["name"].lower(),)).fetchone():
                raise MeshError("a node with this name already exists", 409)
            try:
                c.execute("INSERT INTO mesh_enrollments(request_id,node_id,name,server_type,advertise_host,peer_port,csr_pem,ed25519_pub,"
                          "challenge,claim_hash,token_id,source_ip,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (rid, p["node_id"], p["name"].lower(), p.get("server_type", "other"), p["internal_address"], port,
                           p["csr_pem"], idk, secrets.token_urlsafe(32), _h(claim), tok["id"], source_ip, utcnow()))
            except sqlite3.IntegrityError:
                raise MeshError("duplicate enrollment", 409)
            c.execute("UPDATE enroll_tokens SET used_at=?, request_id=? WHERE id=? AND used_at IS NULL", (utcnow(), rid, tok["id"]))
        challenge = self.q("SELECT challenge FROM mesh_enrollments WHERE request_id=?", (rid,))[0]["challenge"]
        return {"request_id": rid, "status": "pending", "challenge": challenge, "claim_secret": claim}

    def _enrollment(self, rid: str, claim: str | None = None) -> dict:
        r = self.q("SELECT * FROM mesh_enrollments WHERE request_id=?", (rid,))
        if not r or (claim is not None and not secrets.compare_digest(r[0]["claim_hash"], _h(claim or ""))):
            raise MeshError("enrollment not found", 404)
        return r[0]

    def verify_proof(self, rid: str, claim: str, signature: str) -> dict:
        r = self._enrollment(rid, claim)
        if r["status"] != "pending":
            raise MeshError("enrollment already decided", 409)
        created = datetime.fromisoformat(r["created_at"])
        if (datetime.now(timezone.utc) - created).total_seconds() > 900:
            raise MeshError("challenge expired", 410)
        if not crypto.verify(r["ed25519_pub"], {"challenge": r["challenge"]}, signature) and not self._raw_verify(r, signature):
            raise MeshError("identity proof failed", 401)
        self.x("UPDATE mesh_enrollments SET proof_ok=1 WHERE request_id=?", (rid,))
        return {"request_id": rid, "proof_verified": True, "status": "pending_admin_approval"}

    @staticmethod
    def _raw_verify(r: dict, signature: str) -> bool:
        """The agent signs the raw challenge string (legacy-compatible)."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(crypto.b64d(r["ed25519_pub"])).verify(crypto.b64d(signature), r["challenge"].encode())
            return True
        except (InvalidSignature, ValueError):
            return False

    def list_enrollments(self, status: str | None = None) -> list[dict]:
        sql = ("SELECT request_id,node_id,name,server_type,advertise_host,peer_port,proof_ok,status,source_ip,created_at,decided_at "
               "FROM mesh_enrollments" + (" WHERE status=?" if status else "") + " ORDER BY created_at DESC")
        return self.q(sql, (status,) if status else ())

    def _next_overlay_ip(self) -> str:
        net = ipaddress.ip_network(self.meta("overlay_cidr"))
        used = {r["overlay_ip"] for r in self.q("SELECT overlay_ip FROM mesh_nodes")}
        for host in list(net.hosts())[1:]:
            if str(host) not in used and not str(host).endswith(".0.1"):
                return str(host)
        raise MeshError("overlay address pool exhausted", 507)

    def approve(self, rid: str, admin: str) -> dict:
        r = self._enrollment(rid)
        if r["status"] != "pending":
            raise MeshError("enrollment already decided", 409)
        if not r["proof_ok"]:
            raise MeshError("node identity proof must be verified before approval", 409)
        cert = self.ca.sign_node_csr(r["csr_pem"], r["node_id"])
        overlay = self._next_overlay_ip()
        api_token = crypto.new_token("ntmnode")
        if self.legacy:
            self.legacy.create_node({"id": r["node_id"], "name": r["name"], "role": "worker", "description": "", "labels": [r["server_type"]],
                                     "metadata": {"overlay_ip": overlay, "source": "mesh-enrollment"}, "token_hash": _h(api_token)})
        with self.lock, self.cx() as c:
            c.execute("INSERT INTO mesh_nodes(node_id,name,overlay_ip,endpoint_host,endpoint_port,ed25519_pub,cert_fp,cert_expires,created_at)"
                      " VALUES(?,?,?,?,?,?,?,?,?)", (r["node_id"], r["name"], overlay, r["advertise_host"], r["peer_port"],
                      r["ed25519_pub"], pki.fingerprint(cert), cert.not_valid_after_utc.isoformat(), utcnow()))
            c.execute("UPDATE mesh_enrollments SET status='approved', decided_at=? WHERE request_id=?", (utcnow(), rid))
        self.x("INSERT OR IGNORE INTO mesh_records(id,name,type,value,ttl,owner_node,source,created_at) VALUES(?,?,?,?,?,?,?,?)",
               (str(uuid.uuid4()), f"{r['name']}.ntm", "A", overlay, 300, r["node_id"], "auto", utcnow()))
        # default: a new node may be reached by nobody until the admin says so (default deny)
        self.publish(f"node approved: {r['name']} by {admin}")
        bundle = {"node_id": r["node_id"], "node_token": api_token, "cert_pem": pki.cert_pem(cert), "ca_pem": self.meta("ca_cert"),
                  "controller_pub": self.meta("sign_pub"), "network_id": self.network_id, "overlay_ip": overlay,
                  "telemetry_key": crypto.b64e(self.telemetry_key),
                  "dataset": self.envelope_for(r["node_id"])}
        self.x("UPDATE mesh_enrollments SET bundle_sealed=? WHERE request_id=?",
               (crypto.seal(self.master, json.dumps(bundle).encode(), rid.encode()), rid))
        return {"status": "approved", "node_id": r["node_id"], "overlay_ip": overlay, "domain": f"{r['name']}.ntm"}

    def reject(self, rid: str) -> bool:
        return self.x("UPDATE mesh_enrollments SET status='rejected', decided_at=? WHERE request_id=? AND status='pending'", (utcnow(), rid)) > 0

    def claim_bundle(self, rid: str, claim: str) -> dict | None:
        """One-shot: returns the approved bundle exactly once, None while pending."""
        r = self._enrollment(rid, claim)
        if r["status"] == "rejected":
            raise MeshError("enrollment rejected", 403)
        if r["claimed_at"]:
            raise MeshError("bundle already claimed", 410)
        if r["status"] == "pending" or not r["bundle_sealed"]:
            return None
        bundle = json.loads(crypto.unseal(self.master, r["bundle_sealed"], rid.encode()))
        self.x("UPDATE mesh_enrollments SET claimed_at=?, bundle_sealed=NULL WHERE request_id=?", (utcnow(), rid))
        return bundle

    # ------------------------------------------------------------ nodes
    def nodes(self) -> list[dict]:
        out = []
        for n in self.q("SELECT * FROM mesh_nodes ORDER BY created_at"):
            n["metrics"] = json.loads(n["metrics"])
            n["online"] = self._online(n)
            out.append(n)
        return out

    @staticmethod
    def _online(n: dict, timeout: int = 90) -> bool:
        if not n.get("last_seen") or n["status"] != "active":
            return False
        return (datetime.now(timezone.utc) - datetime.fromisoformat(n["last_seen"])).total_seconds() <= timeout

    def set_node_status(self, node_id: str, status: str) -> None:
        if status not in ("active", "quarantined", "revoked"):
            raise MeshError("bad status")
        n = self.q("SELECT * FROM mesh_nodes WHERE node_id=?", (node_id,))
        if not n:
            raise MeshError("node not found", 404)
        if n[0]["status"] == "revoked":
            raise MeshError("revoked nodes cannot be restored; enroll again", 409)
        if status == "revoked":
            fps = json.loads(self.meta("revoked_fps", "[]"))
            fps.append(n[0]["cert_fp"])
            self.set_meta("revoked_fps", json.dumps(sorted(set(fps))))
            if self.legacy:
                self.legacy.revoke_node(node_id)
        self.x("UPDATE mesh_nodes SET status=? WHERE node_id=?", (status, node_id))
        self.publish(f"node {n[0]['name']} -> {status}")

    def update_endpoint(self, node_id: str, host: str, port: int) -> None:
        ipaddress.ip_address(host)
        if not self.x("UPDATE mesh_nodes SET endpoint_host=?, endpoint_port=? WHERE node_id=?", (host, port, node_id)):
            raise MeshError("node not found", 404)
        self.publish("endpoint changed")

    # ------------------------------------------------------------ DNS: TLDs, records
    def tlds(self) -> list[str]:
        return [r["tld"] for r in self.q("SELECT tld FROM mesh_tlds ORDER BY tld")]

    def add_tld(self, tld: str) -> str:
        try:
            tld = names.validate_tld(tld)
        except names.NameError_ as e:
            raise MeshError(str(e))
        self.x("INSERT OR IGNORE INTO mesh_tlds VALUES(?,?)", (tld, utcnow()))
        self.publish(f"tld .{tld} registered")
        return tld

    def remove_tld(self, tld: str) -> None:
        if tld in DEFAULT_TLDS:
            raise MeshError("default TLDs cannot be removed")
        if self.q("SELECT 1 FROM mesh_records WHERE name LIKE ?", (f"%.{tld}",)):
            raise MeshError("TLD still has records; delete them first", 409)
        self.x("DELETE FROM mesh_tlds WHERE tld=?", (tld,))
        self.publish(f"tld .{tld} removed")

    def add_record(self, name: str, rtype: str, value: str, ttl: int = 300, owner_node: str | None = None, source: str = "manual") -> dict:
        if not 30 <= ttl <= 86400:
            raise MeshError("TTL must be 30..86400")
        try:
            name = names.validate_name(name, self.tlds())
            rtype, value = names.validate_record(rtype, value, self.tlds())
        except names.NameError_ as e:
            raise MeshError(str(e))
        if rtype == "CNAME" and self.q("SELECT 1 FROM mesh_records WHERE name=? AND type!='CNAME'", (name,)):
            raise MeshError("a CNAME cannot coexist with other records", 409)
        if rtype != "CNAME" and self.q("SELECT 1 FROM mesh_records WHERE name=? AND type='CNAME'", (name,)):
            raise MeshError("name already has a CNAME", 409)
        rec = {"id": str(uuid.uuid4()), "name": name, "type": rtype, "value": value, "ttl": ttl}
        try:
            self.x("INSERT INTO mesh_records(id,name,type,value,ttl,owner_node,source,created_at) VALUES(?,?,?,?,?,?,?,?)",
                   (rec["id"], name, rtype, value, ttl, owner_node, source, utcnow()))
        except sqlite3.IntegrityError:
            raise MeshError("duplicate record", 409)
        self.publish(f"dns +{name} {rtype}")
        return rec

    def update_record(self, rec_id: str, value: str | None, ttl: int | None) -> None:
        r = self.q("SELECT * FROM mesh_records WHERE id=?", (rec_id,))
        if not r:
            raise MeshError("record not found", 404)
        r = r[0]
        if value is not None:
            try:
                _, value = names.validate_record(r["type"], value, self.tlds())
            except names.NameError_ as e:
                raise MeshError(str(e))
        if ttl is not None and not 30 <= ttl <= 86400:
            raise MeshError("TTL must be 30..86400")
        self.x("UPDATE mesh_records SET value=COALESCE(?,value), ttl=COALESCE(?,ttl) WHERE id=?", (value, ttl, rec_id))
        self.publish(f"dns ~{r['name']}")

    def delete_record(self, rec_id: str) -> None:
        if not self.x("DELETE FROM mesh_records WHERE id=?", (rec_id,)):
            raise MeshError("record not found", 404)
        self.publish("dns record deleted")

    def records(self) -> list[dict]:
        return self.q("SELECT id,name,type,value,ttl,owner_node,source FROM mesh_records ORDER BY name,type")

    def assign_domain(self, name: str, node_id: str, ttl: int = 300) -> dict:
        n = self.q("SELECT overlay_ip FROM mesh_nodes WHERE node_id=? AND status='active'", (node_id,))
        if not n:
            raise MeshError("active node not found", 404)
        return self.add_record(name, "A", n[0]["overlay_ip"], ttl, node_id, "domain-assign")

    # ------------------------------------------------------------ services / tunnels / ACL
    def add_service(self, name: str, node_id: str, port: int, domain: str | None = None, proto: str = "tcp") -> dict:
        if not names.LABEL_RE.fullmatch(name.lower()) or "*" in name:
            raise MeshError("service name must be a DNS label")
        if not 1 <= port <= 65535:
            raise MeshError("port out of range")
        n = self.q("SELECT overlay_ip FROM mesh_nodes WHERE node_id=? AND status='active'", (node_id,))
        if not n:
            raise MeshError("active node not found", 404)
        sid = str(uuid.uuid4())
        try:
            self.x("INSERT INTO mesh_services(id,name,node_id,port,proto,domain,created_at) VALUES(?,?,?,?,?,?,?)",
                   (sid, name.lower(), node_id, port, proto, domain, utcnow()))
        except sqlite3.IntegrityError:
            raise MeshError("service name already exists", 409)
        if domain:
            self.add_record(domain, "A", n[0]["overlay_ip"], 300, node_id, f"service:{sid}")
        self.publish(f"service {name}")
        return {"id": sid, "name": name.lower(), "node_id": node_id, "port": port, "domain": domain}

    def services(self) -> list[dict]:
        return self.q("SELECT * FROM mesh_services ORDER BY name")

    def set_service_enabled(self, sid: str, enabled: bool) -> None:
        if not self.x("UPDATE mesh_services SET enabled=? WHERE id=?", (int(enabled), sid)):
            raise MeshError("service not found", 404)
        self.publish("service toggled")

    def delete_service(self, sid: str) -> None:
        self.x("DELETE FROM mesh_records WHERE source=?", (f"service:{sid}",))
        self.x("DELETE FROM mesh_acl WHERE auto_for=? OR dst=?", (sid, sid))
        if not self.x("DELETE FROM mesh_services WHERE id=?", (sid,)):
            raise MeshError("service not found", 404)
        self.publish("service deleted")

    def add_tunnel(self, name: str, from_node: str, to_node: str, listen_port: int, target_port: int,
                   listen_host: str = "127.0.0.1") -> dict:
        if from_node == to_node:
            raise MeshError("tunnel endpoints must differ")
        for p in (listen_port, target_port):
            if not 1 <= p <= 65535:
                raise MeshError("port out of range")
        if not ipaddress.ip_address(listen_host).is_loopback and not ipaddress.ip_address(listen_host).is_private:
            raise MeshError("listen_host must be loopback or private")
        for nid in (from_node, to_node):
            if not self.q("SELECT 1 FROM mesh_nodes WHERE node_id=? AND status='active'", (nid,)):
                raise MeshError("both nodes must be active", 404)
        tid = str(uuid.uuid4())
        try:
            self.x("INSERT INTO mesh_tunnels(id,name,from_node,to_node,listen_host,listen_port,target_port,created_at) VALUES(?,?,?,?,?,?,?,?)",
                   (tid, name.lower(), from_node, to_node, listen_host, listen_port, target_port, utcnow()))
        except sqlite3.IntegrityError:
            raise MeshError("tunnel name already exists", 409)
        self.add_acl(from_node, to_node, target_port, "allow", None, f"tunnel {name}", auto_for=tid, publish=False)
        self.publish(f"tunnel {name}")
        return {"id": tid, "name": name.lower()}

    def tunnels(self) -> list[dict]:
        return self.q("SELECT * FROM mesh_tunnels ORDER BY name")

    def set_tunnel_enabled(self, tid: str, enabled: bool) -> None:
        if not self.x("UPDATE mesh_tunnels SET enabled=? WHERE id=?", (int(enabled), tid)):
            raise MeshError("tunnel not found", 404)
        self.publish("tunnel toggled")

    def delete_tunnel(self, tid: str) -> None:
        self.x("DELETE FROM mesh_acl WHERE auto_for=?", (tid,))
        if not self.x("DELETE FROM mesh_tunnels WHERE id=?", (tid,)):
            raise MeshError("tunnel not found", 404)
        self.publish("tunnel deleted")

    def add_acl(self, src: str, dst: str, port: int | None, action: str, expires_at: str | None, note: str = "",
                auto_for: str | None = None, publish: bool = True) -> dict:
        if action not in ("allow", "deny"):
            raise MeshError("action must be allow or deny")
        node_ids = {r["node_id"] for r in self.q("SELECT node_id FROM mesh_nodes")}
        svc_ids = {r["id"] for r in self.q("SELECT id FROM mesh_services")}
        if src != "*" and src not in node_ids:
            raise MeshError("src must be a node id or *")
        if dst != "*" and dst not in node_ids and dst not in svc_ids:
            raise MeshError("dst must be a node id, service id or *")
        if expires_at:
            try:
                datetime.fromisoformat(expires_at)
            except ValueError:
                raise MeshError("expires_at must be ISO-8601")
        rid = str(uuid.uuid4())
        self.x("INSERT INTO mesh_acl(id,src,dst,port,action,expires_at,note,auto_for,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
               (rid, src, dst, port, action, expires_at, note[:200], auto_for, utcnow()))
        if publish:
            self.publish(f"acl {action}")
        return {"id": rid}

    def acl(self) -> list[dict]:
        return self.q("SELECT * FROM mesh_acl ORDER BY created_at")

    def delete_acl(self, rid: str) -> None:
        if not self.x("DELETE FROM mesh_acl WHERE id=?", (rid,)):
            raise MeshError("rule not found", 404)
        self.publish("acl removed")

    # ------------------------------------------------------------ signed dataset
    def _payload_parts(self) -> dict:
        nodes = [{"id": n["node_id"], "name": n["name"], "overlay_ip": n["overlay_ip"], "status": n["status"],
                  "endpoint": {"host": n["endpoint_host"], "port": n["endpoint_port"]}, "cert_fp": n["cert_fp"], "public_key": n["ed25519_pub"]}
                 for n in self.q("SELECT * FROM mesh_nodes")]
        return dict(nodes=nodes, tlds=self.tlds(), records=[{k: r[k] for k in ("name", "type", "value", "ttl")} for r in self.records()],
                    services=[{"id": s["id"], "name": s["name"], "node_id": s["node_id"], "port": s["port"], "proto": s["proto"],
                               "domain": s["domain"], "enabled": bool(s["enabled"])} for s in self.services()],
                    tunnels=[{**{k: t[k] for k in ("id", "name", "from_node", "to_node", "listen_host", "listen_port", "target_port")},
                              "enabled": bool(t["enabled"])} for t in self.tunnels()],
                    acl={"default": "deny", "rules": [{k: a[k] for k in ("id", "src", "dst", "port", "action", "expires_at")} for a in self.acl()]},
                    revoked_fps=json.loads(self.meta("revoked_fps", "[]")))

    def _build(self, version: int, node_id: str | None) -> dict:
        parts = self._payload_parts()
        if node_id:      # least information: only the tunnels/rules that concern this node
            svc_mine = {s["id"] for s in parts["services"] if s["node_id"] == node_id}
            parts["tunnels"] = [t for t in parts["tunnels"] if node_id in (t["from_node"], t["to_node"])]
            parts["acl"]["rules"] = [r for r in parts["acl"]["rules"]
                                     if "*" in (r["src"], r["dst"]) or node_id in (r["src"], r["dst"]) or r["dst"] in svc_mine]
        return dsmod.build(network_id=self.network_id, version=version, overlay_cidr=self.meta("overlay_cidr"),
                           ttl_hours=self.ttl_hours, signing_key=self.sign_key, **parts)

    def publish(self, reason: str) -> int:
        with self.lock:
            version = int(self.meta("dataset_version", "0")) + 1
            self.set_meta("dataset_version", str(version))
            self.x("INSERT INTO mesh_datasets VALUES(?,?,?,?)", (version, utcnow(), reason[:200], json.dumps(self._payload_parts())))
            self.x("DELETE FROM mesh_datasets WHERE version <= ?", (version - 30,))
        self._replicate()
        return version

    def envelope_for(self, node_id: str) -> dict:
        return self._build(int(self.meta("dataset_version", "0")), node_id)

    def refresh_expiry(self) -> int:
        """Re-sign the current content with a fresh expiry (called periodically so dataset never lapses)."""
        return self.publish("scheduled refresh")

    def history(self) -> list[dict]:
        return self.q("SELECT version,created_at,reason FROM mesh_datasets ORDER BY version DESC")

    def rollback(self, version: int) -> int:
        """Re-issue an OLD state as a NEW higher version (nodes refuse real rollbacks)."""
        r = self.q("SELECT snapshot FROM mesh_datasets WHERE version=?", (version,))
        if not r:
            raise MeshError("version not found", 404)
        snap = json.loads(r[0]["snapshot"])
        with self.lock, self.cx() as c:
            c.execute("DELETE FROM mesh_tlds")
            c.executemany("INSERT INTO mesh_tlds VALUES(?,?)", [(t, utcnow()) for t in snap["tlds"]])
            c.execute("DELETE FROM mesh_records")
            for rec in snap["records"]:
                c.execute("INSERT OR IGNORE INTO mesh_records(id,name,type,value,ttl,source,created_at) VALUES(?,?,?,?,?,?,?)",
                          (str(uuid.uuid4()), rec["name"], rec["type"], rec["value"], rec["ttl"], "rollback", utcnow()))
            c.execute("DELETE FROM mesh_acl")
            for a in snap["acl"]["rules"]:
                c.execute("INSERT OR IGNORE INTO mesh_acl(id,src,dst,port,action,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                          (a["id"], a["src"], a["dst"], a.get("port"), a["action"], a.get("expires_at"), utcnow()))
            c.execute("DELETE FROM mesh_services")
            for s in snap["services"]:
                c.execute("INSERT OR IGNORE INTO mesh_services(id,name,node_id,port,proto,domain,enabled,created_at) VALUES(?,?,?,?,?,?,?,?)",
                          (s["id"], s["name"], s["node_id"], s["port"], s["proto"], s["domain"], int(s["enabled"]), utcnow()))
            c.execute("DELETE FROM mesh_tunnels")
            for t in snap["tunnels"]:
                c.execute("INSERT OR IGNORE INTO mesh_tunnels(id,name,from_node,to_node,listen_host,listen_port,target_port,enabled,created_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?)", (t["id"], t["name"], t["from_node"], t["to_node"], t["listen_host"],
                                                         t["listen_port"], t["target_port"], int(t["enabled"]), utcnow()))
        return self.publish(f"rollback to v{version}")

    def process_dataset_transport(self) -> dict:
        """Consume signed+sealed notebook status/results and publish signed+sealed allowlisted tasks."""
        be=self.ensure_backend()
        if not be: return {"status_reports":0,"task_results":0,"tasks_published":0}
        nodes={n["node_id"]:n["ed25519_pub"] for n in self.q("SELECT node_id,ed25519_pub FROM mesh_nodes WHERE status='active'")}
        status_reports=task_results=tasks_published=0
        for node_id,pub in nodes.items():
            path=f"ntm/status/{node_id}.json"
            try:
                env=json.loads(be.get(path)); body=env["body"]
                valid=crypto.verify(pub,body,env.get("sig","")) and body.get("node")==node_id and time.time()-float(body.get("ts",0))<=180
                if valid:
                    report=json.loads(crypto.unseal(self.telemetry_key,body["sealed"],node_id.encode()))
                    valid=report.get("node")==node_id and float(report.get("ts",0))<=float(body.get("ts",0))+5
                if valid:
                    old=self.q("SELECT metrics FROM mesh_nodes WHERE node_id=?",(node_id,))
                    previous=json.loads(old[0]["metrics"] or "{}") if old else {}
                    if float(report.get("ts",0))>float(previous.get("dataset_transport_ts",0)):
                        metrics=report.get("metrics") if isinstance(report.get("metrics"),dict) else {}
                        metrics["dataset_transport_ts"]=float(report.get("ts",0))
                        self.sync(node_id,{"metrics":metrics,"dataset_version":report.get("dataset_version",0),"dataset_state":report.get("dataset_state",""),"events":[]})
                        status_reports+=1
            except Exception: pass
            # Verify and accept each result only once; result is encrypted with network telemetry key.
            prefix=f"ntm/task-results/{node_id}/"
            try: result_paths=be.list(prefix)
            except Exception: result_paths=[]
            for rpath in result_paths[:100]:
                try:
                    env=json.loads(be.get(rpath)); b=env["body"]
                    if not crypto.verify(pub,b,env.get("sig","")) or b.get("node")!=node_id: continue
                    raw=json.loads(crypto.unseal(self.telemetry_key,b["sealed"],node_id.encode()))
                    result=raw.get("result") or {}; task_id=Path(rpath).stem
                    result["id"]=task_id
                    from .features import accept_node_results
                    task_results+=accept_node_results(node_id,[result])
                except Exception: pass
            # Publish only explicitly-targeted, allow-listed jobs; node verifies Controller signature.
            from .features import dispatch_node_jobs, outstanding_node_jobs
            dispatch_node_jobs(node_id)
            tasks=outstanding_node_jobs(node_id)
            mbrows=self.q("SELECT m.node_pub FROM mailbox_enrollments m JOIN mesh_enrollments e ON e.request_id=m.request_id WHERE e.node_id=? AND m.state='approved'",(node_id,))
            if mbrows:
                sealed=crypto.mailbox_encrypt(mbrows[0]["node_pub"],{"tasks":tasks})
            else:
                sealed=crypto.seal(self.telemetry_key,crypto.canonical({"tasks":tasks}),node_id.encode())
            task_body={"node":node_id,"ts":time.time(),"sealed":sealed}
            be.put(f"ntm/tasks/{node_id}.json",json.dumps({"body":task_body,"sig":crypto.sign(self.sign_key,task_body)}).encode())
            if tasks: tasks_published+=len(tasks)
        return {"status_reports":status_reports,"task_results":task_results,"tasks_published":tasks_published}

    # ------------------------------------------------------------ dataset mailbox enrollment
    def mailbox_keys(self) -> tuple[bytes, str]:
        sealed = self.meta("mailbox_priv")
        if not sealed:
            priv, pub = crypto.gen_x25519()
            self.set_meta("mailbox_priv", crypto.seal(self.master, priv, b"mailbox"))
            self.set_meta("mailbox_pub", pub)
        return crypto.unseal(self.master, self.meta("mailbox_priv"), b"mailbox"), self.meta("mailbox_pub")

    def mailbox_info(self) -> dict:
        _, pub = self.mailbox_keys()
        return {"schema": 1, "network_id": self.network_id, "controller_mailbox_pub": pub,
                "purpose": "encrypted enrollment mailbox; controller public key only"}

    def _mailbox_put(self, be, path: str, node_pub: str, payload: dict) -> None:
        be.put(path, json.dumps(crypto.mailbox_encrypt(node_pub, payload), separators=(",", ":")).encode())

    def process_mailbox(self) -> dict:
        """Process encrypted Dataset mailbox messages; no enrollment secrets are stored in plaintext."""
        be = self.ensure_backend()
        if not be: return {"processed": 0, "mailbox": "not_configured"}
        _, controller_pub = self.mailbox_keys()
        be.put("mailbox/controller.json", json.dumps(self.mailbox_info()).encode())
        processed=0; errors=0
        for path in be.list("mailbox/inbox/"):
            mid=Path(path).stem
            if not mid or len(mid)>100: continue
            existing=self.q("SELECT * FROM mailbox_enrollments WHERE mailbox_id=?",(mid,))
            if existing: continue
            try:
                envelope=json.loads(be.get(path)); payload=crypto.mailbox_decrypt(self._mailbox_priv(),envelope)
                node_pub=str(payload["node_mailbox_pub"]); request=payload["enrollment"]
                res=self.submit_enrollment(str(payload["enroll_token"]),request,"dataset-mailbox")
                claim=str(res["claim_secret"])
                self.x("INSERT INTO mailbox_enrollments(mailbox_id,request_id,node_pub,claim_sealed,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                       (mid,res["request_id"],node_pub,crypto.seal(self.master,claim.encode(),mid.encode()),"challenge",utcnow(),utcnow()))
                self._mailbox_put(be,f"mailbox/outbox/{mid}.json",node_pub,{"state":"challenge","request_id":res["request_id"],"challenge":res["challenge"],"claim_secret":claim})
                processed+=1
            except Exception as exc:
                errors+=1
                self.set_meta(f"mailbox_error_{mid}",f"{type(exc).__name__}: {str(exc)[:180]}")
        # Process proof message once; proof file is immutable and its encrypted content is authenticated.
        for path in be.list("mailbox/proofs/"):
            mid=Path(path).stem; rows=self.q("SELECT * FROM mailbox_enrollments WHERE mailbox_id=? AND state='challenge'",(mid,))
            if not rows: continue
            row=rows[0]
            try:
                proof=crypto.mailbox_decrypt(self._mailbox_priv(),json.loads(be.get(path)))
                claim=crypto.unseal(self.master,row["claim_sealed"],mid.encode()).decode()
                self.verify_proof(row["request_id"],claim,str(proof["signature"]))
                self.x("UPDATE mailbox_enrollments SET state='verified',updated_at=? WHERE mailbox_id=?",(utcnow(),mid))
                self._mailbox_put(be,f"mailbox/outbox/{mid}.json",row["node_pub"],{"state":"pending_approval","request_id":row["request_id"]})
                processed+=1
            except Exception as exc:
                errors+=1; self.x("UPDATE mailbox_enrollments SET state='error',last_error=?,updated_at=? WHERE mailbox_id=?",(type(exc).__name__,utcnow(),mid))
        # Approval/rejection is performed through the same dashboard endpoints; only then publish the encrypted bundle.
        for row in self.q("SELECT * FROM mailbox_enrollments WHERE state IN ('verified','approved_waiting','rejected_waiting')"):
            try:
                enr=self._enrollment(row["request_id"])
                if enr["status"]=="rejected":
                    self._mailbox_put(be,f"mailbox/outbox/{row['mailbox_id']}.json",row["node_pub"],{"state":"rejected"})
                    self.x("UPDATE mailbox_enrollments SET state='rejected',claim_sealed=NULL,updated_at=? WHERE mailbox_id=?",(utcnow(),row["mailbox_id"]))
                    processed+=1; continue
                if enr["status"]!="approved": continue
                claim=crypto.unseal(self.master,row["claim_sealed"],row["mailbox_id"].encode()).decode()
                bundle=self.claim_bundle(row["request_id"],claim)
                if bundle is None: continue
                self._mailbox_put(be,f"mailbox/outbox/{row['mailbox_id']}.json",row["node_pub"],{"state":"approved","bundle":bundle})
                self.x("UPDATE mailbox_enrollments SET state='approved',claim_sealed=NULL,updated_at=? WHERE mailbox_id=?",(utcnow(),row["mailbox_id"]))
                processed+=1
            except Exception as exc:
                errors+=1; self.x("UPDATE mailbox_enrollments SET state='error',last_error=?,updated_at=? WHERE mailbox_id=?",(type(exc).__name__,utcnow(),row["mailbox_id"]))
        return {"processed":processed,"errors":errors,"mailbox":"connected"}

    def _mailbox_priv(self) -> bytes:
        return crypto.unseal(self.master,self.meta("mailbox_priv"),b"mailbox")

    # ------------------------------------------------------------ storage (Hugging Face / local)
    def hf_settings(self) -> dict:
        repo = self.meta("hf_repo", "")
        tok = ""
        if repo and self.meta("hf_token"):
            tok = crypto.unseal(self.master, self.meta("hf_token"), b"hf").decode()
        return {"repo_id": repo, "token": tok}

    def hf_rev(self) -> str:
        h = self.hf_settings()
        return crypto.sha256_hex(f"{h['repo_id']}|{h['token']}".encode())[:12]

    def configure_storage(self, repo_id: str, token: str, backend=None) -> dict:
        """Store the Hugging Face dataset repo + write token (sealed). Nodes receive them on next sync."""
        import re
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*", repo_id):
            raise MeshError("repo_id must look like user/dataset-name")
        if len(token) < 10:
            raise MeshError("token looks invalid")
        be = backend or HFBackend(repo_id, token)            # raises if the token cannot reach/create the repo
        be.put("ntm/ping.txt", f"ntm network {self.network_id} {utcnow()}".encode())
        be.put("mailbox/controller.json", json.dumps(self.mailbox_info()).encode())
        self.set_meta("hf_repo", repo_id)
        self.set_meta("hf_token", crypto.seal(self.master, token.encode(), b"hf"))
        self.backend = be
        self._replicate()
        return {"repo_id": repo_id, "ok": True}

    def clear_storage(self) -> None:
        self.set_meta("hf_repo", "")
        self.x("DELETE FROM mesh_meta WHERE key='hf_token'")
        self.backend = None

    def ensure_backend(self):
        if self.backend is None and self.meta("hf_repo"):
            try:
                h = self.hf_settings()
                self.backend = HFBackend(h["repo_id"], h["token"])
            except Exception:
                self.backend = None
        return self.backend

    def _replicate(self) -> None:
        """Best-effort: put each node's signed dataset where it can fetch it even if we are offline."""
        be = self.backend
        if not be:
            return
        try:
            for n in self.q("SELECT node_id FROM mesh_nodes WHERE status!='revoked'"):
                be.put(f"dataset/{n['node_id']}.json", json.dumps(self.envelope_for(n["node_id"])).encode())
        except Exception:
            pass

    def pull_remote(self) -> dict:
        """Ingest every event batch nodes stored while the Controller/dashboard was closed."""
        be = self.ensure_backend()
        if not be:
            return {"segments": 0, "events": 0, "storage": "none"}
        pubs = {n["node_id"]: n["ed25519_pub"] for n in self.q("SELECT node_id,ed25519_pub FROM mesh_nodes")}
        done = {r["path"] for r in self.q("SELECT path FROM mesh_segments")}
        segs = events = 0
        for path in be.list("events/"):
            if path in done:
                continue
            try:
                evs = open_batch(be.get(path), self.telemetry_key, pubs)
                n = self.ingest(evs, path.split("/")[1], origin="storage")
                self.x("INSERT INTO mesh_segments VALUES(?,?,?)", (path, utcnow(), f"ok:{n}"))
                segs, events = segs + 1, events + n
            except Exception as exc:
                self.x("INSERT OR REPLACE INTO mesh_segments VALUES(?,?,?)", (path, utcnow(), f"rejected:{type(exc).__name__}"))
                self.alert("high", "storage", None, path, f"event batch rejected ({type(exc).__name__}) - possible forgery")
        return {"segments": segs, "events": events, "storage": "ok"}

    # ------------------------------------------------------------ events, alerts, sync
    def ingest(self, events: list[dict], reporter: str, origin: str = "live") -> int:
        added, pending = 0, []
        with self.lock, self.cx() as c:
            for e in events[:MAX_EVENT_BATCH]:
                try:
                    if reporter not in (e["src"], e["dst"]) and reporter != "controller":
                        continue
                    cur = c.execute("INSERT OR IGNORE INTO mesh_events(id,ts,src,dst,kind,verdict,reason,bytes,latency_ms,detail,reporter,origin) "
                                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                                    (str(e["id"])[:64], float(e["ts"]), str(e["src"])[:80], str(e["dst"])[:80], str(e["kind"])[:24],
                                     str(e["verdict"])[:16], str(e.get("reason", ""))[:300], int(e.get("bytes", 0)),
                                     e.get("latency_ms"), json.dumps(e.get("detail", {}))[:2000], reporter, origin))
                    if cur.rowcount:
                        added += 1
                        if e["verdict"] in ("suspicious", "blocked"):
                            pending.append(("high" if e["verdict"] == "blocked" else "medium", e["kind"], reporter, str(e["src"]),
                                            str(e.get("reason", ""))[:300]))
                except (KeyError, ValueError, TypeError):
                    continue
        for a in pending:               # after commit: a second connection must not write inside the open transaction
            self.alert(*a)
        return added

    def alert(self, severity: str, category: str, node: str | None, source: str | None, description: str) -> None:
        key, now = (category, source, description[:60]), time.time()
        if now - self._alert_seen.get(key, 0) < 60:
            return
        self._alert_seen[key] = now
        if len(self._alert_seen) > 4096:
            self._alert_seen.clear()
        self.x("INSERT INTO mesh_alerts(id,ts,severity,category,node,source,description) VALUES(?,?,?,?,?,?,?)",
               (str(uuid.uuid4()), now, severity, category, node, source, description))

    def alerts(self, status: str | None = None, limit: int = 200) -> list[dict]:
        return self.q("SELECT * FROM mesh_alerts" + (" WHERE status=?" if status else "") + " ORDER BY ts DESC LIMIT ?",
                      ((status, limit) if status else (limit,)))

    def ack_alert(self, aid: str, note: str = "") -> None:
        if not self.x("UPDATE mesh_alerts SET status='acknowledged', note=? WHERE id=?", (note[:300], aid)):
            raise MeshError("alert not found", 404)

    def recent_events(self, limit: int = 200, since: float | None = None) -> list[dict]:
        rows = self.q("SELECT * FROM mesh_events WHERE ts > ? ORDER BY ts DESC LIMIT ?", (since or 0, limit))
        for r in rows:
            r["detail"] = json.loads(r["detail"])
        return rows

    def stats(self, window: int = 3600) -> dict:
        since = time.time() - window
        by = {r["verdict"]: r["n"] for r in self.q("SELECT verdict, COUNT(*) n FROM mesh_events WHERE ts>? GROUP BY verdict", (since,))}
        kinds = {r["kind"]: r["n"] for r in self.q("SELECT kind, COUNT(*) n FROM mesh_events WHERE ts>? GROUP BY kind", (since,))}
        total_bytes = self.q("SELECT COALESCE(SUM(bytes),0) b FROM mesh_events WHERE ts>?", (since,))[0]["b"]
        nodes = self.nodes()
        return {"window_s": window, "verdicts": by, "kinds": kinds, "bytes": total_bytes,
                "nodes": {"total": len(nodes), "online": sum(n["online"] for n in nodes),
                          "quarantined": sum(n["status"] == "quarantined" for n in nodes)},
                "open_alerts": len(self.alerts("open")), "dataset_version": int(self.meta("dataset_version", "0")),
                "events_total": self.q("SELECT COUNT(*) n FROM mesh_events")[0]["n"],
                "from_storage": self.q("SELECT COUNT(*) n FROM mesh_events WHERE origin='storage'")[0]["n"]}

    def links(self, window: int = 900) -> list[dict]:
        """Event-derived traffic links plus authenticated agent-to-agent ping telemetry."""
        since = time.time() - window
        rows = self.q("SELECT src,dst,COUNT(*) n, SUM(verdict='accepted') ok, SUM(verdict IN ('denied','blocked')) bad, "
                      "SUM(verdict='suspicious') sus, COALESCE(SUM(bytes),0) bytes, MAX(ts) last FROM mesh_events WHERE ts>? AND src!=dst "
                      "GROUP BY src,dst ORDER BY last DESC LIMIT 200", (since,))
        index = {(r['src'], r['dst']): r for r in rows}
        node_metrics = self.q("SELECT node_id,metrics,last_seen FROM mesh_nodes WHERE status='active'")
        for node in node_metrics:
            try: metrics = json.loads(node['metrics'] or '{}')
            except (TypeError, ValueError): metrics = {}
            peers = metrics.get('peers') if isinstance(metrics.get('peers'), dict) else {}
            for peer_id, report in peers.items():
                if not isinstance(report, dict): continue
                pair = (node['node_id'], peer_id)
                link = index.setdefault(pair, {'src': pair[0], 'dst': pair[1], 'n': 0, 'ok': 0, 'bad': 0, 'sus': 0, 'bytes': 0, 'last': 0})
                link['latency_ms'] = report.get('rtt_ms') if report.get('ok') else None
                link['health'] = 'healthy' if report.get('ok') else 'failed'
                link['last_seen'] = report.get('ts')
                link['last'] = max(float(link.get('last') or 0), float(report.get('ts') or 0))
        for link in index.values():
            link.setdefault('latency_ms', None); link.setdefault('health', 'event-only'); link.setdefault('last_seen', link.get('last'))
        return sorted(index.values(), key=lambda r: r.get('last', 0), reverse=True)[:200]

    def sync(self, node_id: str, body: dict) -> dict:
        m = body.get("metrics")
        mjson = json.dumps(m)[:20000] if isinstance(m, dict) else None
        self.x("UPDATE mesh_nodes SET last_seen=?, metrics=COALESCE(?,metrics), dataset_version=?, dataset_state=?, dataset_error=? WHERE node_id=?",
               (utcnow(), mjson, int(body.get("dataset_version", 0)), str(body.get("dataset_state", ""))[:16],
                str(body.get("dataset_error", ""))[:200], node_id))
        events = body.get("events") or []
        added = self.ingest(events, node_id) if isinstance(events, list) else 0
        cur = int(self.meta("dataset_version", "0"))
        res = {"server_time": utcnow(), "events_accepted": added, "dataset_version": cur}
        if int(body.get("dataset_version", 0)) < cur or body.get("dataset_state") == "expired":
            res["dataset"] = self.envelope_for(node_id)
        # Hugging Face credentials stay on the Controller. Never send dataset write tokens to nodes.
        return res
