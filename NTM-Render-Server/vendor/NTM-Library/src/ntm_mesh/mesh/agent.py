"""NTM node agent: joins the mesh, keeps the signed dataset fresh, runs the data plane and local DNS.

Control from the server is DECLARATIVE: the Controller signs a dataset (peers, tunnels, services,
ACL, DNS) and the agent reconciles to it. There is no remote-command channel and no shell.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import socket
import time
import uuid
import urllib.error
import urllib.request
from pathlib import Path

from . import crypto, dataset as dsmod, pki
from .defender import Defender
from .dnsserver import DnsServer
from .acl import PolicyEngine
from .names import ZoneBook
from .peer import PeerNet, proxy_ip
from .store import EventStore, HFBackend, LocalBackend, make_event

log = logging.getLogger("ntm.agent")
DEFAULT_HOME = Path(os.environ.get("NTM_HOME", "~/.config/ntm")).expanduser()


def _http(method: str, url: str, body: dict | None = None, headers: dict | None = None,
          timeout: float = 15, cafile: str | None = None) -> tuple[int, dict]:
    if not url.startswith(("https://", "http://127.", "http://localhost", "http://[::1]")):
        raise ValueError("HTTPS is required for non-loopback controllers")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    ctx = None
    if cafile:
        import ssl
        ctx = ssl.create_default_context(cafile=cafile)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {}


class NodeConfig:
    def __init__(self, home: Path):
        self.home = Path(home).expanduser()
        self.home.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.pub: dict = self._read("node.json")
        self.secret: dict = self._read("secrets.json")

    def _read(self, name: str) -> dict:
        f = self.home / name
        return json.loads(f.read_text()) if f.exists() else {}

    def save(self) -> None:
        crypto.write_private(self.home / "node.json", json.dumps(self.pub, indent=2).encode())
        crypto.write_private(self.home / "secrets.json", json.dumps(self.secret).encode())

    @property
    def joined(self) -> bool:
        return bool(self.pub.get("node_id") and self.secret.get("node_token"))


# ============================================================ enrollment (outbound only)
def request_join(server: str, enroll_token: str, name: str, advertise_host: str, home: Path | str = DEFAULT_HOME,
                 peer_port: int = 7443, server_type: str = "other", cafile: str | None = None) -> dict:
    """Generate keys locally, submit the enrollment request using the temporary token, prove key possession."""
    cfg = NodeConfig(Path(home))
    if cfg.pub.get("pending") or cfg.joined:
        raise FileExistsError(f"{cfg.home} already holds an enrollment; use another --home or remove it")
    idk, idpub = crypto.gen_ed25519()
    tls_key, csr = pki.make_node_tls(name)
    node_id = str(uuid.uuid4())
    crypto.write_private(cfg.home / "identity.key", crypto.priv_raw(idk))
    crypto.write_private(cfg.home / "tls.key.pem", tls_key)
    server = server.rstrip("/")
    st, res = _http("POST", server + "/api/v1/enrollments", {
        "node_id": node_id, "name": name, "server_type": server_type, "internal_address": advertise_host,
        "requested_permissions": ["heartbeat"], "csr_pem": csr, "peer_port": peer_port,
        "identity_payload": {"identity_type": "ed25519", "ed25519_public_key": idpub}},
        {"X-Enroll-Token": enroll_token}, cafile=cafile)
    if st != 202:
        raise RuntimeError(f"enrollment refused ({st}): {res.get('detail', res)}")
    sig = crypto.b64e(idk.sign(res["challenge"].encode()))
    st, v = _http("POST", f"{server}/api/v1/enrollments/{res['request_id']}/verify", {"signature": sig},
                  {"X-Claim-Secret": res["claim_secret"]}, cafile=cafile)
    if st != 200 or not v.get("proof_verified"):
        raise RuntimeError(f"identity proof failed ({st})")
    cfg.pub = {"server": server, "node_id": node_id, "name": name, "advertise_host": advertise_host,
               "peer_port": peer_port, "bind_host": "0.0.0.0", "dns_port": 5354, "cafile": cafile,
               "pending": {"request_id": res["request_id"]}}
    cfg.secret = {"claim_secret": res["claim_secret"]}
    cfg.save()
    return {"request_id": res["request_id"], "node_id": node_id, "status": "pending_admin_approval", "home": str(cfg.home)}


def claim_bundle(cfg: NodeConfig) -> bool:
    """Poll once for the approved bundle. True when the node became a full member."""
    p = cfg.pub.get("pending")
    if not p:
        return cfg.joined
    st, res = _http("GET", f"{cfg.pub['server']}/api/v1/enrollments/{p['request_id']}/bundle", None,
                    {"X-Claim-Secret": cfg.secret["claim_secret"]}, cafile=cfg.pub.get("cafile"))
    if st == 202:
        return False
    if st != 200:
        raise RuntimeError(f"enrollment {'rejected' if st in (403, 410) else 'error'} ({st}): {res.get('detail', '')}")
    (cfg.home / "tls.cert.pem").write_text(res["cert_pem"])
    (cfg.home / "ca.pem").write_text(res["ca_pem"])
    cfg.pub.update({"controller_pub": res["controller_pub"], "network_id": res["network_id"],
                    "overlay_ip": res["overlay_ip"], "hf_repo": (res.get("hf") or {}).get("repo_id", "")})
    cfg.pub.pop("pending", None)
    cfg.secret = {"node_token": res["node_token"], "telemetry_key": res["telemetry_key"],
                  "hf_token": ""}
    cfg.save()
    ds = dsmod.LocalDataset(cfg.home / "state", cfg.pub["controller_pub"], cfg.pub["network_id"])
    if res.get("dataset"):
        ds.apply(res["dataset"])
    return True


# ============================================================ runtime
class NodeAgent:
    def __init__(self, home: Path | str = DEFAULT_HOME, sync_interval: float = 10, flush_interval: float = 15):
        self.cfg = NodeConfig(Path(home))
        self.sync_interval, self.flush_interval = sync_interval, flush_interval
        self.stop_event = asyncio.Event()
        self.live: list[dict] = []
        self.peer_health: dict[str, dict] = {}
        self._metrics_sample = (time.time(), 0)
        self.pending_task_results: list[dict] = []
        self.controller_ok = False
        self.last_sync = 0.0
        self.dns: DnsServer | None = None

    # ---- setup
    def _prepare(self) -> None:
        c = self.cfg
        # 0.5.0 migration: remove legacy Controller-distributed HF credentials from node storage.
        if c.secret.pop("hf_token", None) is not None or c.pub.pop("hf_repo", None) is not None:
            c.save()
        self.node_id = c.pub["node_id"]
        self.ca_pem = (c.home / "ca.pem").read_text()
        self.cert_pem = (c.home / "tls.cert.pem").read_text()
        self.tls_key = (c.home / "tls.key.pem").read_bytes()
        self.idk = crypto.load_ed25519((c.home / "identity.key").read_bytes())
        self.local = dsmod.LocalDataset(c.home / "state", c.pub["controller_pub"], c.pub["network_id"])
        self.defender = Defender()
        self.remote = self._make_remote()
        self.store = EventStore(self.node_id, self.idk, crypto.b64d(c.secret["telemetry_key"]), c.home / "spool", self.remote)
        self.net = PeerNet(self.node_id, self.ca_pem, self.cert_pem, self.tls_key, lambda: self.local.current,
                           self.emit, self.defender)

    def _make_remote(self):
        mailbox=self.cfg.pub.get("mailbox") or {}
        repo, tok = mailbox.get("repo_id"), self.cfg.secret.get("dataset_token")
        if self.cfg.pub.get("local_storage_dir"):         # NAS / shared folder / tests
            return LocalBackend(self.cfg.pub["local_storage_dir"])
        if repo and tok:
            try:
                return HFBackend(repo, tok)
            except Exception as exc:
                log.warning("Hugging Face storage unavailable: %s", type(exc).__name__)
        return None

    def emit(self, ev: dict) -> None:
        self.store.add(ev)
        self.live.append(ev)
        if len(self.live) > 5000:
            del self.live[:1000]

    # ---- reconcile desired state from the signed dataset
    def wanted_bindings(self) -> dict:
        ds = self.local.current
        if not ds or self.local.state() == "expired":
            return {}
        pol, me = PolicyEngine(ds), self.node_id
        nodes = {n["id"]: n for n in ds["nodes"]}
        out = {}
        for t in ds.get("tunnels", []):
            if t.get("enabled", True) and t["from_node"] == me:
                key = f"tun:{t['id']}"
                out[key] = {"sig": json.dumps(t, sort_keys=True), "host": t.get("listen_host", "127.0.0.1"),
                            "port": int(t["listen_port"]), "node": t["to_node"],
                            "hello": {"op": "connect", "tunnel": t["id"]}}
        for s in ds.get("services", []):
            if not s.get("enabled", True) or s["node_id"] == me or s["node_id"] not in nodes:
                continue
            allowed, _, _ = pol.check(me, s["node_id"], s["id"], int(s["port"]))
            if allowed:
                out[f"svc:{s['id']}"] = {"sig": json.dumps(s, sort_keys=True),
                                         "host": proxy_ip(nodes[s["node_id"]]["overlay_ip"]),
                                         "port": int(s["port"]), "node": s["node_id"],
                                         "hello": {"op": "connect", "service": s["id"]}}
        return out

    async def reconcile(self) -> None:
        await self.net.sync_bindings(self.wanted_bindings())

    # ---- controller / Hugging Face sync
    def _sync_once(self) -> dict | None:
        c = self.cfg
        events, self.live = self.live[:500], self.live[500:]
        body = {"dataset_version": self.local.version, "dataset_state": self.local.state(),
                "dataset_error": self.local.last_error, "events": events, "hf_rev": self._hf_rev(),
                "metrics": self.metrics(), "task_results": self.pending_task_results[:20]}
        try:
            st, res = _http("POST", c.pub["server"] + "/api/v1/node/sync", body,
                            {"X-Node-Token": c.secret["node_token"]}, cafile=c.pub.get("cafile"))
        except Exception:
            st, res = 0, {}
        if st != 200:
            self.live = events + self.live              # keep for the next attempt
            self.controller_ok = False
            return None
        self.controller_ok, self.last_sync = True, time.time()
        self.pending_task_results = self.pending_task_results[20:]
        return res

    def _hf_rev(self) -> str:
        return crypto.sha256_hex(f"{self.cfg.pub.get('hf_repo','')}|{self.cfg.secret.get('hf_token','')}".encode())[:12]

    def metrics(self) -> dict:
        now = time.time(); total = int(self.net.bytes_total)
        prev_t, prev_b = self._metrics_sample
        rate = max(0.0, (total - prev_b) / max(now - prev_t, 0.25))
        self._metrics_sample = (now, total)
        capabilities = ["heartbeat", "peer_tls13", "mesh_ping", "event_spool", "signed_dataset", "service_proxy"]
        if self.cfg.pub.get("provider"):
            capabilities.append("runtime_metadata")
        return {"host": socket.gethostname(), "platform": platform.platform(), "agent": "0.4.1",
                "provider": self.cfg.pub.get("provider", "unknown"), "runtime": self.cfg.pub.get("runtime", "unknown"),
                "capabilities": self.cfg.pub.get("capabilities", capabilities),
                "active_sessions": self.net.active_sessions, "bytes_total": total, "throughput_bps": round(rate, 2),
                "defender": self.defender.snapshot(), "peers": self.peer_health,
                "dns_queries": self.dns.queries if self.dns else 0, "spooled": self.store.spooled(),
                "bindings": len(self.net.bindings), "controller_ok": self.controller_ok,
                "storage": "controller-archive/local-spool",
                "storage_error": self.store.last_flush_error}

    async def sync_loop(self) -> None:
        while not self.stop_event.is_set():
            res = await asyncio.to_thread(self._sync_once)
            changed = False
            if res:
                if res.get("dataset") and self.local.apply(res["dataset"]):
                    changed = True
                tasks = res.get("tasks") or []
                if tasks:
                    from .tasks import execute_task
                    for task in tasks[:10]:
                        result = await asyncio.to_thread(execute_task, task, self.cfg.home)
                        self.pending_task_results.append(result)
            elif self.remote:
                changed = await asyncio.to_thread(self._dataset_transport_sync)
            if changed:
                await self.reconcile()
            await self._wait(self.sync_interval)

    def _dataset_transport_sync(self) -> bool:
        """Signed status/job exchange through a private Dataset for outbound-only notebook nodes."""
        if not self.remote: return False
        now=time.time(); report={"node":self.node_id,"ts":now,"metrics":self.metrics(),
            "dataset_version":self.local.version,"dataset_state":self.local.state()}
        self.remote.put(f"ntm/status/{self.node_id}.json",json.dumps({"body":report,"sig":crypto.sign(self.idk,report)}).encode())
        try:
            env=json.loads(self.remote.get(f"dataset/{self.node_id}.json")); changed=self.local.apply(env)
        except Exception: changed=False
        try:
            tasks_env=json.loads(self.remote.get(f"ntm/tasks/{self.node_id}.json"))
            body=tasks_env.get("body",{})
            if not crypto.verify(self.cfg.pub["controller_pub"],body,tasks_env.get("sig","")): raise ValueError("invalid task signature")
            if time.time()-float(body.get("ts",0))>300: raise ValueError("expired task envelope")
            if isinstance(body.get("sealed"),dict) and body["sealed"].get("v")==1 and self.cfg.secret.get("mailbox_priv"):
                task_data=crypto.mailbox_decrypt(crypto.b64d(self.cfg.secret["mailbox_priv"]),body["sealed"])
            else:
                task_data=json.loads(crypto.unseal(crypto.b64d(self.cfg.secret["telemetry_key"]),body["sealed"],self.node_id.encode()))
            done_path=self.cfg.home/"state"/"task_done.json"; done=set(json.loads(done_path.read_text())) if done_path.exists() else set()
            from .tasks import execute_task
            for task in task_data.get("tasks",[])[:10]:
                if task.get("id") in done: continue
                result=execute_task(task,self.cfg.home); result_body={"node":self.node_id,"ts":time.time(),"result":result}
                result_body["sealed"]=crypto.seal(crypto.b64d(self.cfg.secret["telemetry_key"]),crypto.canonical(result_body),self.node_id.encode())
                result_body.pop("result",None)
                self.remote.put(f"ntm/task-results/{self.node_id}/{task['id']}.json",json.dumps({"body":result_body,"sig":crypto.sign(self.idk,result_body)}).encode())
                done.add(task.get("id")); done_path.write_text(json.dumps(sorted(done)[-500:]))
        except Exception: pass
        return changed

    def _pull_dataset_from_remote(self) -> bool:
        try:
            env = json.loads(self.remote.get(f"dataset/{self.node_id}.json"))
        except Exception:
            return False
        return self.local.apply(env)

    async def flush_loop(self) -> None:
        while not self.stop_event.is_set():
            await asyncio.to_thread(self.store.flush)
            await self._wait(self.flush_interval)

    async def health_loop(self) -> None:
        """Measure real peer reachability/latency; results go out in the next sync."""
        while not self.stop_event.is_set():
            ds = self.local.current
            if ds and self.local.state() != "expired":
                pol = PolicyEngine(ds)
                for n in ds["nodes"]:
                    if n["id"] == self.node_id or n.get("status") != "active":
                        continue
                    if not pol.check(self.node_id, n["id"])[0]:
                        continue
                    try:
                        rtt = await self.net.ping(n["id"])
                        self.peer_health[n["id"]] = {"ok": True, "rtt_ms": rtt, "ts": time.time()}
                    except Exception as exc:
                        self.peer_health[n["id"]] = {"ok": False, "error": type(exc).__name__, "ts": time.time()}
            await self._wait(30)

    async def _wait(self, secs: float) -> None:
        try:
            await asyncio.wait_for(self.stop_event.wait(), secs)
        except asyncio.TimeoutError:
            pass

    async def run(self) -> None:
        c = self.cfg
        while not self.stop_event.is_set() and not c.joined:
            if c.pub.get("pending", {}).get("mailbox"):
                from ..mailbox import claim_mailbox_bundle
                ready=await asyncio.to_thread(claim_mailbox_bundle,c)
            else:
                ready=await asyncio.to_thread(claim_bundle,c)
            if ready: break
            log.info("enrollment pending administrator approval (mailbox polling if configured)...")
            await self._wait(5)
        if self.stop_event.is_set():
            return
        c.secret, c.pub = c._read("secrets.json"), c._read("node.json")
        self._prepare()
        await self.net.listen(c.pub.get("bind_host", "0.0.0.0"), int(c.pub["peer_port"]))
        try:
            self.dns, port = await DnsServer.start("127.0.0.1", int(c.pub.get("dns_port", 5354)), lambda: self.local.current,
                                                   self.node_id, self.emit)
            log.info("private DNS on 127.0.0.1:%s", port)
        except OSError as exc:
            log.warning("DNS server not started: %s", exc)
        await self.reconcile()
        log.info("node %s online (dataset v%s, %s)", c.pub["name"], self.local.version, self.local.state())
        try:
            await asyncio.gather(self.sync_loop(), self.flush_loop(), self.health_loop())
        finally:
            await self.net.close()
            if self.dns:
                self.dns.close()
            await asyncio.to_thread(self.store.flush)
