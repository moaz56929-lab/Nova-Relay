"""Real node-to-node data plane: mutual-TLS 1.3 sessions, ACL-enforced tunnels and service proxies.

Wire protocol (inside TLS): 4-byte length + JSON control frames, then optional raw byte pipe.
  ping    -> pong            (liveness / latency)
  echo    -> echo            (data-transfer self-test, <=32 KiB)
  connect -> ok | deny       (then raw bidirectional stream to a local service port)
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import ssl
import time
from typing import Callable

from . import pki
from .acl import PolicyEngine
from .defender import Defender
from .store import make_event

log = logging.getLogger("ntm.peer")
MAX_FRAME = 65536
MAX_ECHO = 32768


class ProtocolError(Exception):
    pass


async def send_frame(w: asyncio.StreamWriter, obj: dict) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    w.write(len(data).to_bytes(4, "big") + data)
    await w.drain()


async def recv_frame(r: asyncio.StreamReader, timeout: float = 15) -> dict:
    hdr = await asyncio.wait_for(r.readexactly(4), timeout)
    n = int.from_bytes(hdr, "big")
    if n == 0 or n > MAX_FRAME:
        raise ProtocolError(f"illegal frame length {n}")
    try:
        obj = json.loads(await asyncio.wait_for(r.readexactly(n), timeout))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProtocolError("frame is not valid JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("frame must be an object")
    return obj


def proxy_ip(overlay_ip: str) -> str:
    """Overlay 10.77.a.b is reachable locally as 127.77.a.b (whole 127/8 is loopback on Linux)."""
    parts = overlay_ip.split(".")
    return "127." + ".".join(parts[1:])


async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter, counter: list) -> None:
    try:
        while data := await r.read(65536):
            counter[0] += len(data)
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError, ssl.SSLError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def bridge(r1, w1, r2, w2) -> int:
    counter = [0]
    await asyncio.gather(pipe(r1, w2, counter), pipe(r2, w1, counter))
    return counter[0]


class PeerNet:
    def __init__(self, node_id: str, ca_pem: str, cert_pem: str, key_pem: bytes,
                 get_dataset: Callable[[], dict | None], emit: Callable[[dict], None],
                 defender: Defender | None = None):
        self.me, self.get_ds, self.emit = node_id, get_dataset, emit
        self.sctx = pki.server_context(ca_pem, cert_pem, key_pem)
        self.cctx = pki.client_context(ca_pem, cert_pem, key_pem)
        self.defender = defender or Defender()
        self.server: asyncio.AbstractServer | None = None
        self.bindings: dict[str, tuple] = {}      # key -> (signature, asyncio server)
        self.active_sessions = 0
        self.bytes_total = 0

    # ------------------------------------------------------------ server side
    async def listen(self, host: str, port: int) -> int:
        self.server = await asyncio.start_server(self._accept, host, port)
        return self.server.sockets[0].getsockname()[1]

    async def _reject(self, w, src, kind, verdict, reason):
        self.emit(make_event(src=src, dst=self.me, kind=kind, verdict=verdict, reason=reason))
        try:
            w.close()
        except Exception:
            pass

    async def _accept(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        ip = (w.get_extra_info("peername") or ("?",))[0]
        ok, why = self.defender.admit(ip)
        if not ok:
            return await self._reject(w, ip, "handshake", "blocked", why)
        try:
            await asyncio.wait_for(w.start_tls(self.sctx), 10)
        except (ssl.SSLError, OSError, asyncio.TimeoutError, ConnectionError):
            outcome = self.defender.note(ip, "suspicious")
            return await self._reject(w, ip, "handshake", "suspicious",
                                      "TLS handshake without a valid mesh certificate" + (" - source blocked" if outcome else ""))
        sslobj = w.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        if not der:
            return await self._reject(w, ip, "handshake", "denied", "no client certificate")
        peer = pki.node_id_from_cert(der) or "?"
        fp = hashlib.sha256(der).hexdigest()
        ds = self.get_ds()
        if not ds:
            return await self._reject(w, peer, "handshake", "denied", "node has no network dataset yet")
        if fp in set(ds.get("revoked_fps", [])):
            self.defender.note(peer, "denied")
            return await self._reject(w, peer, "handshake", "denied", "certificate revoked")
        self.active_sessions += 1
        try:
            await self._session(r, w, peer, ip, ds)
        except (ProtocolError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            self.defender.note(peer, "suspicious")
            self.emit(make_event(src=peer, dst=self.me, kind="frame", verdict="suspicious",
                                 reason=f"malformed or stalled session: {type(exc).__name__}"))
        except (ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            self.active_sessions -= 1
            try:
                w.close()
            except Exception:
                pass

    async def _session(self, r, w, peer: str, ip: str, ds: dict) -> None:
        pol = PolicyEngine(ds)
        frame = await recv_frame(r)
        op = frame.get("op")
        if op == "ping":
            allowed, rule, why = pol.check(peer, self.me)
            if not allowed:
                self.defender.note(peer, "denied")
                self.emit(make_event(src=peer, dst=self.me, kind="ping", verdict="denied", reason=why))
                return await send_frame(w, {"op": "deny", "reason": why})
            self.defender.note(peer, "accepted")
            self.emit(make_event(src=peer, dst=self.me, kind="ping", verdict="accepted", reason=why))
            return await send_frame(w, {"op": "pong", "t": frame.get("t")})
        if op == "echo":
            allowed, rule, why = pol.check(peer, self.me)
            raw = base64.b64decode(str(frame.get("data", "")), validate=True) if frame.get("data") else b""
            if not allowed or len(raw) > MAX_ECHO:
                self.defender.note(peer, "denied" if not allowed else "suspicious")
                self.emit(make_event(src=peer, dst=self.me, kind="echo", verdict="denied", reason=why if not allowed else "payload too large"))
                return await send_frame(w, {"op": "deny", "reason": why})
            self.bytes_total += len(raw)
            self.defender.note(peer, "accepted")
            self.emit(make_event(src=peer, dst=self.me, kind="echo", verdict="accepted", bytes_=len(raw)))
            return await send_frame(w, {"op": "echo", "data": frame.get("data", "")})
        if op == "connect":
            return await self._connect(r, w, peer, frame, ds, pol)
        raise ProtocolError(f"unknown op {op!r}")

    async def _connect(self, r, w, peer, frame, ds, pol: PolicyEngine) -> None:
        svc_id, tun_id = frame.get("service"), frame.get("tunnel")
        port, label, kind = None, "", "tunnel"
        if tun_id:
            t = next((x for x in ds.get("tunnels", []) if x["id"] == tun_id and x.get("enabled", True)), None)
            if not t or t["to_node"] != self.me or t["from_node"] != peer:
                self.defender.note(peer, "denied")
                self.emit(make_event(src=peer, dst=self.me, kind="tunnel", verdict="denied", reason="unknown or foreign tunnel"))
                return await send_frame(w, {"op": "deny", "reason": "unknown tunnel"})
            port, label = int(t["target_port"]), t["name"]
        elif svc_id:
            s = next((x for x in ds.get("services", []) if x["id"] == svc_id and x.get("enabled", True)), None)
            if not s or s["node_id"] != self.me:
                self.defender.note(peer, "denied")
                self.emit(make_event(src=peer, dst=self.me, kind="service", verdict="denied", reason="unknown service"))
                return await send_frame(w, {"op": "deny", "reason": "unknown service"})
            port, label, kind = int(s["port"]), s["name"], "service"
        else:
            raise ProtocolError("connect needs service or tunnel")
        allowed, rule, why = pol.check(peer, self.me, svc_id, port)
        if not allowed:
            outcome = self.defender.note(peer, "denied")
            self.emit(make_event(src=peer, dst=self.me, kind=kind, verdict="denied", reason=why,
                                 detail={"target": label, "port": port, "auto_blocked": bool(outcome)}))
            return await send_frame(w, {"op": "deny", "reason": why})
        try:
            tr, tw = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 5)
        except (OSError, asyncio.TimeoutError):
            self.emit(make_event(src=peer, dst=self.me, kind=kind, verdict="denied", reason="target service not reachable",
                                 detail={"target": label, "port": port}))
            return await send_frame(w, {"op": "deny", "reason": "target service not reachable"})
        self.defender.note(peer, "accepted")
        self.emit(make_event(src=peer, dst=self.me, kind=kind, verdict="accepted", reason=why,
                             detail={"target": label, "port": port, "rule": rule}))
        await send_frame(w, {"op": "ok"})
        t0 = time.monotonic()
        nbytes = await bridge(r, w, tr, tw)
        self.bytes_total += nbytes
        self.emit(make_event(src=peer, dst=self.me, kind=kind, verdict="accepted", reason="session closed",
                             bytes_=nbytes, latency_ms=round((time.monotonic() - t0) * 1000, 1),
                             detail={"target": label, "closed": True}))

    # ------------------------------------------------------------ client side
    def _endpoint(self, node_id: str) -> tuple[str, int]:
        ds = self.get_ds() or {}
        n = next((x for x in ds.get("nodes", []) if x["id"] == node_id), None)
        if not n or n.get("status") != "active":
            raise ConnectionError("peer unknown or not active in dataset")
        return n["endpoint"]["host"], int(n["endpoint"]["port"])

    async def dial(self, node_id: str, timeout: float = 8):
        host, port = self._endpoint(node_id)
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=self.cctx), timeout)
        der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        if pki.node_id_from_cert(der) != node_id:      # pin: the peer must be exactly who the dataset says
            w.close()
            raise ConnectionError("peer certificate does not match expected node identity")
        return r, w

    async def ping(self, node_id: str) -> float:
        t0 = time.monotonic()
        r, w = await self.dial(node_id)
        try:
            await send_frame(w, {"op": "ping", "t": time.time()})
            resp = await recv_frame(r)
        finally:
            w.close()
        if resp.get("op") != "pong":
            raise ConnectionError(resp.get("reason", "denied"))
        return round((time.monotonic() - t0) * 1000, 2)

    async def echo(self, node_id: str, payload: bytes) -> bytes:
        r, w = await self.dial(node_id)
        try:
            await send_frame(w, {"op": "echo", "data": base64.b64encode(payload).decode()})
            resp = await recv_frame(r)
        finally:
            w.close()
        if resp.get("op") != "echo":
            raise ConnectionError(resp.get("reason", "denied"))
        return base64.b64decode(resp["data"])

    async def _forward(self, node_id: str, hello: dict, lr: asyncio.StreamReader, lw: asyncio.StreamWriter) -> None:
        try:
            r, w = await self.dial(node_id)
            await send_frame(w, hello)
            resp = await recv_frame(r)
            if resp.get("op") != "ok":
                raise ConnectionError(resp.get("reason", "denied"))
        except (OSError, ConnectionError, ProtocolError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            self.emit(make_event(src=self.me, dst=node_id, kind="tunnel", verdict="denied",
                                 reason=f"outbound failed: {exc}"[:200]))
            lw.close()
            return
        await bridge(lr, lw, r, w)

    # ------------------------------------------------------------ local listeners
    async def sync_bindings(self, wanted: dict[str, dict]) -> None:
        """wanted: key -> {host, port, node, hello}. Start missing, restart changed, stop removed."""
        for key in list(self.bindings):
            sig, srv = self.bindings[key]
            if key not in wanted or wanted[key]["sig"] != sig:
                srv.close()
                await srv.wait_closed()
                del self.bindings[key]
        for key, b in wanted.items():
            if key in self.bindings:
                continue

            async def handler(lr, lw, b=b):
                await self._forward(b["node"], b["hello"], lr, lw)
            try:
                srv = await asyncio.start_server(handler, b["host"], b["port"])
                self.bindings[key] = (b["sig"], srv)
            except OSError as exc:
                log.warning("cannot bind %s:%s (%s)", b["host"], b["port"], exc)
                self.emit(make_event(src=self.me, dst=self.me, kind="binding", verdict="denied",
                                     reason=f"cannot bind {b['host']}:{b['port']}: {exc.strerror or exc}"))

    async def close(self) -> None:
        for _, srv in self.bindings.values():
            srv.close()
        self.bindings.clear()
        if self.server:
            self.server.close()
            await self.server.wait_closed()
