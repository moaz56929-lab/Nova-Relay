"""Whole system, real processes' worth of code: join via token -> approve -> two agents -> tunnel + DNS + events,
then Controller goes OFF and the mesh keeps working; storage replay shows the history afterwards."""
import asyncio, json, socket, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from app.mesh_service import MeshService  # noqa: E402
from http_shim import serve  # noqa: E402
from test_mesh_service import LegacyStub  # noqa: E402
from ntm_mesh.mesh import agent as ag  # noqa: E402
from ntm_mesh.mesh.dnsserver import _enc_name  # noqa: E402
import struct  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


async def dns_ask(port, name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setblocking(False)
    s.sendto(struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + _enc_name(name) + struct.pack("!HH", 1, 1), ("127.0.0.1", port))
    data = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(s, 600), 3); s.close()
    return data[3] & 15, (".".join(str(b) for b in data[-4:]) if struct.unpack("!H", data[6:8])[0] else None)


def test_full_mesh_lifecycle_with_controller_offline():
    async def run():
        root = Path(tempfile.mkdtemp(prefix="ntm-e2e-"))
        legacy = LegacyStub()
        svc = MeshService(str(root / "c.db"), str(root / "m.key"), legacy=legacy)
        http, url = serve(svc, legacy)
        storage = root / "storage"
        agents, tasks, ports = {}, [], {}
        for name in ("alpha", "beta"):
            token, _ = svc.create_enroll_token(name, 5)
            home = root / name
            pp, dp = free_port(), free_port()
            ports[name] = (pp, dp)
            r = ag.request_join(url, token, name, "127.0.0.1", home, peer_port=pp)
            assert r["status"] == "pending_admin_approval"
            cfg = ag.NodeConfig(home); cfg.pub.update(bind_host="127.0.0.1", dns_port=dp, local_storage_dir=str(storage)); cfg.save()
            svc.approve(r["request_id"], "admin")
            a = ag.NodeAgent(home, sync_interval=0.5, flush_interval=0.5); agents[name] = a
            tasks.append(asyncio.create_task(a.run()))
        nodes = {n["name"]: n for n in svc.nodes()}
        A, B = nodes["alpha"]["node_id"], nodes["beta"]["node_id"]
        # a real TCP service on beta (upper-casing echo) exposed through a tunnel alpha:15xxx -> beta:svc
        async def h(r, w):
            while d := await r.read(4096):
                w.write(d.upper()); await w.drain()
            w.close()
        echo = await asyncio.start_server(h, "127.0.0.1", 0); eport = echo.sockets[0].getsockname()[1]
        lport = free_port()
        svc.add_tunnel("alpha-to-beta-echo", A, B, lport, eport)
        svc.add_service("echo", B, eport, "echo.beta.ntm")
        svc.add_acl(A, B, None, "allow", None, "alpha may reach beta")
        await asyncio.sleep(3.5)                                   # let agents sync the dataset
        assert all(a.local.version == int(svc.meta("dataset_version")) for a in agents.values())
        # 1) tunnel moves bytes
        r, w = await asyncio.open_connection("127.0.0.1", lport); w.write(b"mesh works"); await w.drain()
        assert await asyncio.wait_for(r.read(32), 5) == b"MESH WORKS"; w.close()
        # 2) service proxy at beta's overlay-mapped loopback address (127.77.x.y) + private DNS answer pointing to it
        rc, ip = await dns_ask(ports["alpha"][1], "echo.beta.ntm")
        assert rc == 0 and ip and ip.startswith("127.77."), (rc, ip)
        r, w = await asyncio.open_connection(ip, eport); w.write(b"via dns"); await w.drain()
        assert await asyncio.wait_for(r.read(32), 5) == b"VIA DNS"; w.close()
        assert (await dns_ask(ports["alpha"][1], "google.com"))[0] == 5          # REFUSED, no leak
        assert (await dns_ask(ports["alpha"][1], "ghost.ntm"))[0] == 3           # NXDOMAIN
        # 3) reverse direction denied (default deny): beta cannot reach alpha
        try:
            await agents["beta"].net.ping(A); raise AssertionError("beta->alpha must be denied")
        except ConnectionError:
            pass
        await asyncio.sleep(2)
        ev = svc.recent_events(500)
        assert any(e["kind"] == "tunnel" and e["verdict"] == "accepted" for e in ev)
        assert any(e["verdict"] == "denied" for e in ev)
        assert [n for n in svc.nodes() if n["online"]], "controller must see nodes online"
        # 4) Controller goes OFF. Tunnel keeps working; DNS keeps answering.
        http.shutdown(); http.server_close()
        await asyncio.sleep(1)
        r, w = await asyncio.open_connection("127.0.0.1", lport); w.write(b"still up"); await w.drain()
        assert await asyncio.wait_for(r.read(32), 5) == b"STILL UP"; w.close()
        assert (await dns_ask(ports["alpha"][1], "beta.ntm"))[0] == 0
        await asyncio.sleep(2.5)                                    # agents flush sealed events to storage meanwhile
        for a in agents.values(): a.stop_event.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        echo.close()
        # 5) Controller comes back later: replay from storage shows the offline traffic
        before = svc.stats()["events_total"]
        svc.configure_storage("user/ntm-state", "hf_dummytoken123", backend=ag.LocalBackend(storage))
        res = svc.pull_remote()
        assert res["segments"] >= 2 and res["events"] > 0, res
        assert any(e["origin"] == "storage" for e in svc.recent_events(1000))
    asyncio.run(run())
