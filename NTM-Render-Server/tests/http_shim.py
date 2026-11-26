"""Stdlib HTTP front for MeshService with the same node-facing contract as the FastAPI routes (test helper)."""
import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from app.mesh_service import MeshError


def serve(svc, legacy):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        def _run(self, method):
            try:
                p = self.path
                if method == "POST" and p == "/api/v1/enrollments":
                    return self._send(202, svc.submit_enrollment(self.headers.get("X-Enroll-Token", ""), self._body(), self.client_address[0]))
                if method == "POST" and p.endswith("/verify"):
                    rid = p.split("/")[-2]
                    return self._send(200, svc.verify_proof(rid, self.headers.get("X-Claim-Secret", ""), self._body()["signature"]))
                if method == "GET" and p.endswith("/bundle"):
                    b = svc.claim_bundle(p.split("/")[-2], self.headers.get("X-Claim-Secret", ""))
                    return self._send(202, {"status": "pending"}) if b is None else self._send(200, b)
                if method == "POST" and p == "/api/v1/node/sync":
                    import hashlib
                    tok = self.headers.get("X-Node-Token", "")
                    node = next((n for n in legacy.nodes.values() if n["token_hash"] == hashlib.sha256(tok.encode()).hexdigest()), None)
                    if not node: return self._send(401, {"detail": "bad node token"})
                    return self._send(200, svc.sync(node["id"], self._body()))
                self._send(404, {"detail": "nope"})
            except MeshError as e:
                self._send(e.status, {"detail": str(e)})
        def do_GET(self): self._run("GET")
        def do_POST(self): self._run("POST")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"
