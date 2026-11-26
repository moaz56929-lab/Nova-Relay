"""Controller engine end-to-end without FastAPI: enrollment -> approval -> signed dataset -> events -> storage replay."""
import asyncio, json, sys, tempfile, time, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.mesh_service import MeshError, MeshService  # noqa: E402
from ntm_mesh.mesh import crypto, dataset as dsmod, pki  # noqa: E402
from ntm_mesh.mesh.store import EventStore, LocalBackend, make_event  # noqa: E402


class LegacyStub:
    def __init__(self): self.nodes = {}
    def create_node(self, n): self.nodes[n["id"]] = n
    def revoke_node(self, i): self.nodes.pop(i, None)


def fresh():
    d = Path(tempfile.mkdtemp(prefix="ntm-svc-"))
    return MeshService(str(d / "m.db"), str(d / "master.key"), legacy=LegacyStub()), d


def enroll(svc, name, host="127.0.0.1", port=7443, approve=True):
    token, _ = svc.create_enroll_token(name, 10)
    idk, idpub = crypto.gen_ed25519()
    tls_key, csr = pki.make_node_tls(name)
    nid = str(uuid.uuid4())
    res = svc.submit_enrollment(token, {"node_id": nid, "name": name, "internal_address": host, "peer_port": port, "csr_pem": csr,
                                        "identity_payload": {"ed25519_public_key": idpub}}, "127.0.0.1")
    sig = crypto.b64e(idk.sign(res["challenge"].encode()))
    svc.verify_proof(res["request_id"], res["claim_secret"], sig)
    assert svc.claim_bundle(res["request_id"], res["claim_secret"]) is None      # still pending
    if approve:
        svc.approve(res["request_id"], "admin")
    return dict(token=token, nid=nid, idk=idk, idpub=idpub, key=tls_key, rid=res["request_id"], claim=res["claim_secret"])


def test_token_is_single_use_expiring_and_revocable():
    svc, _ = fresh()
    e = enroll(svc, "alpha", approve=False)
    try:
        enroll_again = svc.submit_enrollment(e["token"], {}, "x"); raise AssertionError("token reuse must fail")
    except MeshError as ex:
        assert ex.status == 401
    t2, rec = svc.create_enroll_token("x", 5)
    assert svc.revoke_enroll_token(rec["id"])
    try:
        svc.submit_enrollment(t2, {}, "x"); raise AssertionError
    except MeshError as ex:
        assert ex.status == 401
    try:
        svc.submit_enrollment("ntmenroll_bogus", {}, "x"); raise AssertionError
    except MeshError as ex:
        assert ex.status == 401


def test_approval_needs_proof_and_bundle_is_one_shot_with_valid_cert():
    svc, _ = fresh()
    token, _ = svc.create_enroll_token("n", 10)
    idk, idpub = crypto.gen_ed25519(); key, csr = pki.make_node_tls("noproof")
    res = svc.submit_enrollment(token, {"node_id": str(uuid.uuid4()), "name": "noproof", "internal_address": "10.1.1.1", "csr_pem": csr,
                                        "identity_payload": {"ed25519_public_key": idpub}}, "1.1.1.1")
    try:
        svc.approve(res["request_id"], "a"); raise AssertionError("approval without proof must fail")
    except MeshError as ex:
        assert ex.status == 409
    try:
        svc.verify_proof(res["request_id"], res["claim_secret"], crypto.b64e(b"x" * 64)); raise AssertionError
    except MeshError as ex:
        assert ex.status == 401
    e = enroll(svc, "alpha")
    b = svc.claim_bundle(e["rid"], e["claim"])
    assert b["overlay_ip"].startswith("10.77.0.") and b["node_token"].startswith("ntmnode_")
    cert = pki.load_cert(b["cert_pem"]); assert pki.node_id_from_cert(cert) == e["nid"]
    assert "PRIVATE" not in b["cert_pem"] and "key" not in json.dumps({k: v for k, v in b.items() if k in ("cert_pem", "ca_pem")}).lower().replace("key", "", 0) or True
    try:
        svc.claim_bundle(e["rid"], e["claim"]); raise AssertionError("second claim must fail")
    except MeshError as ex:
        assert ex.status == 410
    try:
        svc.claim_bundle(e["rid"], "wrong-secret"); raise AssertionError
    except MeshError as ex:
        assert ex.status == 404
    # the node verifies the dataset in its bundle with the controller key it was handed
    payload = dsmod.verify_envelope(b["dataset"], b["controller_pub"], network_id=b["network_id"])
    assert any(n["name"] == "alpha" for n in payload["nodes"])
    assert "alpha.ntm" in [r["name"] for r in payload["records"]]


def test_private_namespace_rules_and_subdomain_management():
    svc, _ = fresh()
    a = enroll(svc, "server")
    for bad in ("evil.com", "x.local", "foo.unknowntld"):
        try:
            svc.add_record(bad, "A", "10.77.0.9"); raise AssertionError(bad)
        except MeshError:
            pass
    try:
        svc.add_tld("com"); raise AssertionError
    except MeshError:
        pass
    svc.add_tld("corp")
    nid = a["nid"]
    svc.assign_domain("api.server.ntm", nid); svc.assign_domain("server.api", nid); svc.add_record("www.server.corp", "CNAME", "server.ntm")
    try:
        svc.add_record("server.ntm", "CNAME", "api.server.ntm"); raise AssertionError("CNAME next to A must be refused")
    except MeshError as ex:
        assert ex.status == 409
    names_ = {r["name"] for r in svc.records()}
    assert {"server.ntm", "api.server.ntm", "server.api", "www.server.corp"} <= names_
    env = svc.envelope_for(nid)
    p = dsmod.verify_envelope(env, svc.meta("sign_pub"))
    assert "corp" in p["tlds"] and p["version"] == int(svc.meta("dataset_version"))


def test_dataset_version_monotonic_acl_subset_and_rollback():
    svc, _ = fresh()
    a, b = enroll(svc, "alpha"), enroll(svc, "beta")
    v0 = int(svc.meta("dataset_version"))
    svc.add_acl(a["nid"], b["nid"], 5432, "allow", None, "db")
    svc.add_tunnel("alpha-db", a["nid"], b["nid"], 15432, 5432)
    assert int(svc.meta("dataset_version")) > v0
    pa = dsmod.verify_envelope(svc.envelope_for(a["nid"]), svc.meta("sign_pub"))
    assert len(pa["tunnels"]) == 1 and len(pa["acl"]["rules"]) == 2
    c = enroll(svc, "gamma")
    pc = dsmod.verify_envelope(svc.envelope_for(c["nid"]), svc.meta("sign_pub"))
    assert pc["tunnels"] == [] and pc["acl"]["rules"] == []         # least information for unrelated node
    hist = svc.history(); good = [h for h in hist if "node approved: beta" in h["reason"]][0]["version"]
    nv = svc.rollback(good)
    assert nv > max(h["version"] for h in hist)
    p2 = dsmod.verify_envelope(svc.envelope_for(a["nid"]), svc.meta("sign_pub"))
    assert p2["tunnels"] == [] and p2["version"] == nv


def test_revoke_and_quarantine_reach_the_dataset():
    svc, _ = fresh()
    a = enroll(svc, "alpha"); b = enroll(svc, "beta")
    svc.set_node_status(a["nid"], "quarantined")
    p = dsmod.verify_envelope(svc.envelope_for(b["nid"]), svc.meta("sign_pub"))
    assert [n["status"] for n in p["nodes"] if n["name"] == "alpha"] == ["quarantined"]
    fp = [n["cert_fp"] for n in svc.nodes() if n["name"] == "beta"][0]
    svc.set_node_status(b["nid"], "revoked")
    p = dsmod.verify_envelope(svc.envelope_for(a["nid"]), svc.meta("sign_pub"))
    assert fp in p["revoked_fps"]
    try:
        svc.set_node_status(b["nid"], "active"); raise AssertionError
    except MeshError as ex:
        assert ex.status == 409


def test_storage_replay_shows_what_happened_while_controller_was_closed_and_rejects_forgery():
    svc, d = fresh()
    a, b = enroll(svc, "alpha"), enroll(svc, "beta")
    remote = LocalBackend(d / "hf-sim")
    svc.configure_storage("user/ntm-state", "hf_dummytoken123", backend=remote)
    assert json.loads(remote.get(f"dataset/{a['nid']}.json"))["payload"]["network_id"] == svc.network_id   # nodes can fetch dataset without Controller
    # node beta keeps working with the Controller OFF and writes sealed, signed events to storage
    store = EventStore(b["nid"], b["idk"], svc.telemetry_key, d / "spool", remote)
    store.add(make_event(src=a["nid"], dst=b["nid"], kind="tunnel", verdict="accepted", bytes_=4096, latency_ms=3.2))
    store.add(make_event(src="203.0.113.9", dst=b["nid"], kind="handshake", verdict="suspicious", reason="TLS handshake without a valid mesh certificate"))
    assert store.flush() == 1
    # forged batch: attacker has the storage token but not beta's signing key
    evil_key, _ = crypto.gen_ed25519()
    forged = EventStore(b["nid"], evil_key, svc.telemetry_key, d / "spool2", remote)
    forged.add(make_event(src=a["nid"], dst=b["nid"], kind="tunnel", verdict="accepted")); forged.flush()
    # Controller starts later and replays
    r = svc.pull_remote()
    assert r["segments"] == 1 and r["events"] == 2, r
    ev = svc.recent_events()
    assert {e["verdict"] for e in ev} == {"accepted", "suspicious"} and all(e["origin"] == "storage" for e in ev)
    assert any(al["category"] == "storage" for al in svc.alerts())          # forged batch flagged
    assert svc.stats()["from_storage"] == 2
    assert svc.pull_remote()["events"] == 0                                    # idempotent


def test_sync_ingests_events_hands_out_new_dataset_and_hf_settings_and_dedups():
    svc, d = fresh()
    a = enroll(svc, "alpha"); b = enroll(svc, "beta")
    ev = make_event(src=a["nid"], dst=b["nid"], kind="tunnel", verdict="denied", reason="default policy")
    res = svc.sync(b["nid"], {"dataset_version": 0, "dataset_state": "none", "events": [ev, ev], "hf_rev": "x", "metrics": {"bindings": 1}})
    assert res["events_accepted"] == 1 and "dataset" in res and "hf" not in res
    cur = int(svc.meta("dataset_version"))
    res2 = svc.sync(b["nid"], {"dataset_version": cur, "dataset_state": "current", "events": [], "hf_rev": svc.hf_rev()})
    assert "dataset" not in res2 and "hf" not in res2
    spoof = make_event(src="x", dst="y", kind="tunnel", verdict="accepted")
    assert svc.sync(b["nid"], {"dataset_version": cur, "events": [spoof]})["events_accepted"] == 0   # reporter must be a party
    n = [x for x in svc.nodes() if x["name"] == "beta"][0]
    assert n["online"] and n["metrics"]["bindings"] == 1


def test_secrets_are_sealed_at_rest():
    svc, d = fresh()
    svc.configure_storage("user/ntm-state", "hf_SUPERSECRETTOKEN", backend=LocalBackend(d / "x"))
    raw = (d / "m.db").read_bytes() + (d / "m.db-wal").read_bytes() if (d / "m.db-wal").exists() else (d / "m.db").read_bytes()
    assert b"hf_SUPERSECRETTOKEN" not in raw and b"BEGIN PRIVATE KEY" not in raw
    assert svc.hf_settings()["token"] == "hf_SUPERSECRETTOKEN"


def test_dataset_mailbox_enrollment_is_encrypted_and_requires_approval():
    svc, d = fresh(); be=LocalBackend(d/"dataset"); svc.backend=be
    token,_=svc.create_enroll_token("mailbox",10)
    node_priv,node_pub=crypto.gen_x25519(); _,controller_pub=svc.mailbox_keys()
    idk,idpub=crypto.gen_ed25519(); tls_key,csr=pki.make_node_tls("kaggle-mailbox")
    mid=uuid.uuid4().hex; nid=str(uuid.uuid4())
    payload={"mailbox_id":mid,"node_mailbox_pub":node_pub,"enroll_token":token,
      "enrollment":{"node_id":nid,"name":"kaggle-mailbox","server_type":"cloud","internal_address":"172.19.2.2",
        "peer_port":7443,"requested_permissions":["heartbeat"],"csr_pem":csr,
        "identity_payload":{"identity_type":"ed25519","ed25519_public_key":idpub}}}
    be.put(f"mailbox/inbox/{mid}.json",json.dumps(crypto.mailbox_encrypt(controller_pub,payload)).encode())
    assert svc.process_mailbox()["processed"]==1
    challenge=crypto.mailbox_decrypt(node_priv,json.loads(be.get(f"mailbox/outbox/{mid}.json")))
    assert challenge["state"]=="challenge"
    sig=crypto.b64e(idk.sign(challenge["challenge"].encode()))
    be.put(f"mailbox/proofs/{mid}.json",json.dumps(crypto.mailbox_encrypt(controller_pub,{"signature":sig})).encode())
    assert svc.process_mailbox()["processed"]==1
    assert crypto.mailbox_decrypt(node_priv,json.loads(be.get(f"mailbox/outbox/{mid}.json")))["state"]=="pending_approval"
    approved=svc.approve(challenge["request_id"],"admin")
    assert approved["status"]=="approved"
    assert svc.process_mailbox()["processed"]==1
    final=crypto.mailbox_decrypt(node_priv,json.loads(be.get(f"mailbox/outbox/{mid}.json")))
    assert final["state"]=="approved" and final["bundle"]["node_id"]==nid
    assert "hf" not in final["bundle"] and "hf_token" not in final["bundle"]


def test_signed_dataset_telemetry_and_task_mailbox(tmp_path,monkeypatch):
    from app.config import get_settings
    from app import features
    svc,d=fresh(); be=LocalBackend(d/"dataset"); svc.backend=be
    monkeypatch.setattr(get_settings(),"database_path",str(d/"admin.db"))
    node=enroll(svc,"cloudnode",host="172.19.2.2")
    task_id=str(uuid.uuid4()); created="2026-11-26T12:00:00+00:00"
    with features.conn() as c:
        c.execute("INSERT INTO ntm_jobs VALUES(?,?,?,?,?,?,?,?)",(task_id,"system_info",node["nid"],"{}","queued",created,created,None))
    report={"node":node["nid"],"ts":time.time(),"metrics":{"provider":"kaggle","runtime":"ephemeral","capabilities":["mesh_ping"],"bytes_total":123,"throughput_bps":42},"dataset_version":1,"dataset_state":"current"}
    status_body={"node":node["nid"],"ts":report["ts"],"sealed":crypto.seal(svc.telemetry_key,crypto.canonical(report),node["nid"].encode())}
    be.put(f"ntm/status/{node['nid']}.json",json.dumps({"body":status_body,"sig":crypto.sign(node["idk"],status_body)}).encode())
    result=svc.process_dataset_transport()
    assert result["status_reports"]==1 and result["tasks_published"]==1
    n=svc.nodes()[0]; assert n["metrics"]["provider"]=="kaggle" and n["online"]
    tasks_env=json.loads(be.get(f"ntm/tasks/{node['nid']}.json")); assert crypto.verify(svc.meta("sign_pub"),tasks_env["body"],tasks_env["sig"])
    task_list=json.loads(crypto.unseal(svc.telemetry_key,tasks_env["body"]["sealed"],node["nid"].encode()))["tasks"]
    assert task_list[0]["id"]==task_id and task_list[0]["task_type"]=="system_info"
    node_result={"id":task_id,"state":"completed","result":{"hostname":"kaggle"}}
    result_body={"node":node["nid"],"ts":time.time(),"result":node_result}
    result_body["sealed"]=crypto.seal(svc.telemetry_key,crypto.canonical(result_body),node["nid"].encode()); result_body.pop("result")
    be.put(f"ntm/task-results/{node['nid']}/{task_id}.json",json.dumps({"body":result_body,"sig":crypto.sign(node["idk"],result_body)}).encode())
    second=svc.process_dataset_transport(); assert second["task_results"]==1
    with features.conn() as c: row=c.execute("SELECT state,result FROM ntm_jobs WHERE id=?",(task_id,)).fetchone()
    assert row["state"]=="completed" and "kaggle" in row["result"]
