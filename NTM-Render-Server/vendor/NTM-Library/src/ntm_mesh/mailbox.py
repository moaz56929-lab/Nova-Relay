"""Dataset-mailbox enrollment for outbound-only/SSH-less runtimes.

Messages are encrypted to X25519 public keys. The Dataset is an asynchronous mailbox,
not a transport tunnel; private Dataset + a repo-scoped HF token are required.
"""
from __future__ import annotations
import json, os, time, uuid
from pathlib import Path
from .mesh import crypto, pki
from .mesh.store import HFBackend
from .mesh.agent import NodeConfig


def _backend(repo: str, token: str):
    return HFBackend(repo, token)


def mailbox_join(*, repo: str, token: str, enroll_token: str, name: str, internal_address: str,
                 home: str | Path, controller_pub: str, provider: str = "kaggle", runtime: str = "ephemeral", peer_port: int = 7443,
                 timeout: int = 300) -> dict:
    if not repo or not token or not enroll_token: raise ValueError("Dataset repo/token and temporary enrollment token are required")
    cfg=NodeConfig(Path(home))
    if cfg.pub.get("pending") or cfg.joined: raise FileExistsError(f"{cfg.home} already enrolled; use a fresh home directory")
    if not controller_pub: raise ValueError("Controller mailbox public key pin is required")
    be=_backend(repo,token)
    info=json.loads(be.get("mailbox/controller.json"))
    if info.get("schema")!=1: raise RuntimeError("Unsupported NTM mailbox schema")
    if info.get("controller_mailbox_pub")!=controller_pub: raise RuntimeError("Dataset mailbox key does not match the pinned Controller key; possible tampering or key rotation")
    mailbox_id=uuid.uuid4().hex; node_id=str(uuid.uuid4())
    idk,idpub=crypto.gen_ed25519(); tls_key,csr=pki.make_node_tls(name); mb_priv,mb_pub=crypto.gen_x25519()
    crypto.write_private(cfg.home/"identity.key",crypto.priv_raw(idk)); crypto.write_private(cfg.home/"tls.key.pem",tls_key)
    enrollment={"node_id":node_id,"name":name,"server_type":"cloud","internal_address":internal_address,
       "peer_port":peer_port,"requested_permissions":["heartbeat"],"csr_pem":csr,
       "identity_payload":{"identity_type":"ed25519","ed25519_public_key":idpub}}
    request={"mailbox_id":mailbox_id,"node_mailbox_pub":mb_pub,"enroll_token":enroll_token,"enrollment":enrollment}
    be.put(f"mailbox/inbox/{mailbox_id}.json",json.dumps(crypto.mailbox_encrypt(controller_pub,request)).encode())
    deadline=time.time()+timeout; state=None; response={}
    while time.time()<deadline:
        try:
            response=json.loads(be.get(f"mailbox/outbox/{mailbox_id}.json"))
            response=crypto.mailbox_decrypt(mb_priv,response); state=response.get("state")
            if state=="challenge": break
        except Exception: pass
        time.sleep(4)
    if state!="challenge": raise TimeoutError("No challenge response received from Controller mailbox. Confirm Dataset sync is connected.")
    signature=crypto.b64e(idk.sign(response["challenge"].encode()))
    proof={"mailbox_id":mailbox_id,"signature":signature}
    be.put(f"mailbox/proofs/{mailbox_id}.json",json.dumps(crypto.mailbox_encrypt(controller_pub,proof)).encode())
    cfg.pub={"mailbox":{"repo_id":repo,"mailbox_id":mailbox_id,"node_mailbox_pub":mb_pub},
       "node_id":node_id,"name":name,"provider":provider,"runtime":runtime,"server_type":"cloud",
       "internal_address":internal_address,"peer_port":peer_port,"home":str(cfg.home),"pending":{"mailbox":True,"mailbox_id":mailbox_id},
       "capabilities":["heartbeat","peer_tls13","mesh_ping","event_spool","signed_dataset","service_proxy","dataset_mailbox"]}
    cfg.secret={"mailbox_priv":crypto.b64e(mb_priv),"dataset_token":token}
    cfg.save()
    return {"request_id":mailbox_id,"node_id":node_id,"status":"proof_verified_pending_admin_approval","mailbox":"huggingface_dataset","home":str(cfg.home)}


def claim_mailbox_bundle(cfg: NodeConfig) -> bool:
    pending=cfg.pub.get("pending",{}); mb=cfg.pub.get("mailbox",{})
    if not pending.get("mailbox") or not mb: return cfg.joined
    be=_backend(mb["repo_id"],cfg.secret["dataset_token"])
    try: env=json.loads(be.get(f"mailbox/outbox/{mb['mailbox_id']}.json"))
    except Exception: return False
    try: msg=crypto.mailbox_decrypt(crypto.b64d(cfg.secret["mailbox_priv"]),env)
    except Exception: return False
    if msg.get("state")=="rejected": raise RuntimeError("Enrollment rejected by Controller administrator")
    if msg.get("state")!="approved": return False
    bundle=msg["bundle"]
    (cfg.home/"tls.cert.pem").write_text(bundle["cert_pem"]); crypto.write_private(cfg.home/"ca.pem",bundle["ca_pem"].encode())
    cfg.pub.update({"controller_pub":bundle["controller_pub"],"network_id":bundle["network_id"],"overlay_ip":bundle["overlay_ip"],
       "server":"dataset-mailbox","bind_host":"0.0.0.0","dns_port":5354})
    cfg.pub.pop("pending",None)
    cfg.secret={"node_token":bundle["node_token"],"telemetry_key":bundle["telemetry_key"],"mailbox_priv":cfg.secret["mailbox_priv"],
       "dataset_token":cfg.secret["dataset_token"]}
    cfg.save()
    from .mesh import dataset as dsmod
    local=dsmod.LocalDataset(cfg.home/"state",cfg.pub["controller_pub"],cfg.pub["network_id"])
    if bundle.get("dataset"): local.apply(bundle["dataset"])
    return True
