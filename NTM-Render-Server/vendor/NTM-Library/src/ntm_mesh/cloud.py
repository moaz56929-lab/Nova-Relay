"""Configuration-driven enrollment for cloud/local runtimes.

This is an enrollment helper, not a provider lifecycle controller. It does not
silently install services, change firewalls, or run remote shell commands.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def _load_config(path: str | os.PathLike[str]) -> dict[str, Any]:
    p = Path(path).expanduser()
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # optional dependency
        except ImportError as exc:
            raise RuntimeError("YAML config requires `pip install pyyaml`; JSON works without extras") from exc
        obj = yaml.safe_load(raw)
    else:
        obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("Server config must be a JSON/YAML object")
    return obj


def add_server(config_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Submit a Node enrollment request from a config file.

    Expected config keys:
      node.name, node.internal_address, node.server_type, node.peer_port, node.home
      controller.endpoint_env, enrollment.token_env
    """
    cfg = _load_config(config_path)
    node = cfg.get("node", {})
    controller = cfg.get("controller", {})
    enrollment = cfg.get("enrollment", {})
    if not all(isinstance(x, dict) for x in (node, controller, enrollment)):
        raise ValueError("node/controller/enrollment sections must be objects")

    token_var = enrollment.get("token_env", "NTM_ENROLLMENT_TOKEN")
    token = os.environ.get(token_var, "").strip()
    mailbox = cfg.get("mailbox", {})
    if mailbox.get("enabled"):
        repo_var=mailbox.get("repo_env","NTM_DATASET_REPO"); hf_var=mailbox.get("token_env","NTM_DATASET_TOKEN")
        repo=os.environ.get(repo_var," ").strip(); hf_token=os.environ.get(hf_var,"").strip()
        if not token: raise RuntimeError(f"Missing one-time enrollment token in environment variable {token_var}")
        if not repo or not hf_token: raise RuntimeError(f"Set {repo_var} and {hf_var} as Notebook secrets/environment variables")
        required=("name","internal_address")
        missing=[k for k in required if not node.get(k)]
        if missing: raise ValueError("Missing node config keys: "+", ".join(missing))
        home=Path(node.get("home","~/.config/ntm")).expanduser()
        from .mailbox import mailbox_join
        controller_pub=str(mailbox.get("controller_pub", "")).strip()
        if not controller_pub: raise ValueError("Pin mailbox.controller_pub from the Controller dashboard; do not trust an unpinned Dataset public key")
        return {"result":mailbox_join(repo=repo,token=hf_token,enroll_token=token,name=str(node["name"]),
            internal_address=str(node["internal_address"]),home=home,provider=str(node.get("provider","kaggle")),
            runtime=str(node.get("runtime","ephemeral")),peer_port=int(node.get("peer_port",7443)),controller_pub=controller_pub),
            "node":{"name":node["name"],"provider":node.get("provider","kaggle"),"runtime":node.get("runtime","ephemeral")},
            "note":"Mailbox request/proof submitted. Admin approval is required; start ntm-mesh run to poll for the encrypted bundle."}
    endpoint_var = controller.get("endpoint_env", "NTM_CONTROL_ENDPOINT")
    endpoint = os.environ.get(endpoint_var, "").strip()
    if not endpoint:
        raise RuntimeError(f"Missing controller URL in environment variable {endpoint_var}")
    if not token:
        raise RuntimeError(f"Missing one-time enrollment token in environment variable {token_var}")

    required = ("name", "internal_address")
    missing = [key for key in required if not node.get(key)]
    if missing:
        raise ValueError("Missing node config keys: " + ", ".join(missing))
    # Provider names are descriptive only; server enrollment accepts these categories.
    provider = str(node.get("provider", "other")).lower()
    server_type = node.get("server_type") or (
        "cloud" if provider in {"kaggle", "colab", "notebook", "cloud"} else
        "local" if provider in {"local", "linux"} else
        "virtual_machine" if provider in {"docker", "vm", "vps"} else "other"
    )
    home = Path(node.get("home", "~/.config/ntm")).expanduser()
    from .mesh.agent import request_join
    result = request_join(
        endpoint, token, str(node["name"]), str(node["internal_address"]),
        home=home, peer_port=int(node.get("peer_port", 7443)),
        server_type=server_type, cafile=controller.get("ca_file"),
    )
    # Persist descriptive runtime metadata locally for capability discovery at the next heartbeat.
    from .mesh.agent import NodeConfig
    node_cfg = NodeConfig(home)
    node_cfg.pub.update({"provider": provider, "runtime": str(node.get("runtime", "persistent")),
                         "capabilities": ["heartbeat", "peer_tls13", "mesh_ping", "event_spool", "signed_dataset", "service_proxy"],
                         "requested_domain": node.get("requested_domain"), "aliases": node.get("aliases", [])})
    node_cfg.save()
    return {"result": result, "node": {"name": node["name"], "provider": provider,
            "runtime": node.get("runtime", "persistent"), "requested_domain": node.get("requested_domain"),
            "aliases": node.get("aliases", [])},
            "note": "Enrollment request submitted. Admin approval and `ntm-mesh run` are still required."}
