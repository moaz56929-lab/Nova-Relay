"""Bounded, allow-listed SSH-less task executor. No shell/exec capability."""
from __future__ import annotations
import hashlib, json, os, platform, socket, time, uuid
from pathlib import Path

ALLOWED = {"system_info", "hash_file", "runtime_checkpoint", "collect_diagnostics"}
MAX_FILE = 64 * 1024 * 1024

def _transfer_root(home: Path) -> Path:
    root = Path(os.environ.get("NTM_TRANSFER_DIR", str(home / "transfer"))).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root

def execute_task(task: dict, home: Path | str) -> dict:
    """Run only fixed task types with bounded inputs. Result never includes secrets."""
    tid = str(task.get("id", "")); kind = str(task.get("task_type", "")); payload = task.get("payload") or {}
    started = time.time()
    if kind not in ALLOWED:
        return {"id": tid, "state": "failed", "error": "unsupported task type", "duration_ms": 0}
    h = Path(home).expanduser().resolve(); root = _transfer_root(h)
    try:
        if kind == "system_info":
            result = {"hostname": socket.gethostname(), "platform": platform.platform(), "python": platform.python_version(),
                      "cwd": str(Path.cwd()), "agent_home": str(h), "transfer_root": str(root), "timestamp": time.time()}
        elif kind == "hash_file":
            rel = str(payload.get("path", ""))
            if not rel or len(rel)>255 or "\x00" in rel: raise ValueError("invalid relative path")
            target = (root / rel).resolve()
            if root not in target.parents or target == root or not target.is_file(): raise ValueError("file must exist under transfer directory")
            if target.stat().st_size > MAX_FILE: raise ValueError("file exceeds 64 MiB task limit")
            digest = hashlib.sha256(); size = 0
            with target.open("rb") as stream:
                while chunk := stream.read(1024 * 1024): digest.update(chunk); size += len(chunk)
            result = {"path": target.relative_to(root).as_posix(), "size": size, "sha256": digest.hexdigest()}
        elif kind == "runtime_checkpoint":
            state = h / "state" / "dataset.json"
            snap = {"id": uuid.uuid4().hex, "created_at": time.time(), "node_id": None, "dataset_present": state.exists(),
                    "dataset_sha256": hashlib.sha256(state.read_bytes()).hexdigest() if state.exists() else None,
                    "agent_info": {"platform": platform.platform(), "python": platform.python_version()},
                    "note": "No provider/kernel process checkpoint. Identity keys and secrets intentionally excluded."}
            out = root / f"checkpoint-{snap['id']}.json"; out.write_text(json.dumps(snap, indent=2)); os.chmod(out, 0o600)
            result = {"checkpoint_file": out.name, "checkpoint": snap}
        else:  # collect_diagnostics
            result = {"timestamp": time.time(), "node_status": "agent-running", "controller_connected": False,
                      "dataset_state": "unknown", "runtime": platform.platform(), "python": platform.python_version(),
                      "agent_home_files": sorted(p.name for p in h.iterdir() if p.is_file() and p.name not in {"secrets.json", "identity.key", "tls.key.pem"})[:100],
                      "transfer_files": sorted(p.name for p in root.iterdir() if p.is_file())[:100]}
        return {"id": tid, "state": "completed", "result": result, "duration_ms": round((time.time()-started)*1000)}
    except Exception as exc:
        return {"id": tid, "state": "failed", "error": f"{type(exc).__name__}: {str(exc)[:180]}", "duration_ms": round((time.time()-started)*1000)}
