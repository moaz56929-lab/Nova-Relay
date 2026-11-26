#!/usr/bin/env python3
"""NTM local service manager. Designed for loopback-only operation."""
from __future__ import annotations
import argparse, getpass, json, os, secrets, signal, sqlite3, subprocess, sys, time, urllib.request, urllib.error, zipfile, tempfile, shutil
from pathlib import Path

ROOT=Path(__file__).resolve().parent
DATA=ROOT/"data"
PID=DATA/"ntm.pid"
LOG=DATA/"server.log"
ENV=ROOT/".env"
def _env_value(key, default):
    if os.getenv(key): return os.getenv(key)
    try:
        for line in (Path(__file__).resolve().parent/".env").read_text().splitlines():
            if line.startswith(key+"="): return line.split("=",1)[1].strip() or default
    except OSError: pass
    return default
HOST=_env_value("NTM_BIND_HOST","127.0.0.1")          # 0.0.0.0 only behind HTTPS (see docs/RUNBOOK_AR.md)
HEALTH_HOST="127.0.0.1" if HOST in ("0.0.0.0","::") else HOST
PORT=int(os.getenv("NTM_PORT","8000"))

def _pid_alive(pid:int)->bool:
    try: os.kill(pid,0); return True
    except (OSError,ValueError): return False

def _pid_command_matches(pid:int)->bool:
    proc=Path(f"/proc/{pid}/cmdline")
    if proc.exists():
        try:
            command=proc.read_bytes().replace(b"\0",b" ").decode(errors="ignore")
            return "uvicorn" in command and "app.main:app" in command
        except OSError: return False
    return True

def status():
    pid=None
    if PID.exists():
        try: pid=int(PID.read_text().strip())
        except ValueError: print("PID file is invalid"); return 2
    alive=bool(pid and _pid_alive(pid) and _pid_command_matches(pid))
    try:
        with urllib.request.urlopen(f"http://{HEALTH_HOST}:{PORT}/health",timeout=1) as response:
            health=json.loads(response.read())
        print(f"Running: yes (pid={pid}) | health={health.get('status')} | {HOST}:{PORT}")
        return 0
    except Exception:
        print(f"Running: {'process detected' if alive else 'no'} | health endpoint unavailable | {HOST}:{PORT}")
        return 0 if alive else 3

def start():
    DATA.mkdir(parents=True,exist_ok=True)
    if PID.exists():
        try:
            old=int(PID.read_text().strip())
            if _pid_alive(old) and _pid_command_matches(old):
                print(f"NTM already running (pid {old})"); return 0
        except Exception: pass
        PID.unlink(missing_ok=True)
    if not ENV.exists():
        print("Missing .env. Run ../scripts/bootstrap.sh first."); return 2
    python=ROOT/".venv"/"bin"/"python"
    if not python.exists(): python=Path(sys.executable)
    log=LOG.open("ab")
    proc=subprocess.Popen([str(python),"-m","uvicorn","app.main:app","--host",HOST,"--port",str(PORT)],
        cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
        start_new_session=(os.name!="nt"))
    log.close()
    PID.write_text(str(proc.pid),encoding="ascii")
    try: os.chmod(PID,0o600)
    except OSError: pass
    for _ in range(40):
        if proc.poll() is not None:
            PID.unlink(missing_ok=True); print("Server failed to start; inspect data/server.log"); return 1
        try:
            with urllib.request.urlopen(f"http://{HEALTH_HOST}:{PORT}/health",timeout=.5): pass
            print(f"Started NTM on http://{HOST}:{PORT} (pid {proc.pid})"); return 0
        except Exception: time.sleep(.2)
    print(f"Started process pid {proc.pid}; health not ready yet."); return 0

def stop():
    if not PID.exists(): print("NTM is not running (no PID file)"); return 0
    try: pid=int(PID.read_text().strip())
    except Exception: PID.unlink(missing_ok=True); print("Removed invalid PID file"); return 0
    if not _pid_alive(pid): PID.unlink(missing_ok=True); print("Stale PID file removed"); return 0
    if not _pid_command_matches(pid): print("Refusing to stop: PID does not appear to be NTM uvicorn"); return 2
    try: os.kill(pid,signal.SIGTERM)
    except OSError as e: print(f"Could not stop service: {e}"); return 1
    for _ in range(50):
        if not _pid_alive(pid): PID.unlink(missing_ok=True); print("NTM stopped"); return 0
        time.sleep(.1)
    print("Stop signal sent; process is still exiting."); return 1

def config_validate():
    if not ENV.exists(): print("ERROR: .env missing"); return 2
    entries={}
    for line in ENV.read_text(errors="replace").splitlines():
        line=line.strip()
        if line and not line.startswith("#") and "=" in line:
            k,v=line.split("=",1); entries[k.strip()]=v.strip().strip('"').strip("'")
    token=entries.get("NTM_ADMIN_TOKEN","")
    problems=[]
    if len(token)<40: problems.append("NTM_ADMIN_TOKEN must be at least 40 characters")
    if entries.get("NTM_ENVIRONMENT","development").lower()=="production" and entries.get("NTM_DOCS_ENABLED","false").lower()=="true":
        problems.append("Disable API docs in production")
    hosts=[h.strip() for h in entries.get("NTM_TRUSTED_HOSTS","localhost,127.0.0.1").split(",")]
    if any(h in {"*","0.0.0.0"} for h in hosts): problems.append("Wildcard Trusted Hosts are unsafe")
    if problems:
        for p in problems: print("ERROR:",p)
        return 2
    print("Configuration validation passed. Secrets were not displayed."); return 0

def security_status():
    token=""
    if ENV.exists():
        for line in ENV.read_text(errors="ignore").splitlines():
            if line.startswith("NTM_ADMIN_TOKEN="): token=line.split("=",1)[1].strip()
    key=ROOT/"data"/"ntm.master.key"
    print(f"Admin token configured: {'yes' if len(token)>=40 else 'no/weak'}")
    print(f"Local bind target: {HOST}:{PORT}")
    print(f"Master key file: {'present' if key.exists() else 'not created yet'}")
    if key.exists():
        try: print(f"Master key permissions: {oct(key.stat().st_mode & 0o777)}")
        except OSError: print("Master key permissions: unavailable")
    print("Outbound sync: disabled")
    print("Remote shell: not present")
    return 0

def node_inspect(node_id):
    sys.path.insert(0,str(ROOT))
    from app.database import Database
    db=Database(str(ROOT/"data"/"ntm_mesh.db"))
    row=db.get_node(node_id)
    if not row: print("Node not found"); return 4
    row.pop("token_hash",None)
    print(json.dumps(row,ensure_ascii=False,indent=2)); return 0

def diagnostics():
    import importlib.metadata
    checks=[]
    for package in ("fastapi","uvicorn","cryptography","argon2-cffi","httpx"):
        try: checks.append((package,importlib.metadata.version(package)))
        except Exception: checks.append((package,"MISSING"))
    print("NTM Diagnostics")
    print("Python:",sys.version.split()[0])
    print("Root:",ROOT)
    for name,version in checks: print(f"{name}: {version}")
    print("Config validation:")
    return config_validate()

def backup():
    DATA.mkdir(parents=True,exist_ok=True)
    password=getpass.getpass("Backup passphrase (minimum 12 characters): ")
    if len(password)<12: print("Passphrase too short"); return 2
    confirm=getpass.getpass("Confirm passphrase: ")
    if password!=confirm: print("Passphrases do not match"); return 2
    out=Path(input("Output file [./ntm-backup.ntmb]: ").strip() or "./ntm-backup.ntmb").expanduser().resolve()
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt=secrets.token_bytes(16); nonce=secrets.token_bytes(12)
    kdf=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=480000)
    key=kdf.derive(password.encode())
    with tempfile.TemporaryDirectory() as tmp:
        staging=Path(tmp)/"payload.zip"
        with zipfile.ZipFile(staging,"w",zipfile.ZIP_DEFLATED) as archive:
            db=DATA/"ntm_mesh.db"
            if db.exists():
                snapshot=Path(tmp)/"snapshot.db"
                with sqlite3.connect(db) as src,sqlite3.connect(snapshot) as dst: src.backup(dst)
                archive.write(snapshot,"data/ntm_mesh.db")
            for rel in ("ntm.master.key","files"):
                p=DATA/rel
                if p.is_file(): archive.write(p,f"data/{rel}")
                elif p.is_dir():
                    for f in p.rglob("*"):
                        if f.is_file(): archive.write(f,f.relative_to(DATA).as_posix())
        encrypted=AESGCM(key).encrypt(nonce,staging.read_bytes(),b"NTM-BACKUP-v1")
        out.parent.mkdir(parents=True,exist_ok=True)
        out.write_bytes(b"NTMB1"+salt+nonce+encrypted)
        try: os.chmod(out,0o600)
        except OSError: pass
    print(f"Encrypted backup created: {out}"); return 0

def restore():
    source=Path(input("Encrypted backup file: ").strip()).expanduser()
    if not source.is_file(): print("Backup file not found"); return 2
    if input("STOP NTM before restore and replace local data? Type RESTORE to continue: ")!="RESTORE":
        print("Cancelled"); return 1
    if PID.exists(): stop()
    password=getpass.getpass("Backup passphrase: ")
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw=source.read_bytes()
    if not raw.startswith(b"NTMB1") or len(raw)<33: print("Invalid backup format"); return 2
    salt,nonce,encrypted=raw[5:21],raw[21:33],raw[33:]
    kdf=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=480000)
    try: payload=AESGCM(kdf.derive(password.encode())).decrypt(nonce,encrypted,b"NTM-BACKUP-v1")
    except Exception: print("Wrong passphrase or damaged backup"); return 2
    with tempfile.TemporaryDirectory() as tmp:
        zpath=Path(tmp)/"restore.zip"; zpath.write_bytes(payload)
        with zipfile.ZipFile(zpath) as archive:
            import stat
            for member in archive.infolist():
                name=member.filename
                mode=(member.external_attr >> 16) & 0xffff
                if (not name.startswith("data/") or ".." in Path(name).parts or name.startswith("/")
                    or stat.S_ISLNK(mode) or stat.S_ISDIR(mode) and not name.endswith("/")):
                    print("Backup contains an unsafe path"); return 2
            staging=Path(tmp)/"data"
            archive.extractall(staging)
            target=DATA
            if target.exists():
                old=ROOT/f"data.restore-backup-{int(time.time())}"
                shutil.move(target,old)
                print(f"Previous data retained at: {old}")
            shutil.move(staging,target)
    print("Restore completed. Inspect data, then run ntm-control start."); return 0

def main():
    parser=argparse.ArgumentParser(prog="ntm-control",description="Local NTM service and data control")
    sub=parser.add_subparsers(dest="command",required=True)
    for cmd in ("start","stop","restart","status","backup","restore","diagnostics"):
        sub.add_parser(cmd)
    security=sub.add_parser("security"); security_sub=security.add_subparsers(dest="security_cmd",required=True); security_sub.add_parser("status")
    config=sub.add_parser("config"); config_sub=config.add_subparsers(dest="config_cmd",required=True); config_sub.add_parser("validate")
    node=sub.add_parser("node"); node_sub=node.add_subparsers(dest="node_cmd",required=True); inspect=node_sub.add_parser("inspect"); inspect.add_argument("node_id")
    args=parser.parse_args()
    if args.command=="start": return start()
    if args.command=="stop": return stop()
    if args.command=="restart":
        result=stop()
        if result not in (0,): return result
        return start()
    if args.command=="status": return status()
    if args.command=="backup": return backup()
    if args.command=="restore": return restore()
    if args.command=="diagnostics": return diagnostics()
    if args.command=="security": return security_status()
    if args.command=="config": return config_validate()
    if args.command=="node": return node_inspect(args.node_id)
    return 0

if __name__=="__main__": raise SystemExit(main())
