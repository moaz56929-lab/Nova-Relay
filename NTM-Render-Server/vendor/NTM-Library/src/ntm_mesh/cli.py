import argparse
import asyncio
import json

from . import __version__
try:
    from .branches.communication import CommunicationBranch
except ImportError:                      # httpx missing: mesh commands still work
    class CommunicationBranch:           # type: ignore[no-redef]
        name, version, release_details = "communication", "0.2.0", "غير متاح (httpx غير مثبت)"
from .core.runtime import NTM

COMMAND_DESCRIPTIONS = {
    "version": "يعرض إصدار حزمة المكتبة.",
    "versions": "يعرض إصدارات المكتبة والنواة والفروع المضمنة.",
    "version-details": "يعرض تفاصيل إصدار مكوّن محدد أو جميع المكونات.",
    "core-status": "يعرض حالة النواة والفروع المسجلة فيها.",
    "commands": "يعرض أوامر المكتبة مع شرح عربي مختصر لكل أمر.",
    "join": "طلب الانضمام للشبكة بتوكن مؤقت.",
    "run": "تشغيل العقدة.",
    "status": "حالة العقدة.",
    "dns-setup": "أوامر ضبط DNS الخاص.",
    "firewall": "عرض أو تجهيز جدار nftables مخصص لمنفذ NTM فقط.",
}


def _release_catalog() -> dict[str, dict[str, str]]:
    return {
        "library": {
            "version": __version__,
            "details": "إصدار حزمة NTM Mesh المثبتة.",
        },
        "core": {
            "version": NTM.version,
            "details": NTM.release_details,
        },
        CommunicationBranch.name: {
            "version": CommunicationBranch.version,
            "details": CommunicationBranch.release_details,
        },
    }


def _print_versions(catalog: dict[str, dict[str, str]]) -> None:
    print("إصدارات NTM Mesh:")
    for component, release in catalog.items():
        print(f"- {component}: {release['version']}")


def _print_version_details(
    catalog: dict[str, dict[str, str]], component: str | None
) -> None:
    selected = catalog if component is None else {component: catalog[component]}
    for name, release in selected.items():
        print(f"{name} — الإصدار {release['version']}")
        print(f"  التفاصيل: {release['details']}")


def _print_commands() -> None:
    print("أوامر ntm-mesh:")
    for command, description in COMMAND_DESCRIPTIONS.items():
        suffix = " [library|core|communication]" if command == "version-details" else ""
        print(f"- ntm-mesh {command}{suffix}: {description}")


def _mesh_commands(subcommands):
    j = subcommands.add_parser("join", help="طلب الانضمام للشبكة بتوكن مؤقت (اتصال صادر فقط)")
    j.add_argument("--server", required=True); j.add_argument("--token", required=True)
    j.add_argument("--name", required=True); j.add_argument("--advertise-host", required=True)
    j.add_argument("--peer-port", type=int, default=7443); j.add_argument("--home", default=None)
    j.add_argument("--ca-file", default=None, help="CA/شهادة السيرفر لو self-signed")
    r = subcommands.add_parser("run", help="تشغيل عقدة NTM (اتصالات، DNS، مزامنة)")
    r.add_argument("--home", default=None); r.add_argument("--log-level", default="INFO")
    st = subcommands.add_parser("status", help="حالة العقدة المحلية"); st.add_argument("--home", default=None)
    d = subcommands.add_parser("dns-setup", help="يطبع أوامر ضبط split-DNS لنظامك (لا يغيّر شيئًا)")
    d.add_argument("--home", default=None)
    fw = subcommands.add_parser("firewall", help="حماية منفذ NTM عبر nftables (Linux، اختيارية)")
    fw.add_argument("action", choices=("status", "preview", "apply", "remove"))
    fw.add_argument("--port", type=int, default=7443)
    fw.add_argument("--allow", action="append", default=[], help="CIDR/IP مسموح به لمنفذ NTM؛ كرر الخيار")
    fw.add_argument("--confirm", action="store_true", help="تأكيد التعديل الفعلي (apply/remove)")


def _mesh_dispatch(args) -> bool:
    from pathlib import Path
    from .mesh import agent as ag
    home = Path(args.home).expanduser() if getattr(args, "home", None) else ag.DEFAULT_HOME
    if args.command == "join":
        res = ag.request_join(args.server, args.token, args.name, args.advertise_host, home, args.peer_port, cafile=args.ca_file)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        print("الطلب أُرسل. بعد موافقة المسؤول شغّل: ntm-mesh run")
    elif args.command == "run":
        import logging
        logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        agent = ag.NodeAgent(home)
        async def _go():
            import signal
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try: loop.add_signal_handler(sig, agent.stop_event.set)
                except NotImplementedError: pass
            await agent.run()
        asyncio.run(_go())
    elif args.command == "status":
        cfg = ag.NodeConfig(home)
        from .mesh.dataset import LocalDataset
        out = {"joined": cfg.joined, "pending": bool(cfg.pub.get("pending")), "name": cfg.pub.get("name"), "node_id": cfg.pub.get("node_id"),
               "overlay_ip": cfg.pub.get("overlay_ip"), "server": cfg.pub.get("server")}
        if cfg.joined:
            ds = LocalDataset(cfg.home / "state", cfg.pub["controller_pub"], cfg.pub["network_id"])
            out.update(dataset_version=ds.version, dataset_state=ds.state(), dataset_error=ds.last_error)
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif args.command == "firewall":
        from .mesh import hostfirewall as fw
        if args.action == "status":
            out = fw.status()
        elif args.action == "preview":
            out = fw.preview(args.port, args.allow)
        elif args.action == "apply":
            if not args.confirm:
                raise SystemExit("رفض التطبيق: أعد الأمر مع --confirm بعد مراجعة preview")
            out = fw.apply(args.port, args.allow)
        elif args.action == "remove":
            if not args.confirm:
                raise SystemExit("رفض الإزالة: أعد الأمر مع --confirm")
            out = fw.remove()
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif args.command == "dns-setup":
        cfg = ag.NodeConfig(home); port = cfg.pub.get("dns_port", 5354)
        ds = None
        tlds = "ntm api"
        try:
            from .mesh.dataset import LocalDataset
            ds = LocalDataset(cfg.home / "state", cfg.pub["controller_pub"], cfg.pub["network_id"]).current
            tlds = " ".join(ds["tlds"]) if ds else tlds
        except Exception: pass
        print(f"# Linux (systemd-resolved) - split DNS: only these private suffixes go to NTM, nothing else changes")
        print(f"sudo resolvectl dns lo 127.0.0.1:{port}")
        print("sudo resolvectl domain lo " + " ".join("~" + t for t in tlds.split()))
        print("# Undo: sudo resolvectl revert lo")
        print("# macOS: create /etc/resolver/<tld> containing 'nameserver 127.0.0.1' + 'port %s' for each of: %s" % (port, tlds))
        print("# Windows (PowerShell, admin): Add-DnsClientNrptRule -Namespace '.<tld>' -NameServers '127.0.0.1' (needs port 53: set dns_port=53 in node.json)")
    else:
        return False
    return True


def main():
    parser = argparse.ArgumentParser(
        prog="ntm-mesh",
        description="واجهة سطر أوامر إطار NTM Mesh",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("version", help=COMMAND_DESCRIPTIONS["version"])
    subcommands.add_parser("versions", help=COMMAND_DESCRIPTIONS["versions"])
    details_parser = subcommands.add_parser(
        "version-details",
        help=COMMAND_DESCRIPTIONS["version-details"],
    )
    details_parser.add_argument(
        "component",
        nargs="?",
        choices=("library", "core", CommunicationBranch.name),
        help="المكوّن المراد عرض تفاصيل إصداره؛ اتركه لعرض الجميع.",
    )
    subcommands.add_parser("core-status", help=COMMAND_DESCRIPTIONS["core-status"])
    subcommands.add_parser("commands", help=COMMAND_DESCRIPTIONS["commands"])
    _mesh_commands(subcommands)
    args = parser.parse_args()
    if _mesh_dispatch(args):
        return

    if args.command == "version":
        print(__version__)
    elif args.command == "versions":
        _print_versions(_release_catalog())
    elif args.command == "version-details":
        _print_version_details(_release_catalog(), args.component)
    elif args.command == "core-status":
        print(json.dumps(asyncio.run(NTM().status()), indent=2, ensure_ascii=False))
    elif args.command == "commands":
        _print_commands()
