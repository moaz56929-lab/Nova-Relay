"""Private namespace: custom TLDs (ntm, api, ...) that exist ONLY inside the mesh.

`api.server.ntm`, `server.ntm` and `server.api` are ordinary names under two private TLDs.
The resolver answers NXDOMAIN for unknown names under a private TLD (fail-closed, never
forwarded to public DNS) and REFUSED for everything else.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

LABEL_RE = re.compile(r"^(?:\*|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$")
RECORD_TYPES = ("A", "AAAA", "CNAME", "TXT")
# Real public TLDs: refusing them stops the mesh from shadowing the global internet.
RESERVED_TLDS = frozenset("""
com net org edu gov mil int info biz name pro io co ai app dev me tv cc xyz online site cloud tech
shop store blog top club live news page link web wiki zone host eg uk us de fr it es nl ru cn jp in br
au ca ch se no fi dk pl tr sa ae local localhost invalid test example onion arpa home lan internal
""".split())


class NameError_(ValueError):
    pass


def normalize(name: str) -> str:
    return name.strip().lower().rstrip(".")


def validate_tld(tld: str) -> str:
    tld = normalize(tld)
    if not re.fullmatch(r"[a-z][a-z0-9]{1,15}", tld):
        raise NameError_("TLD must be 2-16 letters/digits and start with a letter")
    if tld in RESERVED_TLDS:
        raise NameError_(f"'.{tld}' is a real/reserved public suffix and cannot be used privately")
    return tld


def validate_name(name: str, tlds: list[str] | set[str]) -> str:
    name = normalize(name)
    if len(name) > 253 or "." not in name:
        raise NameError_("Name must contain at least one dot and be <= 253 chars")
    labels = name.split(".")
    if not all(LABEL_RE.fullmatch(x) for x in labels):
        raise NameError_("Invalid label (use a-z, 0-9, hyphen; '*' only as the first label)")
    if "*" in labels[1:]:
        raise NameError_("Wildcard is allowed only as the left-most label")
    if labels[-1] not in set(tlds):
        raise NameError_(f"Unknown private TLD '.{labels[-1]}' - register it first")
    return name


def validate_record(rtype: str, value: str, tlds) -> tuple[str, str]:
    rtype = rtype.upper()
    if rtype not in RECORD_TYPES:
        raise NameError_(f"Unsupported record type {rtype}")
    value = value.strip()
    try:
        if rtype == "A":
            ipaddress.IPv4Address(value)
        elif rtype == "AAAA":
            ipaddress.IPv6Address(value)
        elif rtype == "CNAME":
            value = validate_name(value, tlds)
        elif rtype == "TXT" and (not value or len(value) > 255):
            raise NameError_("TXT must be 1-255 chars")
    except ipaddress.AddressValueError as exc:
        raise NameError_(str(exc)) from exc
    return rtype, value


@dataclass
class Answer:
    rcode: str                       # NOERROR | NXDOMAIN | REFUSED
    records: list[tuple[str, str, int, str]]   # (name, type, ttl, value)


class ZoneBook:
    """In-memory authoritative data built from a verified dataset."""

    def __init__(self, tlds, records):
        self.tlds = set(tlds)
        self.idx: dict[str, list[dict]] = {}
        for r in records:
            self.idx.setdefault(normalize(r["name"]), []).append(r)

    def _lookup(self, name: str, qtype: str):
        hits = self.idx.get(name)
        if hits is None:                       # wildcard fallback: *.parent
            parts = name.split(".")
            for i in range(1, len(parts) - 1):
                hits = self.idx.get("*." + ".".join(parts[i:]))
                if hits:
                    break
        return hits or []

    def resolve(self, name: str, qtype: str) -> Answer:
        name = normalize(name)
        tld = name.rsplit(".", 1)[-1]
        if tld not in self.tlds:
            return Answer("REFUSED", [])
        out, seen, cur = [], set(), name
        for _ in range(8):
            if cur in seen:
                break
            seen.add(cur)
            hits = self._lookup(cur, qtype)
            direct = [h for h in hits if h["type"] == qtype or qtype == "ANY"]
            if direct:
                out += [(name if cur == name else cur, h["type"], int(h.get("ttl", 300)), h["value"]) for h in direct]
                break
            cname = [h for h in hits if h["type"] == "CNAME"]
            if not cname:
                break
            out.append((cur, "CNAME", int(cname[0].get("ttl", 300)), cname[0]["value"]))
            cur = cname[0]["value"]
        if out:
            return Answer("NOERROR", out)
        exists = bool(self._lookup(name, "ANY"))
        return Answer("NOERROR" if exists else "NXDOMAIN", [])
