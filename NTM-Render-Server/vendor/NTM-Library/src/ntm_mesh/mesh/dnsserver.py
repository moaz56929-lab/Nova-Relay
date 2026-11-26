"""Node-local private DNS resolver (UDP). Authoritative for the mesh TLDs, fail-closed for the rest.

* names under a registered private TLD  -> answered from the signed dataset (NXDOMAIN if absent)
* any other name                         -> REFUSED (never forwarded: no leak, no open resolver)
Run it on 127.0.0.1:5354 (unprivileged) and point your OS at it with split-DNS (see `ntm-mesh dns-setup`).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import struct
from typing import Callable

from .defender import Defender
from .names import ZoneBook, normalize
from .store import make_event

log = logging.getLogger("ntm.dns")
QTYPES = {1: "A", 5: "CNAME", 16: "TXT", 28: "AAAA", 255: "ANY"}
RCODES = {"NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "REFUSED": 5}


def _enc_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def parse_query(data: bytes) -> tuple[int, str, int, int]:
    """-> (id, qname, qtype, end_of_question). Raises ValueError on anything unusual."""
    if len(data) < 17 or len(data) > 512:
        raise ValueError("bad length")
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if flags & 0x8000 or qd != 1 or an or ns:
        raise ValueError("not a plain query")
    labels, i = [], 12
    while True:
        if i >= len(data):
            raise ValueError("truncated")
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or n > 63:
            raise ValueError("compression/oversize label in question")
        labels.append(data[i + 1:i + 1 + n].decode("ascii"))
        i += 1 + n
    if i + 4 > len(data):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    if qclass != 1:
        raise ValueError("class")
    return qid, ".".join(labels), qtype, i + 4


def build_response(qid: int, question: bytes, rcode: str, answers: list[tuple[str, str, int, str]]) -> bytes:
    body = b""
    for name, rtype, ttl, value in answers:
        if rtype == "A":
            rdata, t = ipaddress.IPv4Address(value).packed, 1
        elif rtype == "AAAA":
            rdata, t = ipaddress.IPv6Address(value).packed, 28
        elif rtype == "CNAME":
            rdata, t = _enc_name(value), 5
        else:
            raw = value.encode()[:255]
            rdata, t = bytes([len(raw)]) + raw, 16
        body += _enc_name(name) + struct.pack("!HHIH", t, 1, ttl, len(rdata)) + rdata
    flags = 0x8000 | 0x0400 | RCODES[rcode]          # QR + AA
    return struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 0) + question + body


class DnsServer(asyncio.DatagramProtocol):
    def __init__(self, get_dataset: Callable[[], dict | None], me: str, emit: Callable[[dict], None],
                 defender: Defender | None = None):
        self.get_ds, self.me, self.emit = get_dataset, me, emit
        self.defender = defender or Defender(max_conn_per_min=600)
        self.transport: asyncio.DatagramTransport | None = None
        self.queries = 0

    @classmethod
    async def start(cls, host: str, port: int, *a, **kw) -> tuple["DnsServer", int]:
        loop = asyncio.get_running_loop()
        proto = cls(*a, **kw)
        transport, _ = await loop.create_datagram_endpoint(lambda: proto, local_addr=(host, port))
        return proto, transport.get_extra_info("sockname")[1]

    def connection_made(self, transport):
        self.transport = transport

    def close(self):
        if self.transport:
            self.transport.close()

    def _rewrite(self, ds: dict, rtype: str, value: str) -> str:
        """Overlay IP of ANOTHER node -> local proxy loopback address; own overlay IP -> 127.0.0.1."""
        if rtype != "A":
            return value
        from .peer import proxy_ip
        net = ipaddress.ip_network(ds["overlay_cidr"])
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError:
            return value
        if ip in net:
            owner = next((n for n in ds["nodes"] if n["overlay_ip"] == value), None)
            if owner and owner["id"] == self.me:
                return "127.0.0.1"
            return proxy_ip(value)
        return value

    def datagram_received(self, data: bytes, addr) -> None:
        ok, _ = self.defender.admit(addr[0])
        if not ok:
            return
        try:
            qid, qname, qtype, end = parse_query(data)
        except (ValueError, UnicodeDecodeError, struct.error):
            self.defender.note(addr[0], "suspicious")
            self.emit(make_event(src=addr[0], dst=self.me, kind="dns", verdict="suspicious", reason="malformed DNS packet"))
            return
        question = data[12:end]
        ds = self.get_ds()
        self.queries += 1
        if not ds:
            resp = build_response(qid, question, "SERVFAIL", [])
            self.transport.sendto(resp, addr)
            return
        book = ZoneBook(ds.get("tlds", []), ds.get("records", []))
        qt = QTYPES.get(qtype)
        ans = book.resolve(qname, qt) if qt else book.resolve(qname, "A")
        recs = [(n, t, ttl, self._rewrite(ds, t, v)) for n, t, ttl, v in ans.records]
        if not qt:
            recs, rcode = [], "NOERROR"
        else:
            rcode = ans.rcode
        self.transport.sendto(build_response(qid, question, rcode, recs), addr)
        verdict = "accepted" if rcode == "NOERROR" else "denied"
        self.emit(make_event(src=self.me, dst=self.me, kind="dns", verdict=verdict,
                             reason=f"{normalize(qname)} {qt or qtype} -> {rcode}",
                             detail={"name": normalize(qname), "answers": len(recs)}))
