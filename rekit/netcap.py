"""Dependency-free pcap / pcapng reader with IPv4 TCP reassembly and HTTP parsing.

Enough to recover HTTP request/response pairs from a lab capture
(``tcpdump -w``, Wireshark), including bodies split over many segments.
Supported link types: Ethernet (incl. 802.1Q), Linux SLL / SLL2, raw IPv4, BSD loopback.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple


class CaptureError(ValueError):
    pass


@dataclass
class Packet:
    ts: float
    linktype: int
    data: bytes


# ------------------------------------------------------------------ file formats
def read_packets(path: str) -> Iterator[Packet]:
    with open(path, "rb") as fh:
        head = fh.read(4)
        fh.seek(0)
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            yield from _read_pcap(fh)
        elif head == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(fh)
        else:
            raise CaptureError("not a pcap or pcapng file")


def _read_pcap(fh) -> Iterator[Packet]:
    gh = fh.read(24)
    if len(gh) < 24:
        raise CaptureError("truncated pcap header")
    magic = gh[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", gh[20:24])[0] & 0x0FFFFFFF
    div = 1e9 if nano else 1e6
    while True:
        ph = fh.read(16)
        if len(ph) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", ph)
        data = fh.read(incl)
        if len(data) < incl:
            return                         # truncated last packet (capture stopped mid-write)
        yield Packet(sec + frac / div, linktype, data)


def _read_pcapng(fh) -> Iterator[Packet]:
    endian = "<"
    ifaces: List[Tuple[int, float]] = []
    while True:
        hdr = fh.read(8)
        if len(hdr) < 8:
            return
        btype_raw, blen_raw = hdr[:4], hdr[4:]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            bom = fh.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", blen_raw)[0]
            fh.read(blen - 12)
            ifaces = []
            continue
        btype, blen = struct.unpack(endian + "II", hdr)
        if blen < 12:
            raise CaptureError("corrupt pcapng block")
        body = fh.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]
        if btype == 1:                                  # interface description
            linktype = struct.unpack(endian + "H", body[:2])[0]
            res = 1e6
            opts = body[8:]
            while len(opts) >= 4:
                code, olen = struct.unpack(endian + "HH", opts[:4])
                if code == 0:
                    break
                val = opts[4:4 + olen]
                if code == 9 and val:                   # if_tsresol
                    v = val[0]
                    res = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                opts = opts[4 + olen + (-olen % 4):]
            ifaces.append((linktype, res))
        elif btype == 6:                                # enhanced packet block
            iface, th, tl, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            lt, res = ifaces[iface] if iface < len(ifaces) else (1, 1e6)
            yield Packet(((th << 32) | tl) / res, lt, body[20:20 + cap])
        elif btype == 3:                                # simple packet block
            lt, _ = ifaces[0] if ifaces else (1, 1e6)
            yield Packet(0.0, lt, body[4:])


# -------------------------------------------------------------- layer decoding
@dataclass
class TcpSegment:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    payload: bytes


def _ip_payload(pkt: Packet) -> Optional[bytes]:
    d, lt = pkt.data, pkt.linktype
    if lt == 1:                                         # Ethernet
        off, etype = 14, struct.unpack(">H", d[12:14])[0] if len(d) >= 14 else 0
        while etype in (0x8100, 0x88A8) and len(d) >= off + 4:
            etype = struct.unpack(">H", d[off + 2:off + 4])[0]
            off += 4
        return d[off:] if etype == 0x0800 else None
    if lt == 113:                                       # Linux cooked (SLL)
        return d[16:] if len(d) >= 16 and struct.unpack(">H", d[14:16])[0] == 0x0800 else None
    if lt == 276:                                       # SLL2
        return d[20:] if len(d) >= 20 and struct.unpack(">H", d[0:2])[0] == 0x0800 else None
    if lt in (101, 228, 12):                            # raw IPv4
        return d
    if lt == 0:                                         # BSD loopback
        return d[4:] if len(d) >= 4 and d[4:5] and d[4] >> 4 == 4 else None
    return None


def tcp_segments(path: str) -> Iterator[TcpSegment]:
    for pkt in read_packets(path):
        ip = _ip_payload(pkt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        ip = ip[:total] if 20 <= total <= len(ip) else ip
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport, seq = struct.unpack(">HHI", tcp[:8])
        doff = (tcp[12] >> 4) * 4
        yield TcpSegment(pkt.ts, socket.inet_ntoa(ip[12:16]), sport, socket.inet_ntoa(ip[16:20]), dport,
                         seq, tcp[13], tcp[doff:])


# ---------------------------------------------------------------- reassembly
@dataclass
class Stream:
    src: str
    sport: int
    dst: str
    dport: int
    first_ts: float
    data: bytes = b""


@dataclass
class Conversation:
    client: Stream
    server: Optional[Stream]


def reassemble(path: str) -> List[Conversation]:
    """Group TCP segments into connections (the side that sent SYN is the client)."""
    flows: Dict[Tuple[str, int, str, int], dict] = {}
    for seg in tcp_segments(path):
        k = (seg.src, seg.sport, seg.dst, seg.dport)
        f = flows.setdefault(k, {"ts": seg.ts, "isn": None, "segs": {}, "syn": False})
        if seg.flags & 0x02:                            # SYN
            f["isn"] = (seg.seq + 1) & 0xFFFFFFFF
            f["syn"] = not (seg.flags & 0x10)           # SYN without ACK = client
            f["ts"] = min(f["ts"], seg.ts)
        if seg.payload:
            f["segs"].setdefault(seg.seq, seg.payload)
    streams: Dict[Tuple[str, int, str, int], Stream] = {}
    for k, f in flows.items():
        if not f["segs"]:
            streams[k] = Stream(*k, f["ts"])
            continue
        base = f["isn"] if f["isn"] is not None else min(f["segs"])
        buf = bytearray()
        for seq in sorted(f["segs"], key=lambda s: (s - base) & 0xFFFFFFFF):
            rel = (seq - base) & 0xFFFFFFFF
            p = f["segs"][seq]
            if rel > len(buf):
                buf += b"\x00" * (rel - len(buf))       # gap (lost packet) - keep offsets right
            if rel + len(p) > len(buf):
                buf += p[len(buf) - rel:]
        streams[k] = Stream(*k, f["ts"], bytes(buf))
    convs, used = [], set()
    for k, s in sorted(streams.items(), key=lambda kv: kv[1].first_ts):
        if k in used:
            continue
        rk = (k[2], k[3], k[0], k[1])
        other = streams.get(rk)
        used.update({k, rk})
        if other is not None and flows[rk]["syn"] and not flows[k]["syn"]:
            convs.append(Conversation(other, s))
        else:
            convs.append(Conversation(s, other))
    convs.sort(key=lambda c: c.client.first_ts)
    return convs


# ---------------------------------------------------------------------- HTTP
@dataclass
class HttpMessage:
    start_line: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str, default=None):
        return self.headers.get(name.lower(), default)


def parse_http(data: bytes) -> List[HttpMessage]:
    """Split a byte stream into HTTP messages (Content-Length and chunked bodies)."""
    out, pos = [], 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        head = data[pos:end].decode("latin1").split("\r\n")
        msg = HttpMessage(head[0])
        for line in head[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                msg.headers[k.strip().lower()] = v.strip()
        pos = end + 4
        if "chunked" in msg.header("transfer-encoding", "").lower():
            body = bytearray()
            while True:
                le = data.find(b"\r\n", pos)
                if le < 0:
                    break
                try:
                    size = int(data[pos:le].split(b";")[0], 16)
                except ValueError:
                    break
                pos = le + 2
                if size == 0:                           # last chunk, then optional trailers + CRLF
                    if data[pos:pos + 2] == b"\r\n":
                        pos += 2
                    else:
                        t = data.find(b"\r\n\r\n", pos)
                        pos = t + 4 if t >= 0 else len(data)
                    break
                body += data[pos:pos + size]
                pos += size + 2
            msg.body = bytes(body)
        elif msg.header("content-length") is not None:
            try:
                n = int(msg.header("content-length"))
            except ValueError:
                n = 0
            msg.body = data[pos:pos + n]
            pos += n
        elif msg.start_line.startswith("HTTP/"):
            msg.body = data[pos:]                       # read-until-close response
            pos = len(data)
        out.append(msg)
    return out


@dataclass
class HttpExchange:
    ts: float
    client: str
    server: str
    port: int
    request: HttpMessage
    response: Optional[HttpMessage]


def http_exchanges(path: str, host: Optional[str] = None, port: Optional[int] = None) -> List[HttpExchange]:
    out = []
    for conv in reassemble(path):
        c = conv.client
        if host and c.dst != host:
            continue
        if port and c.dport != port:
            continue
        reqs = [m for m in parse_http(c.data) if not m.start_line.startswith("HTTP/")]
        resps = parse_http(conv.server.data) if conv.server else []
        resps = [m for m in resps if m.start_line.startswith("HTTP/")]
        for i, r in enumerate(reqs):
            out.append(HttpExchange(c.first_ts, c.src, c.dst, c.dport, r, resps[i] if i < len(resps) else None))
    return out
