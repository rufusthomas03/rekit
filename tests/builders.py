"""Builders for synthetic test inputs (tiny PE files, pcaps, ProcMon CSVs).

The test suite never uses real malware or real lab captures.
"""
from __future__ import annotations

import base64
import csv
import io
import socket
import struct
from typing import Dict, List, Sequence, Tuple

IMAGE_BASE = 0x140000000
FILE_ALIGN = 0x200


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_pe(rdata: bytes = b"", imports: Dict[str, Sequence[str]] = None, text: bytes = b"\xc3") -> bytes:
    """Minimal valid PE32+ with .text, .rdata and .idata sections."""
    imports = imports or {"KERNEL32.dll": ["Sleep"]}
    sec_rva = {".text": 0x1000, ".rdata": 0x2000, ".idata": 0x3000}
    # ---- build .idata
    idata = bytearray()
    ndll = len(imports)
    desc_size = 20 * (ndll + 1)
    pos = _align(desc_size, 16)
    thunks: List[Tuple[int, int, List[str]]] = []          # (ilt_off, iat_off, names)
    for names in imports.values():
        n = (len(names) + 1) * 8
        thunks.append((pos, pos + n, list(names)))
        pos += 2 * n
    blob = bytearray(pos)
    name_rvas = {}
    for i, dll in enumerate(imports):
        ilt, iat, nm = thunks[i]
        for j, fn in enumerate(nm):
            off = len(blob)
            blob += struct.pack("<H", 0) + fn.encode() + b"\0"
            if len(blob) % 2:
                blob += b"\0"
            rva = sec_rva[".idata"] + off
            struct.pack_into("<Q", blob, ilt + 8 * j, rva)
            struct.pack_into("<Q", blob, iat + 8 * j, rva)
        name_rvas[dll] = sec_rva[".idata"] + len(blob)
        blob += dll.encode() + b"\0"
    for i, dll in enumerate(imports):
        ilt, iat, _ = thunks[i]
        struct.pack_into("<IIIII", blob, 20 * i, sec_rva[".idata"] + ilt, 0, 0, name_rvas[dll], sec_rva[".idata"] + iat)
    idata = bytes(blob)

    sections = [(".text", text, 0x60000020), (".rdata", rdata or b"\0", 0x40000040), (".idata", idata, 0xC0000040)]
    hdr_size = 0x400
    raw = []
    off = hdr_size
    for name, body, ch in sections:
        rs = _align(len(body), FILE_ALIGN)
        raw.append((name, body, ch, off, rs))
        off += rs
    image_size = 0x4000

    out = bytearray(hdr_size)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", out, 0x84, 0x8664, len(sections), 0x68E2D700, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", out, opt, 0x20B)
    struct.pack_into("<I", out, opt + 16, 0x1000)                 # entry
    struct.pack_into("<Q", out, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", out, opt + 32, 0x1000, FILE_ALIGN)
    struct.pack_into("<I", out, opt + 56, image_size)
    struct.pack_into("<I", out, opt + 60, hdr_size)
    struct.pack_into("<H", out, opt + 68, 2)                      # GUI subsystem
    struct.pack_into("<I", out, opt + 108, 16)
    struct.pack_into("<II", out, opt + 112 + 8, sec_rva[".idata"], len(idata))
    sh = opt + 0xF0
    for i, (name, body, ch, roff, rs) in enumerate(raw):
        o = sh + 40 * i
        out[o:o + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", out, o + 8, len(body), sec_rva[name], rs, roff)
        struct.pack_into("<I", out, o + 36, ch)
    for _name, body, _ch, _roff, rs in raw:
        out += body.ljust(rs, b"\0")
    return bytes(out)


def rdata_with_strings(strings: Sequence[str]) -> bytes:
    return b"".join(s.encode() + b"\0" * (16 - len(s) % 16 or 16) for s in strings)


# --------------------------------------------------------------------- pcap
def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip_tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
    return ip + tcp


def build_pcap(conversations: Sequence[Tuple[bytes, bytes]], client="192.168.56.20", server="162.35.243.151",
               port=80, mss=700, reorder=False) -> bytes:
    """Ethernet pcap of TCP connections; each carries one request and one response, split at ``mss``."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    t = 1_700_000_000.0
    eth = b"\x08\x00\x27\x00\x00\x02" + b"\x08\x00\x27\x00\x00\x01" + b"\x08\x00"

    def emit(pkt):
        nonlocal t
        t += 0.001
        data = eth + pkt
        out.extend(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(data), len(data)) + data)

    for n, (req, resp) in enumerate(conversations):
        sport = 50000 + n
        cs, ss = 1000 + n * 100000, 9000 + n * 100000
        emit(_ip_tcp(client, server, sport, port, cs, 0, 0x02))
        emit(_ip_tcp(server, client, port, sport, ss, cs + 1, 0x12))
        for direction, body, base in (("c", req, cs + 1), ("s", resp, ss + 1)):
            segs = [(base + i, body[i:i + mss]) for i in range(0, len(body), mss)]
            if reorder and len(segs) > 1:
                segs = segs[1:] + segs[:1] + segs[:1]          # out of order + a retransmission
            for seq, chunk in segs:
                if direction == "c":
                    emit(_ip_tcp(client, server, sport, port, seq, ss + 1, 0x18, chunk))
                else:
                    emit(_ip_tcp(server, client, port, sport, seq, cs + 1 + len(req), 0x18, chunk))
        emit(_ip_tcp(client, server, sport, port, cs + 1 + len(req), ss + 1 + len(resp), 0x11))
    return bytes(out)


def http_post(body: bytes, host="162.35.243.151") -> bytes:
    return (b"POST / HTTP/1.1\r\nContent-Type: application/json\r\nHost: " + host.encode() +
            b"\r\nContent-Length: %d\r\nConnection: Keep-Alive\r\nCache-Control: no-cache\r\n\r\n" % len(body) + body)


def http_200(body: bytes) -> bytes:
    return b"HTTP/1.0 200 OK\r\nServer: nginx\r\nContent-Length: %d\r\n\r\n" % len(body) + body


# ------------------------------------------------------------------ procmon
PM_COLS = ["Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"]


def procmon_csv(rows: Sequence[Sequence[str]], bom=True) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(PM_COLS)
    for r in rows:
        w.writerow(r)
    return (b"\xef\xbb\xbf" if bom else b"") + buf.getvalue().encode("utf-8")


def b64(s) -> str:
    return base64.b64encode(s if isinstance(s, bytes) else s.encode()).decode()
