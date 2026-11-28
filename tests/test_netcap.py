import struct

import pytest

from builders import b64, build_pcap, http_200, http_post
from rekit.c2.pcapdecode import decode_capture, extract_uploads
from rekit.c2.protocol import Codec
from rekit.netcap import CaptureError, parse_http, read_packets

CODEC = Codec()


def _session():
    reqs = [{"type": "create", "build": "new1", "hwid": "H"},
            {"type": "upload_file", "access_token": "T", "filename": b64("screenshot.jpg"),
             "data": b64(bytes(range(256)) * 20), "part_index": 0, "total_parts": 1},
            {"type": "done", "access_token": "T"}]
    reps = [{"opcode": "success", "access_token": "T"}, {"opcode": "success"}, {"opcode": "success", "loader": []}]
    return reqs, reps, [(http_post(CODEC.encode(q)), http_200(CODEC.encode(p))) for q, p in zip(reqs, reps, strict=True)]


@pytest.mark.parametrize("reorder", [False, True])
def test_decode_capture_reassembles_and_decrypts(tmp_path, reorder):
    reqs, reps, convs = _session()
    p = tmp_path / "c2.pcap"
    p.write_bytes(build_pcap(convs, reorder=reorder))
    ex = decode_capture(str(p), CODEC, host="162.35.243.151", port=80)
    assert [e.request for e in ex] == reqs and [e.reply for e in ex] == reps
    assert ex[1].headers.get("user-agent") is None and ex[1].reply_status == "HTTP/1.0 200 OK"
    s = ex[1].summary()
    assert s["request"]["filename_decoded"] == "screenshot.jpg" and s["request"]["data"].startswith("<")
    saved = list(extract_uploads(ex, str(tmp_path / "rebuilt")))
    assert saved == ["screenshot.jpg"]
    assert (tmp_path / "rebuilt" / "screenshot.jpg").read_bytes() == bytes(range(256)) * 20


def test_host_filter_and_wrong_key(tmp_path):
    _, _, convs = _session()
    p = tmp_path / "c2.pcap"
    p.write_bytes(build_pcap(convs))
    assert decode_capture(str(p), CODEC, host="10.9.9.9") == []
    assert decode_capture(str(p), Codec(b"wrong")) == []


def test_pcapng_is_read(tmp_path):
    _, _, convs = _session()
    classic = build_pcap(convs[:1])
    # convert the classic pcap into pcapng (SHB + IDB + one EPB per packet)
    out = bytearray()
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    out += struct.pack("<II", 0x0A0D0D0A, 12 + len(shb_body)) + shb_body + struct.pack("<I", 12 + len(shb_body))
    idb_body = struct.pack("<HHI", 1, 0, 65535)
    out += struct.pack("<II", 1, 12 + len(idb_body)) + idb_body + struct.pack("<I", 12 + len(idb_body))
    pos = 24
    while pos < len(classic):
        sec, usec, incl, orig = struct.unpack_from("<IIII", classic, pos)
        data = classic[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        ts = sec * 1_000_000 + usec
        body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, incl, orig) + data + b"\0" * (-incl % 4)
        out += struct.pack("<II", 6, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))
    p = tmp_path / "c2.pcapng"
    p.write_bytes(bytes(out))
    ex = decode_capture(str(p), CODEC)
    assert len(ex) == 1 and ex[0].type == "create"


def test_not_a_capture(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"hello")
    with pytest.raises(CaptureError):
        list(read_packets(str(p)))


def test_parse_http_chunked_and_pipelined():
    data = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    msgs = parse_http(data)
    assert [m.body for m in msgs] == [b"Wikipedia", b"ok"]
