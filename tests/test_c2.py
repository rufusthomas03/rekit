import csv
import json
import os
import threading
import urllib.request

import pytest

from builders import b64
from rekit.c2 import organize as org
from rekit.c2.protocol import DEFAULT_CONFIG, DEFAULT_KEY, Codec, UploadStore, decode_name, safe_relpath, validate_config
from rekit.c2.server import C2State, make_server

CODEC = Codec()


def test_codec_round_trip_and_known_body():
    obj = {"type": "create", "build": "new1", "hwid": "X"}
    body = CODEC.encode(obj)
    assert CODEC.decode(body)[0] == obj
    assert Codec(b"other key").decode(body)[0] is None  # wrong key -> no JSON
    assert CODEC.decode(b"!!! not base64 !!!") == (None, None)
    assert CODEC.decode(CODEC.encode(b"\xff\xfe raw"))[1] == b"\xff\xfe raw"
    assert DEFAULT_KEY == b"ZH29EQfFE9gbsuqFZ2"


def test_default_config_is_valid():
    assert validate_config(DEFAULT_CONFIG) == []
    assert validate_config({"opcode": "blocked"}) == []


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda c: c.pop("access_token"), "missing field 'access_token'"),
        (lambda c: c.update(loader=[]), "'loader' must be bool"),
        (lambda c: c.update(browsers={}), "'browsers' must be an array"),
        (lambda c: c["browsers"][0].pop("type"), "browsers[0].type"),
        (lambda c: c["browsers"][0].update(use_v20=True, soft_path="\\Google\\chrome.exe"), "absolute path"),
        (lambda c: c.update(opcode="weird"), "neither"),
    ],
)
def test_validate_config_catches_what_crashes_the_client(mutate, needle):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    mutate(cfg)
    assert any(needle in p for p in validate_config(cfg))
    assert validate_config([]) == ["config must be a JSON object"]


def test_decode_name_and_safe_relpath():
    assert decode_name(b64("browsers\\Chrome\\Default\\Login Data")) == "browsers\\Chrome\\Default\\Login Data"
    assert decode_name("not*base64") == "not*base64"
    assert decode_name(b64(b"\x00\x01binary")) == b64(b"\x00\x01binary")
    assert safe_relpath("..\\..\\Windows\\evil.dll") == os.path.join("Windows", "evil.dll")
    assert safe_relpath("C:\\x\\y.txt") == os.path.join("C_", "x", "y.txt")
    assert safe_relpath("/etc/passwd") == os.path.join("etc", "passwd")
    assert safe_relpath("") == "upload.bin"


def test_upload_store_joins_parts_and_keeps_duplicates(tmp_path):
    st = UploadStore(str(tmp_path))
    name = b64("browsers\\Edge\\Default\\History")
    for i, chunk in enumerate([b"AAAA", b"BBBB", b"CC"]):
        st.save({"filename": name, "data": b64(chunk), "part_index": i, "total_parts": 3}, i + 1)
    st.save({"filename": b64("system_info.txt"), "data": b64("one")}, 4)
    st.save({"filename": b64("system_info.txt"), "data": b64("two")}, 5)
    st.save({"filename": b64("..\\..\\escape.txt"), "data": b64("x")}, 6)
    assert (tmp_path / "browsers" / "Edge" / "Default" / "History").read_bytes() == b"AAAABBBBCC"
    assert (tmp_path / "system_info.txt").read_bytes() == b"one"
    assert (tmp_path / "system_info.txt_2").read_bytes() == b"two"
    assert (tmp_path / "escape.txt").exists() and not (tmp_path.parent / "escape.txt").exists()
    rows = list(csv.DictReader(open(tmp_path / "manifest.csv")))
    assert len(rows) == 6 and rows[0]["filename"] == "browsers\\Edge\\Default\\History"


@pytest.fixture
def server(tmp_path):
    state = C2State(str(tmp_path), DEFAULT_CONFIG, Codec(), echo=None)
    srv = make_server("127.0.0.1", 0, state)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield "http://127.0.0.1:%d/" % srv.server_address[1], state, tmp_path
    srv.shutdown()
    srv.server_close()


def _post(url, obj=None, raw=None):
    body = raw if raw is not None else CODEC.encode(obj)
    with urllib.request.urlopen(urllib.request.Request(url, data=body)) as r:
        assert r.status == 200
        return CODEC.decode(r.read())[0]


def test_server_full_session(server):
    url, state, out = server
    assert _post(url, {"type": "create", "build": "new1", "hwid": "H"}) == DEFAULT_CONFIG
    tok = DEFAULT_CONFIG["access_token"]
    assert (
        _post(
            url,
            {"type": "upload_file", "access_token": tok, "filename": b64("keys\\Chrome\\v10.txt"), "data": b64(b"KEYBYTES"), "part_index": 0, "total_parts": 1},
        )["opcode"]
        == "success"
    )
    assert _post(url, {"type": "done", "access_token": tok})["opcode"] == "success"
    assert _post(url, {"type": "loader", "access_token": tok})["loader"] == []
    assert _post(url, raw=b"%%% garbage %%%")["opcode"] == "success"
    with urllib.request.urlopen(url) as r:
        assert CODEC.decode(r.read())[0] == {"opcode": "success"}
    assert (out / "uploads" / "keys" / "Chrome" / "v10.txt").read_bytes() == b"KEYBYTES"
    log = [json.loads(l) for l in open(out / "requests.jsonl")]
    assert [r.get("type", r.get("method")) for r in log] == ["create", "upload_file", "done", "loader", None, "GET"]
    assert log[4]["note"] == "could not decode body"
    assert "data" in log[1]["request"] and log[1]["request"]["data"].startswith("<")


def test_server_kill_switch(server):
    url, state, _ = server
    state.kill_switch = True
    assert _post(url, {"type": "create"}) == {"opcode": "blocked"}


def test_organize_old_base64_names(tmp_path):
    src = tmp_path / "old"
    src.mkdir()
    (src / ("004_" + b64("browsers\\Chrome\\Default\\Cookies").replace("=", "_"))).write_bytes(b"c")
    (src / ("003_" + b64("keys\\Chrome\\v10.txt").replace("=", "_"))).write_bytes(b"k")
    (src / "manifest.csv").write_text("x")
    (src / "999_not-base64!").write_bytes(b"?")
    moved = dict(org.organize(str(src), str(tmp_path / "new")))
    assert len(moved) == 2
    assert (tmp_path / "new" / "browsers" / "Chrome" / "Default" / "Cookies").read_bytes() == b"c"
    assert (tmp_path / "new" / "keys" / "Chrome" / "v10.txt").read_bytes() == b"k"
