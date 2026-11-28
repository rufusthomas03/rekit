import base64
import json

import pytest

from builders import IMAGE_BASE, b64, build_pcap, build_pe, http_200, http_post, procmon_csv, rdata_with_strings
from rekit import crypto
from rekit.c2.protocol import Codec
from rekit.cli import main
from test_reports import ROWS, SEED


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and "rekit" in capsys.readouterr().out


def test_pe_commands(tmp_path, capsys):
    f = tmp_path / "s.exe"
    f.write_bytes(build_pe(b"SHELLCODE!" + bytes(50), {"KERNEL32.dll": ["GetSystemTimePreciseAsFileTime"]}))
    assert "x64" in run(capsys, "pe", "info", str(f))[1]
    assert "GetSystemTimePreciseAsFileTime" in run(capsys, "pe", "imports", str(f))[1]
    out = tmp_path / "sc.bin"
    assert run(capsys, "pe", "carve", str(f), "--va", hex(IMAGE_BASE + 0x2000), "--size", "10", "-o", str(out))[0] == 0
    assert out.read_bytes() == b"SHELLCODE!"
    code, o, _ = run(capsys, "pe", "rename-import", str(f), str(tmp_path / "w7.exe"))
    assert code == 0 and "GetSystemTimeAsFileTime" in o


def test_strings_recovers_key(tmp_path, capsys):
    key = "Qw7ZrT2pLx9KvB4m"
    enc = [base64.b64encode(crypto.rc4(key.encode(), s.encode())).decode()
           for s in ["kernel32.dll", "GetProcAddress", "http://10.66.0.7", "Login Data", "upload_file", "screenshot.jpg"]]
    f = tmp_path / "p.exe"
    f.write_bytes(build_pe(rdata_with_strings(enc + [key])))
    csvf = tmp_path / "s.csv"
    code, out, err = run(capsys, "strings", str(f), "--csv", str(csvf))
    assert code == 0 and "GetProcAddress" in out and "using %r" % key in err
    assert "http://10.66.0.7" in csvf.read_text()


def test_c2_commands(tmp_path, capsys):
    code, out, _ = run(capsys, "c2", "config", "--v20")
    cfg = json.loads(out)
    assert all(b["use_v20"] for b in cfg["browsers"])
    p = tmp_path / "cfg.json"
    p.write_text(out)
    with pytest.raises(SystemExit) as e:
        main(["c2", "config", "--validate", str(p)])
    assert e.value.code == 0
    assert "looks valid" in capsys.readouterr().out
    body = run(capsys, "c2", "encode", '{"type": "done"}')[1].strip()
    assert json.loads(run(capsys, "c2", "decode", body)[1]) == {"type": "done"}

    codec = Codec()
    req = {"type": "upload_file", "filename": b64("keys\\Edge\\v20.txt"), "data": b64("K"), "part_index": 0, "total_parts": 1}
    cap = tmp_path / "c.pcap"
    cap.write_bytes(build_pcap([(http_post(codec.encode(req)), http_200(codec.encode({"opcode": "success"})))]))
    code, out, _ = run(capsys, "c2", "pcap", str(cap), "--extract", str(tmp_path / "x"), "--jsonl", str(tmp_path / "x.jsonl"))
    assert code == 0 and "upload_file" in out and "keys\\Edge\\v20.txt" in out
    assert (tmp_path / "x" / "keys" / "Edge" / "v20.txt").read_bytes() == b"K"


def test_report_commands(tmp_path, capsys):
    csvf = tmp_path / "pm.csv"
    csvf.write_bytes(procmon_csv(ROWS))
    html = tmp_path / "r.html"
    assert run(capsys, "report", "procmon", str(csvf), "-p", SEED, "-o", str(html))[0] == 0
    assert "<table>" in html.read_text()
    code, out, _ = run(capsys, "report", "procmon", str(csvf), "-p", SEED, "-f", "json")
    assert json.loads(out)["sections"]
    with pytest.raises(SystemExit):
        main(["report", "procmon", str(csvf), "-p", "absent.exe"])


def test_errors_are_reported_not_raised(tmp_path, capsys):
    bad = tmp_path / "bad.exe"
    bad.write_bytes(b"not a pe")
    code, _, err = run(capsys, "pe", "info", str(bad))
    assert code == 1 and "no MZ header" in err
    code, _, err = run(capsys, "pe", "info", str(tmp_path / "missing.exe"))
    assert code == 1
