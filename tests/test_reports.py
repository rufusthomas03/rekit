import json

from builders import procmon_csv
from rekit.report import regshot
from rekit.report.procmon import ProcmonAnalyzer, _field, short_time, software_vendor, tod_seconds
from rekit.report.render import render

SEED = "dropper.exe"
ROWS = [
    ["5:00:00.0000000 PM", "explorer.exe", "100", "RegOpenKey", "HKCU\\Software\\Valve\\Steam", "NAME NOT FOUND", ""],
    ["5:00:01.0000000 PM", SEED, "200", "Process Start", "", "SUCCESS", "Parent PID: 100, Command line: dropper.exe /x, Current directory: C:\\"],
    ["5:00:01.1000000 PM", SEED, "200", "Load Image", "C:\\Samples\\dropper.exe", "SUCCESS", "Image Base: 0x1"],
    ["5:00:01.1100000 PM", SEED, "200", "Load Image", "C:\\Windows\\System32\\RstrtMgr.dll", "SUCCESS", "Image Base: 0x2"],
    ["5:00:01.2000000 PM", SEED, "200", "CreateFile", "C:\\ProgramData\\drop\\stage2.py", "SUCCESS",
     "Desired Access: Generic Write, Disposition: OverwriteIf, Options: , OpenResult: Created"],
    ["5:00:01.3000000 PM", SEED, "200", "WriteFile", "C:\\ProgramData\\drop\\stage2.py", "SUCCESS", "Offset: 0, Length: 1,024, Priority: Normal"],
    ["5:00:01.4000000 PM", SEED, "200", "RegSetValue", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}\\DisplayName",
     "SUCCESS", "Type: REG_SZ, Length: 20, Data: Fake App 1.0"],
    ["5:00:01.5000000 PM", SEED, "200", "RegCreateKey", "HKCU\\Software\\Fake", "SUCCESS", "Desired Access: All, Disposition: REG_CREATED_NEW_KEY"],
    ["5:00:01.6000000 PM", SEED, "200", "Process Create", "C:\\ProgramData\\drop\\pythonw.exe", "SUCCESS",
     "PID: 300, Command line: pythonw.exe stage2.py"],
    ["5:00:01.7000000 PM", SEED, "200", "Process Exit", "", "SUCCESS", "Exit Status: 0, User Time: 0"],
    ["5:00:01.7100000 PM", SEED, "200", "CloseFile", "C:\\late\\event.txt", "SUCCESS", ""],       # trailing event
    ["5:00:01.8000000 PM", "pythonw.exe", "300", "Process Start", "", "SUCCESS", "Parent PID: 200, Command line: pythonw.exe stage2.py"],
    ["5:00:02.0000000 PM", "pythonw.exe", "300", "RegOpenKey", "HKCU\\Software\\Martin Prikryl\\WinSCP 2\\Sessions", "NAME NOT FOUND", ""],
    ["5:00:02.1000000 PM", "pythonw.exe", "300", "RegOpenKey", "HKCU\\Software\\Classes\\x", "SUCCESS", ""],
    ["5:00:02.2000000 PM", "pythonw.exe", "300", "CreateFile", "C:\\ProgramData\\Ab12Cd34Ef56", "SUCCESS", "OpenResult: Created"],
    ["5:00:02.3000000 PM", "pythonw.exe", "300", "WriteFile", "C:\\ProgramData\\Ab12Cd34Ef56", "SUCCESS", "Offset: 0, Length: 4,096"],
    ["5:00:02.4000000 PM", "pythonw.exe", "300", "ReadFile", "C:\\Users\\u\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data", "SUCCESS", "Offset: 0, Length: 40,960"],
    ["5:00:02.5000000 PM", "pythonw.exe", "300", "SetDispositionInformationEx", "C:\\ProgramData\\Ab12Cd34Ef56", "SUCCESS", "Flags: FILE_DISPOSITION_DELETE, FILE_DISPOSITION_POSIX_SEMANTICS"],
    ["5:00:02.6000000 PM", "pythonw.exe", "300", "SetRenameInformationFile", "C:\\ProgramData\\a.tmp", "SUCCESS", "ReplaceIfExists: False, FileName: C:\\ProgramData\\b.exe"],
    ["5:00:02.7000000 PM", "pythonw.exe", "300", "RegSetValue", "HKCU\\SOFTWARE\\Microsoft\\RestartManager\\Session0000\\RegFiles0000", "SUCCESS",
     "Type: REG_MULTI_SZ, Length: 100, Data: C:\\Users\\u\\Edge\\Cookies"],
    ["5:00:02.9000000 PM", "msedge.exe", "400", "Process Exit", "", "SUCCESS", "Exit Status: 0"],
    ["5:00:04.0000000 PM", "svchost.exe", "500", "Process Exit", "", "SUCCESS", "Exit Status: 0"],
    ["5:00:05.0000000 PM", "pythonw.exe", "300", "TCP Connect", "VM:50000 -> 10.0.0.5:http", "SUCCESS", "Length: 0, mss: 1460"],
    ["5:00:05.1000000 PM", "pythonw.exe", "300", "TCP Send", "VM:50000 -> 10.0.0.5:http", "SUCCESS", "Length: 1,500, startime: 1"],
    ["5:00:05.2000000 PM", "pythonw.exe", "300", "TCP Receive", "VM:50000 -> 10.0.0.5:http", "SUCCESS", "Length: 48, seqnum: 0"],
    ["5:00:05.3000000 PM", "pythonw.exe", "300", "RegDeleteValue", "HKCU\\Software\\Fake\\x", "SUCCESS", ""],
    ["5:00:06.0000000 PM", "pythonw.exe", "300", "Process Exit", "", "SUCCESS", "Exit Status: 0"],
    ["5:00:07.0000000 PM", "notepad.exe", "200", "Process Start", "", "SUCCESS", "Parent PID: 100, Command line: notepad"],
    ["5:00:07.1000000 PM", "notepad.exe", "200", "CreateFile", "C:\\x.txt", "SUCCESS", "OpenResult: Created"],
]


def _analyze(tmp_path, bom=True, enc=None):
    p = tmp_path / "pm.csv"
    data = procmon_csv(ROWS, bom)
    if enc:
        data = data.decode("utf-8-sig").encode(enc)
    p.write_bytes(data)
    return ProcmonAnalyzer([SEED]).feed_csv(str(p))


def test_helpers():
    assert tod_seconds("5:22:50.5 PM") == 17 * 3600 + 22 * 60 + 50.5
    assert tod_seconds("12:00:01 AM") == 1 and tod_seconds("junk") is None
    assert short_time("5:22:50.1720891 PM") == "17:22:50.172"
    assert _field("PID: 876, Command line: a, b, Current directory: C:\\", "Command line") == "a, b"
    assert software_vendor("HKCU\\Software\\Valve\\Steam\\Apps") == "Valve\\Steam"
    assert software_vendor("HKLM\\SOFTWARE\\WOW6432Node\\Google\\Chrome") == "Google\\Chrome"
    assert software_vendor("HKLM\\SOFTWARE\\Microsoft\\Windows") is None


def test_process_tree_follows_children_and_ignores_reuse(tmp_path):
    a = _analyze(tmp_path)
    assert [(p.name, p.pid, p.exit_status) for p in a.procs.values()] == [(SEED, "200", "0"), ("pythonw.exe", "300", "0")]
    tree = a.tree_text()
    assert "dropper.exe (PID 200)" in tree and "└─ pythonw.exe (PID 300)" in tree
    assert "C:\\x.txt" not in a.files and "C:\\late\\event.txt" not in a.files   # PID reuse / trailing events


def test_files_registry_network(tmp_path):
    a = _analyze(tmp_path)
    assert a.files["C:\\ProgramData\\drop\\stage2.py"].written == 1024
    tmp = a.files["C:\\ProgramData\\Ab12Cd34Ef56"]
    assert tmp.created == "Created" and tmp.deleted and tmp.written == 4096
    assert a.files["C:\\Users\\u\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"].read == 40960
    assert a.files["C:\\ProgramData\\a.tmp"].renamed_to == "C:\\ProgramData\\b.exe"
    assert [r[4] for r in a.reg_set][0] == "Fake App 1.0"
    assert a.reg_created[0][2] == "HKCU\\Software\\Fake" and a.reg_deleted[0][2] == "RegDeleteValue"
    assert list(a.software_probes) == ["Martin Prikryl\\WinSCP 2"]      # explorer's probe is not ours
    n = a.net["10.0.0.5:http"]
    assert (n.connects, n.sent, n.received) == (1, 1500, 48)


def test_kill_detection(tmp_path):
    kills = _analyze(tmp_path).possible_kills()
    flagged = {k[1]: k[3] for k in kills}
    assert "Restart Manager" in flagged["msedge.exe (400)"]
    assert flagged["svchost.exe (500)"] == ""                 # 1.3 s later: outside the window


def test_utf16_csv(tmp_path):
    assert len(_analyze(tmp_path, bom=False, enc="utf-16").procs) == 2


def test_render_formats(tmp_path):
    r = _analyze(tmp_path).report(source="pm.csv")
    md = render(r, "md")
    assert "## Process tree" in md and "Temporary files" in md and "msedge.exe (400)" in md
    html = render(r, "html")
    assert html.startswith("<!DOCTYPE html>") and "<table>" in html and "&lt;" not in r.title
    data = json.loads(render(r, "json"))
    assert data["title"] == "ProcMon behaviour report" and data["sections"]


def test_rejects_non_procmon_csv(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("a,b\n1,2\n")
    try:
        ProcmonAnalyzer([SEED]).feed_csv(str(p))
    except ValueError as e:
        assert "missing columns" in str(e)
    else:
        raise AssertionError("expected ValueError")


REGSHOT = """Regshot 1.9.0 x64 Unicode
Comments:
Datetime: 2026/11/27 04:46:14  ,  2026/11/27 05:24:42
Computer: LAB , LAB
Username: user , user

----------------------------------
Keys added: 2
----------------------------------
HKU\\S-1\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{b858f9b9}_is1
HKLM\\DRIVERS\\DriverDatabase\\Noise

----------------------------------
Values added: 2
----------------------------------
HKU\\S-1\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{b858f9b9}_is1\\Blob:  00 01 02
 03 04 05
HKLM\\SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot\\X: 1

----------------------------------
Files added: 2
----------------------------------
C:\\ProgramData\\e22889\\main.pyw
C:\\Windows\\Prefetch\\X.pf

----------------------------------
Total changes: 6
----------------------------------
"""


def test_regshot_parse_include_and_denoise(tmp_path):
    p = tmp_path / "res.txt"
    p.write_bytes(REGSHOT.encode("utf-16"))
    secs = regshot.parse(regshot.read_text(str(p)))
    assert secs["Values added"][0].endswith("00 01 02 03 04 05")        # wrapped line joined
    inc = regshot.filter_sections(secs, include=["b858f9b9"])
    assert sum(map(len, inc.values())) == 2
    den = regshot.filter_sections(secs, denoise=True)
    assert den["Keys added"] == [secs["Keys added"][0]] and den["Files added"] == ["C:\\ProgramData\\e22889\\main.pyw"]
    md = render(regshot.report(str(p), denoise=True), "md")
    assert "Keys added (1 of 2)" in md and "Datetime" in md
