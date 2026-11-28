"""Filter a Regshot comparison (.txt) down to what matters.

Two ways to use it:
  * ``include`` keywords/regexes: keep only lines matching any of them
    (e.g. the install folder name, the uninstall GUID, the payload's file names)
  * ``denoise``: drop lines from well-known Windows background activity
    (driver database, app caches, search index, certificate cache, the analysis tools)

Regshot writes UTF-16 for its Unicode build and ANSI for the other; both are handled.
"""
from __future__ import annotations

import re
from collections import OrderedDict
from typing import Dict, Iterable, List, Optional

from .render import Report, Section

SECTION_RE = re.compile(r"^(Keys deleted|Keys added|Values deleted|Values added|Values modified|"
                        r"Files added|Files deleted|Files \[attributes\?\] modified|Folders added|"
                        r"Folders deleted|Folders \[attributes\?\] modified):\s*(\d+)\s*$")

ENTRY_START = re.compile(r"^(HK[A-Z_]+\\|HKEY_|[A-Za-z]:\\|\\\\)")
MAX_SHOWN = 300

DEFAULT_NOISE = [
    r"\\DriverDatabase\\", r"\\MrtCache\\", r"\\AppModel\\(SystemAppData|StateChange|Repository)",
    r"\\CryptnetUrlCache\\", r"\\SystemCertificates\\", r"\\Windows\\Prefetch\\", r"\\Microsoft\\Search\\Data\\",
    r"\\INetCache\\", r"\\Diagnosis\\", r"\\USOShared\\", r"\\USOPrivate\\", r"\\Explorer\\SessionInfo\\",
    r"\\Tracing\\", r"\\Windows Defender\\", r"\\PROCMON\d*", r"\\Sysinternals\\", r"Regshot",
    r"\\ProcMon\.Logfile", r"\\\.PML\b", r"\\Shell Extensions\\Cached", r"\\MuiCache\\",
    r"\\IdentityCRL\\", r"\\Wbem\\", r"\\Schedule\\TaskCache\\", r"\\WindowsUpdate\\", r"\\Notifications\\",
    r"\\ApplicationViewManagement\\", r"\\HostActivityManager\\", r"\\StateRepository-", r"\\EventStore\.db",
    r"\\Edge\\User Data\\(?!Default\\Login Data)", r"\\EdgeUpdate\\", r"\\GoogleUpdater\\", r"\\Vault\\",
    r"UsrClass\.dat", r"NTUSER\.DAT", r"\\BackgroundTransfer", r"\\DeliveryOptimization\\",
    r"\\Windows\\Caches\\", r"\\WinEvt\\", r"\\Explorer\\FileExts\\", r"\\Explorer\\FeatureUsage\\",
    r"\\Phone\\ShellUI\\", r"SysInternalsSuite", r"\\Windows Error Reporting\\(TermReason|OobeCompleted)",
    # Process Monitor's driver class key
    r"\\\{3a1380f4-708f-49de-b2ef-04d25eb009d5\}", r"\\Services\\bam\\State\\UserSettings\\.*\\(Microsoft|Windows)",
]


def read_text(path: str) -> str:
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    if len(raw) > 1 and raw[1:2] == b"\x00":
        return raw.decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def parse(text: str) -> "OrderedDict[str, List[str]]":
    """Section name -> list of entry lines (in file order)."""
    out: "OrderedDict[str, List[str]]" = OrderedDict()
    current: Optional[str] = None
    for line in text.splitlines():
        m = SECTION_RE.match(line.strip())
        if m:
            current = m.group(1)
            out[current] = []
            continue
        s = line.rstrip()
        if not s or set(s) <= {"-"}:
            continue
        if s.startswith("Total changes:"):
            current = None
            continue
        if current is not None:
            if out[current] and not ENTRY_START.match(s):
                out[current][-1] += " " + s.strip()      # Regshot wraps long binary values
            else:
                out[current].append(s)
    return out


def header(text: str) -> Dict[str, str]:
    h = {}
    for line in text.splitlines()[:8]:
        if ":" in line and not SECTION_RE.match(line.strip()):
            k, v = line.split(":", 1)
            h[k.strip()] = v.strip()
    return h


def filter_sections(sections, include: Iterable[str] = (), denoise: bool = False,
                    extra_noise: Iterable[str] = ()) -> "OrderedDict[str, List[str]]":
    inc = [re.compile(p, re.I) for p in include]
    noise = [re.compile(p, re.I) for p in (list(DEFAULT_NOISE) if denoise else []) + list(extra_noise)]
    out: "OrderedDict[str, List[str]]" = OrderedDict()
    for name, lines in sections.items():
        kept = []
        for ln in lines:
            if inc and not any(p.search(ln) for p in inc):
                continue
            if noise and any(p.search(ln) for p in noise):
                continue
            kept.append(ln)
        out[name] = kept
    return out


def _shorten(line: str) -> str:
    return line if len(line) <= MAX_SHOWN else line[:MAX_SHOWN] + " ... (%d chars)" % len(line)


def report(path: str, include=(), denoise: bool = False, extra_noise=(), limit: int = 500) -> Report:
    text = read_text(path)
    secs = parse(text)
    kept = filter_sections(secs, include, denoise, extra_noise)
    h = header(text)
    r = Report("Regshot comparison: %s" % path)
    r.summary = ["%s: %s" % (k, v) for k, v in h.items() if k in ("Datetime", "Computer", "Username")]
    mode = []
    if include:
        mode.append("keeping lines matching: %s" % ", ".join(include))
    if denoise:
        mode.append("Windows background noise removed (%d patterns)" % len(DEFAULT_NOISE))
    r.summary.append("filter: %s" % ("; ".join(mode) or "none"))
    r.summary.append("lines kept: %d of %d" % (sum(map(len, kept.values())), sum(map(len, secs.values()))))
    for name, lines in kept.items():
        r.add(Section("%s (%d of %d)" % (name, len(lines), len(secs[name])), ["entry"], [(_shorten(ln),) for ln in lines]), limit)
    return r
