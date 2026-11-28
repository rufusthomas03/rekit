"""Turn a Process Monitor CSV export into a grouped behaviour report.

You name the starting process(es); the analyser follows every child they create and
reports only what those processes did:

* process tree with command lines, start/exit times and exit codes
* files created / overwritten, written (bytes), read, renamed and deleted,
  plus "temporary" files (created and deleted by the tracked processes)
* registry keys created, values set (with data), keys/values deleted,
  and third-party software keys that were probed (useful for stealers)
* network endpoints with connection counts and bytes sent/received
* DLLs loaded (non-system ones listed separately)
* other processes that exited while the tracked processes were active, flagged when the
  exit came right after a tracked process registered a file with Restart Manager
* a chronological timeline of the key events

The CSV is streamed, so multi-million-row exports work in constant memory per path.
Export from ProcMon with File > Save > "All events" > CSV (default columns are enough).
"""
from __future__ import annotations

import csv
import io
import ntpath
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .render import Report, Section

SYSTEM_DIRS = (r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows\winsxs")
NOISE_READ = re.compile(r"^c:\\windows\\|\\appdata\\local\\microsoft\\windows\\(inetcache|caches)\\|"
                        r"\\\$mft|\\\$extend|^c:\\programdata\\microsoft\\", re.I)
_NUM = re.compile(r"[\d,]+")
RM_REGFILES = re.compile(r"\\RestartManager\\Session\d+\\RegFiles\d+$", re.I)
SOFTWARE_ROOT = re.compile(r"^HK(?:CU|LM|U\\[^\\]+)\\SOFTWARE\\(?:WOW6432Node\\)?(.*)$", re.I)
GENERIC_VENDORS = {"microsoft", "classes", "policies", "wow6432node", "clients", "registeredapplications",
                   "intel", "oem", "partner"}


def software_vendor(path: str) -> Optional[str]:
    """'HKCU\\Software\\Valve\\Steam\\x' -> 'Valve\\Steam'; None for Windows' own keys."""
    m = SOFTWARE_ROOT.match(path or "")
    if not m:
        return None
    parts = [x for x in m.group(1).split("\\") if x]
    if not parts or parts[0].lower() in GENERIC_VENDORS:
        return None
    return "\\".join(parts[:2])


def _int(text: str) -> int:
    m = _NUM.search(text or "")
    return int(m.group().replace(",", "")) if m else 0


def _field(detail: str, name: str) -> Optional[str]:
    """Value of 'Name: value' inside a ProcMon Detail string (up to the next ', Key:')."""
    m = re.search(r"(?:^|, )%s: (.*?)(?=, [A-Z][A-Za-z ]+: |$)" % re.escape(name), detail or "")
    return m.group(1).strip() if m else None


def tod_seconds(t: str) -> Optional[float]:
    """'5:22:50.1720891 PM' -> seconds since midnight (None if unparseable)."""
    m = re.match(r"\s*(\d{1,2}):(\d{2}):(\d{2}(?:\.\d+)?)\s*([AP]M)?", t or "", re.I)
    if not m:
        return None
    h, mi, s, ap = int(m.group(1)), int(m.group(2)), float(m.group(3)), (m.group(4) or "").upper()
    if ap == "PM" and h != 12:
        h += 12
    if ap == "AM" and h == 12:
        h = 0
    return h * 3600 + mi * 60 + s


def short_time(t: str) -> str:
    """'5:22:50.1720891 PM' -> '17:22:50.172'."""
    s = tod_seconds(t)
    if s is None:
        return t
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return "%02d:%02d:%06.3f" % (h, m, sec)


def open_csv(path: str):
    """Open a ProcMon CSV that may be UTF-8 (with/without BOM) or UTF-16."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    enc = "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return io.open(path, "r", encoding=enc, errors="replace", newline="")


@dataclass
class Proc:
    pid: str
    name: str
    image: str = ""
    cmdline: str = ""
    parent: Optional[str] = None      # key of parent Proc
    start: str = ""
    exit: str = ""
    exit_status: str = ""
    seed: bool = False
    children: List[str] = field(default_factory=list)
    events: int = 0


@dataclass
class FileInfo:
    first: str = ""
    created: str = ""          # Created / Overwritten / Superseded
    written: int = 0
    read: int = 0
    deleted: bool = False      # final state: deleted at the end of the capture
    times_deleted: int = 0
    renamed_to: str = ""
    procs: Set[str] = field(default_factory=set)


@dataclass
class NetInfo:
    first: str = ""
    connects: int = 0
    sent: int = 0
    received: int = 0
    procs: Set[str] = field(default_factory=set)


class ProcmonAnalyzer:
    def __init__(self, seed_names: Iterable[str] = (), seed_pids: Iterable[str] = (),
                 follow_children: bool = True, exclude: Optional[str] = None,
                 kill_window: float = 1.0):
        self.seed_names = {n.lower() for n in seed_names}
        self.seed_pids = {str(p) for p in seed_pids}
        self.follow = follow_children
        self.exclude = re.compile(exclude, re.I) if exclude else None
        self.kill_window = kill_window
        self.procs: "OrderedDict[str, Proc]" = OrderedDict()   # key = "pid@start-index"
        self.active: Dict[str, str] = {}                        # pid -> proc key (currently alive)
        self.exited: Dict[str, str] = {}                        # pid -> key of a tracked process that exited
        self.pending_children: Dict[str, Tuple[str, str, str, str]] = {}  # pid -> (parent key, image, cmd, time)
        self.files: "OrderedDict[str, FileInfo]" = OrderedDict()
        self.reg_set: List[Tuple[str, str, str, str, str]] = []       # time, proc, key, type, data
        self.reg_created: List[Tuple[str, str, str]] = []
        self.reg_deleted: List[Tuple[str, str, str, str]] = []        # time, proc, op, path
        self.software_probes: "OrderedDict[str, List]" = OrderedDict()
        self.net: "OrderedDict[str, NetInfo]" = OrderedDict()
        self.dlls: "OrderedDict[str, Tuple[str, Set[str]]]" = OrderedDict()
        self.other_exits: List[Tuple[str, str, str, str]] = []        # time, name, pid, status
        self.rm_registrations: List[Tuple[float, str, str]] = []      # seconds, proc, file
        self.timeline: List[Tuple[int, str, str, str, str]] = []      # row, time, proc, what, detail
        self.first_time = self.last_time = ""
        self.rows = self.tracked_rows = 0
        self.columns: List[str] = []

    # ------------------------------------------------------------- helpers
    def _label(self, key: str) -> str:
        p = self.procs[key]
        return "%s (%s)" % (p.name, p.pid)

    def _start_proc(self, pid: str, name: str, time: str, seed: bool, parent: Optional[str] = None,
                    image: str = "", cmd: str = "") -> str:
        key = "%s@%d" % (pid, self.rows)
        self.procs[key] = Proc(pid, name, image, cmd, parent, time, seed=seed)
        if parent and parent in self.procs:
            self.procs[parent].children.append(key)
        self.active[pid] = key
        return key

    def _tl(self, time: str, key: str, what: str, detail: str):
        self.timeline.append((self.rows, time, self._label(key), what, detail))

    def _excluded(self, path: str) -> bool:
        return bool(self.exclude and self.exclude.search(path or ""))

    # --------------------------------------------------------------- input
    def feed_csv(self, path: str) -> "ProcmonAnalyzer":
        with open_csv(path) as fh:
            reader = csv.DictReader(fh)
            self.columns = list(reader.fieldnames or [])
            missing = {"Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"} - set(self.columns)
            if missing:
                raise ValueError("not a ProcMon CSV export; missing columns: %s" % ", ".join(sorted(missing)))
            for row in reader:
                self.feed(row)
        return self

    def feed(self, r: Dict[str, str]):
        self.rows += 1
        pid, name, op = r.get("PID", ""), r.get("Process Name", ""), r.get("Operation", "")
        time, path, result, detail = r.get("Time of Day", ""), r.get("Path", "") or "", r.get("Result", ""), r.get("Detail", "") or ""
        if not self.first_time:
            self.first_time = time
        self.last_time = time

        key = self.active.get(pid)
        # a new process instance re-using a PID we tracked before
        if key and op == "Process Start" and self.procs[key].exit:
            key = None
            self.active.pop(pid, None)

        if key is None and op != "Process Start" and pid in self.exited:
            return                      # trailing events ProcMon logs after a tracked process exits
        if key is None:
            self.exited.pop(pid, None)
            seed = pid in self.seed_pids or name.lower() in self.seed_names
            parent_info = self.pending_children.pop(pid, None) if self.follow else None
            if not parent_info and self.follow and op == "Process Start":
                ppid = _field(detail, "Parent PID")
                if ppid and ppid in self.active:
                    parent_info = (self.active[ppid], "", _field(detail, "Command line") or "", time)
            if seed or parent_info:
                parent, image, cmd = (parent_info[0], parent_info[1], parent_info[2]) if parent_info else (None, "", "")
                if op == "Process Start":
                    cmd = cmd or (_field(detail, "Command line") or "")
                key = self._start_proc(pid, name, time, seed, parent, image, cmd)
                self._tl(time, key, "process start", self.procs[key].cmdline or name)
            else:
                if op == "Process Exit" and self.active:
                    self.other_exits.append((time, name, pid, _field(detail, "Exit Status") or ""))
                return

        p = self.procs[key]
        p.events += 1
        self.tracked_rows += 1
        lbl = self._label(key)

        if op == "Process Start":
            if not p.cmdline:
                p.cmdline = _field(detail, "Command line") or ""
        elif op == "Process Create" and result == "SUCCESS":
            cpid = _field(detail, "PID")
            if cpid and self.follow:
                self.pending_children[cpid] = (key, path, _field(detail, "Command line") or "", time)
            self._tl(time, key, "process create", "%s  [PID %s]  %s" % (path, cpid, _field(detail, "Command line") or ""))
        elif op == "Process Exit":
            p.exit, p.exit_status = time, _field(detail, "Exit Status") or ""
            self.active.pop(pid, None)
            self.exited[pid] = key
            self._tl(time, key, "process exit", "exit status %s" % p.exit_status)
        elif op == "Load Image":
            low = path.lower()
            if path not in self.dlls:
                self.dlls[path] = (time, set())
                if not low.startswith(SYSTEM_DIRS):
                    self._tl(time, key, "load non-system image", path)
            self.dlls[path][1].add(lbl)
        elif op.startswith(("TCP ", "UDP ")):
            self._net(op, path, detail, time, key, lbl)
        elif op.startswith("Reg"):
            self._reg(op, path, result, detail, time, key, lbl)
        else:
            self._file(op, path, result, detail, time, key, lbl)

    def _net(self, op, path, detail, time, key, lbl):
        ep = path.split(" -> ", 1)[-1] if " -> " in path else path
        n = self.net.get(ep)
        if n is None:
            n = self.net[ep] = NetInfo(first=time)
        n.procs.add(lbl)
        if op.endswith("Connect"):
            n.connects += 1
            if n.connects == 1:
                self._tl(time, key, "%s to new endpoint" % op.split()[0], path)
        elif op.endswith("Send"):
            n.sent += _int(_field(detail, "Length") or "0")
        elif op.endswith("Receive"):
            n.received += _int(_field(detail, "Length") or "0")

    def _reg(self, op, path, result, detail, time, key, lbl):
        if self._excluded(path):
            return
        if result == "SUCCESS":
            if op == "RegSetValue":
                typ, data = _field(detail, "Type") or "", _field(detail, "Data") or ""
                self.reg_set.append((time, lbl, path, typ, data))
                self._tl(time, key, "registry set", "%s = %s" % (path, data[:120]))
                if RM_REGFILES.search(path):
                    s = tod_seconds(time)
                    if s is not None:
                        self.rm_registrations.append((s, lbl, data))
            elif op == "RegCreateKey" and "REG_CREATED_NEW_KEY" in detail:
                self.reg_created.append((time, lbl, path))
                self._tl(time, key, "registry key created", path)
            elif op in ("RegDeleteKey", "RegDeleteValue"):
                self.reg_deleted.append((time, lbl, op, path))
                self._tl(time, key, op, path)
        if op in ("RegOpenKey", "RegQueryKey", "RegQueryValue", "RegEnumKey"):
            vendor = software_vendor(path)
            if vendor:
                e = self.software_probes.get(vendor)
                if e is None:
                    self.software_probes[vendor] = [time, lbl, path, result, 1]
                else:
                    e[4] += 1
                    if result == "SUCCESS":
                        e[3] = "SUCCESS"

    def _file(self, op, path, result, detail, time, key, lbl):
        if not path or result != "SUCCESS" or self._excluded(path):
            return
        f = self.files.get(path)
        if op == "CreateFile":
            res = _field(detail, "OpenResult") or ""
            if res in ("Created", "Overwritten", "Superseded"):
                f = f or self.files.setdefault(path, FileInfo(first=time))
                if not f.created or f.deleted:
                    self._tl(time, key, "file %s" % res.lower(), path)
                f.created = f.created or res
                f.deleted = False
                f.procs.add(lbl)
            elif "Delete On Close" in (_field(detail, "Options") or ""):
                f = f or self.files.setdefault(path, FileInfo(first=time))
                f.deleted = True
                f.times_deleted += 1
                f.procs.add(lbl)
        elif op == "WriteFile":
            f = f or self.files.setdefault(path, FileInfo(first=time))
            f.written += _int(_field(detail, "Length") or "0")
            f.procs.add(lbl)
        elif op == "ReadFile":
            f = f or self.files.setdefault(path, FileInfo(first=time))
            f.read += _int(_field(detail, "Length") or "0")
            f.procs.add(lbl)
        elif op.startswith("SetDispositionInformation") and ("FILE_DISPOSITION_DELETE" in detail or "Delete: True" in detail):
            f = f or self.files.setdefault(path, FileInfo(first=time))
            if not f.deleted:
                self._tl(time, key, "file deleted", path)
                f.times_deleted += 1
            f.deleted = True
            f.procs.add(lbl)
        elif op == "SetRenameInformationFile":
            f = f or self.files.setdefault(path, FileInfo(first=time))
            f.renamed_to = _field(detail, "FileName") or ""
            f.procs.add(lbl)
            self._tl(time, key, "file renamed", "%s -> %s" % (path, f.renamed_to))

    # -------------------------------------------------------------- output
    def possible_kills(self) -> List[Tuple[str, str, str, str, str]]:
        out = []
        for time, name, pid, status in self.other_exits:
            s = tod_seconds(time)
            why = ""
            if s is not None:
                for rs, lbl, f in self.rm_registrations:
                    if 0 <= s - rs <= self.kill_window:
                        why = "exited %.3fs after %s registered %s with Restart Manager" % (s - rs, lbl, f)
                        break
            out.append((short_time(time), "%s (%s)" % (name, pid), status, why))
        return out

    def tree_text(self) -> str:
        lines = []

        def walk(k, depth):
            p = self.procs[k]
            ex = " exit %s at %s" % (p.exit_status, short_time(p.exit)) if p.exit else " (still running at end of capture)"
            lines.append("%s%s (PID %s)  start %s%s" % ("    " * depth + ("└─ " if depth else ""), p.name, p.pid,
                                                        short_time(p.start), ex))
            if p.cmdline:
                lines.append("%s    cmd: %s" % ("    " * depth, p.cmdline))
            for c in p.children:
                walk(c, depth + 1)

        for k, p in self.procs.items():
            if p.parent is None or p.parent not in self.procs:
                walk(k, 0)
        return "\n".join(lines) if lines else "(no tracked processes found)"

    def report(self, title: str = "ProcMon behaviour report", limit: int = 300,
               timeline_limit: int = 400, include_reads: bool = True, source: str = "") -> Report:
        r = Report(title)
        created = [(p, f) for p, f in self.files.items() if f.created]
        deleted = [(p, f) for p, f in self.files.items() if f.deleted]
        temp = [(p, f) for p, f in created if f.deleted]
        r.summary = [
            "source: %s" % (source or "-"),
            "capture window: %s - %s (%d events, %d from tracked processes)"
            % (short_time(self.first_time), short_time(self.last_time), self.rows, self.tracked_rows),
            "tracked processes: %d (seeds: %s)" % (len(self.procs), ", ".join(sorted(self.seed_names | self.seed_pids)) or "-"),
            "files created/overwritten: %d, deleted: %d (of which temporary: %d)" % (len(created), len(deleted), len(temp)),
            "registry values set: %d, keys created: %d, deletions: %d" % (len(self.reg_set), len(self.reg_created), len(self.reg_deleted)),
            "network endpoints: %d (%d connections)" % (len(self.net), sum(n.connects for n in self.net.values())),
        ]
        r.add(Section("Process tree", [], preformatted=self.tree_text(),
                      note="Children are followed through 'Process Create' events. Times are local (24 h)."))
        r.add(Section("Files created or overwritten", ["first seen", "path", "how", "bytes written", "state at end", "by"],
                      [(short_time(f.first), p, f.created, f.written,
                        "deleted" if f.deleted else ("present (replaced %dx)" % f.times_deleted if f.times_deleted else "present"),
                        ", ".join(sorted(f.procs)))
                       for p, f in created]), limit)
        r.add(Section("Temporary files (created and deleted by tracked processes)", ["first seen", "path", "bytes written", "bytes read"],
                      [(short_time(f.first), p, f.written, f.read) for p, f in temp]), limit)
        r.add(Section("Files deleted (and not re-created)", ["first seen", "path", "by"],
                      [(short_time(f.first), p, ", ".join(sorted(f.procs))) for p, f in deleted]), limit)
        ren = [(short_time(f.first), p, f.renamed_to) for p, f in self.files.items() if f.renamed_to]
        r.add(Section("Files renamed", ["time", "from", "to"], ren), limit)
        writes = [(p, f) for p, f in self.files.items() if f.written and not f.created]
        r.add(Section("Existing files written to", ["first seen", "path", "bytes written", "by"],
                      [(short_time(f.first), p, f.written, ", ".join(sorted(f.procs))) for p, f in writes]), limit)
        if include_reads:
            reads = [(p, f) for p, f in self.files.items() if f.read and not NOISE_READ.search(p)]
            reads.sort(key=lambda t: -t[1].read)
            r.add(Section("Files read (outside Windows/system folders, largest first)", ["path", "bytes read", "by"],
                          [(p, f.read, ", ".join(sorted(f.procs))) for p, f in reads],
                          note="What the tracked processes read can show what they were collecting."), limit)
        r.add(Section("Registry values set", ["time", "process", "value", "type", "data"],
                      [(short_time(t), pr, k, ty, d) for t, pr, k, ty, d in self.reg_set]), limit)
        r.add(Section("Registry keys created", ["time", "process", "key"],
                      [(short_time(t), pr, k) for t, pr, k in self.reg_created]), limit)
        r.add(Section("Registry deletions", ["time", "process", "operation", "path"],
                      [(short_time(t), pr, o, k) for t, pr, o, k in self.reg_deleted]), limit)
        r.add(Section("Third-party software keys probed", ["first seen", "software", "result", "lookups", "example key", "by"],
                      [(short_time(v[0]), k, "found" if v[3] == "SUCCESS" else v[3], v[4], v[2], v[1])
                       for k, v in self.software_probes.items()],
                      note="Keys under SOFTWARE that are not Microsoft's. Stealers check these to find apps worth robbing."), limit)
        r.add(Section("Network endpoints", ["first seen", "endpoint", "connections", "bytes sent", "bytes received", "by"],
                      [(short_time(n.first), ep, n.connects, n.sent, n.received, ", ".join(sorted(n.procs)))
                       for ep, n in self.net.items()],
                      note="ProcMon shows names from reverse DNS; in a lab with fake DNS these can be misleading."), limit)
        nonsys = [(short_time(t), p, ", ".join(sorted(pr))) for p, (t, pr) in self.dlls.items()
                  if not p.lower().startswith(SYSTEM_DIRS)]
        r.add(Section("Images loaded from outside System32/SysWOW64", ["first seen", "path", "by"], nonsys), limit)
        sysd = sorted({ntpath.basename(p).lower() for p in self.dlls if p.lower().startswith(SYSTEM_DIRS)})
        r.add(Section("System DLLs loaded", [], preformatted=", ".join(sysd) or "(none)",
                      note="Hints at capabilities, e.g. rstrtmgr (Restart Manager), wininet (HTTP), crypt32 (DPAPI), gdiplus (screenshots)."))
        kills = self.possible_kills()
        flagged = [k for k in kills if k[3]]
        r.add(Section("Other processes that exited while tracked processes were active",
                      ["time", "process", "exit status", "possible reason"], flagged + [k for k in kills if not k[3]],
                      note="Not every exit here was caused by the sample. Rows with a reason are strong candidates."), limit)
        tl = sorted(self.timeline)
        r.add(Section("Timeline of key events", ["time", "process", "event", "detail"],
                      [(short_time(t), pr, w, d) for _, t, pr, w, d in tl]), timeline_limit)
        return r


def analyze(path: str, seeds_names=(), seed_pids=(), **kw) -> ProcmonAnalyzer:
    a = ProcmonAnalyzer(seeds_names, seed_pids, **kw)
    return a.feed_csv(path)
