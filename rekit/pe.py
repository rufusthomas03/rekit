"""Minimal, dependency-free PE parser.

Enough to: list sections, convert between RVA / VA / file offset, list imports,
read bytes at a virtual address (e.g. to carve an embedded shellcode blob),
rename an import in a copy of the file, and print a short triage report.

It never maps or runs the file. Malformed input raises :class:`PEError`.
"""
from __future__ import annotations

import datetime
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C4: "ARMv7"}


class PEError(ValueError):
    """The data is not a PE file we can parse."""


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def span(self) -> int:
        return max(self.virtual_size, self.raw_size)

    @property
    def flags(self) -> str:
        c = self.characteristics
        return ("R" if c & 0x40000000 else "-") + ("W" if c & 0x80000000 else "-") + ("X" if c & 0x20000000 else "-")


@dataclass
class Import:
    dll: str
    name: Optional[str]          # None when imported by ordinal
    ordinal: Optional[int]
    hint: int = 0
    name_offset: Optional[int] = None   # file offset of the name string (for patching)


@dataclass
class PE:
    data: bytes
    is64: bool = False
    machine: int = 0
    timestamp: int = 0
    characteristics: int = 0
    image_base: int = 0
    entry_rva: int = 0
    subsystem: int = 0
    sections: List[Section] = field(default_factory=list)
    data_dirs: List[Tuple[int, int]] = field(default_factory=list)

    # ------------------------------------------------------------------ parsing
    @classmethod
    def parse(cls, data: bytes) -> "PE":
        try:
            return cls._parse(bytes(data))
        except struct.error as e:
            raise PEError("truncated PE: %s" % e) from None

    @classmethod
    def _parse(cls, d: bytes) -> "PE":
        if d[:2] != b"MZ":
            raise PEError("no MZ header")
        e = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e:e + 4] != b"PE\0\0":
            raise PEError("no PE signature at 0x%x" % e)
        machine, nsec, ts = struct.unpack_from("<HHI", d, e + 4)
        optsz, chars = struct.unpack_from("<HH", d, e + 20)
        opt = e + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic not in (0x10B, 0x20B):
            raise PEError("unknown optional-header magic 0x%x" % magic)
        is64 = magic == 0x20B
        entry = struct.unpack_from("<I", d, opt + 16)[0]
        base = struct.unpack_from("<Q", d, opt + 24)[0] if is64 else struct.unpack_from("<I", d, opt + 28)[0]
        subsystem = struct.unpack_from("<H", d, opt + 68)[0]
        ndirs_off = opt + (108 if is64 else 92)
        ndirs = min(struct.unpack_from("<I", d, ndirs_off)[0], 16)
        dd = ndirs_off + 4
        dirs = [struct.unpack_from("<II", d, dd + 8 * i) for i in range(ndirs)]
        secs = []
        st = opt + optsz
        for i in range(nsec):
            o = st + 40 * i
            name = d[o:o + 8].rstrip(b"\0").decode("latin1")
            vs, va, rs, rp = struct.unpack_from("<IIII", d, o + 8)
            ch = struct.unpack_from("<I", d, o + 36)[0]
            secs.append(Section(name, va, vs, rp, rs, ch))
        return cls(d, is64, machine, ts, chars, base, entry, subsystem, secs, dirs)

    # ---------------------------------------------------------------- addresses
    def section_for_rva(self, rva: int) -> Optional[Section]:
        for s in self.sections:
            if s.virtual_address <= rva < s.virtual_address + s.span:
                return s
        return None

    def rva_to_offset(self, rva: int) -> int:
        s = self.section_for_rva(rva)
        if s is None:
            if rva < (self.sections[0].raw_offset if self.sections else len(self.data)):
                return rva                       # inside the headers
            raise PEError("RVA 0x%x is not inside any section" % rva)
        off = rva - s.virtual_address
        if off >= s.raw_size:
            raise PEError("RVA 0x%x is in uninitialised data of %s" % (rva, s.name))
        return s.raw_offset + off

    def va_to_offset(self, va: int) -> int:
        return self.rva_to_offset(va - self.image_base)

    def offset_to_va(self, off: int) -> Optional[int]:
        for s in self.sections:
            if s.raw_offset <= off < s.raw_offset + s.raw_size:
                return self.image_base + s.virtual_address + off - s.raw_offset
        return None

    def read_va(self, va: int, size: int) -> bytes:
        """Bytes at a virtual address (as shown by Ghidra/IDA when the default base is used)."""
        off = self.va_to_offset(va)
        s = self.section_for_rva(va - self.image_base)
        avail = s.raw_offset + s.raw_size - off if s else size
        if size > avail:
            raise PEError("only %d of %d bytes are backed by the file at VA 0x%x" % (avail, size, va))
        return self.data[off:off + size]

    def _cstr(self, off: int) -> str:
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode("latin1")

    # ------------------------------------------------------------------ imports
    def directory(self, idx: int) -> Tuple[int, int]:
        return self.data_dirs[idx] if idx < len(self.data_dirs) else (0, 0)

    def imports(self) -> Iterator[Import]:
        rva, size = self.directory(1)
        if not rva or not size:
            return
        tsize, flag = (8, 1 << 63) if self.is64 else (4, 1 << 31)
        fmt = "<Q" if self.is64 else "<I"
        desc = self.rva_to_offset(rva)
        for _ in range(4096):                          # sanity bound
            ilt, _ts, _fw, name_rva, iat = struct.unpack_from("<IIIII", self.data, desc)
            if name_rva == 0:
                break
            dll = self._cstr(self.rva_to_offset(name_rva))
            t = self.rva_to_offset(ilt or iat)
            for _ in range(65536):
                v = struct.unpack_from(fmt, self.data, t)[0]
                if v == 0:
                    break
                if v & flag:
                    yield Import(dll, None, v & 0xFFFF)
                else:
                    n = self.rva_to_offset(v & 0x7FFFFFFF)
                    hint = struct.unpack_from("<H", self.data, n)[0]
                    yield Import(dll, self._cstr(n + 2), None, hint, n + 2)
                t += tsize
            desc += 20

    def import_dlls(self) -> List[str]:
        seen: Dict[str, None] = {}
        for imp in self.imports():
            seen.setdefault(imp.dll, None)
        return list(seen)

    @property
    def is_dotnet(self) -> bool:
        return bool(self.directory(14)[1])

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    # ------------------------------------------------------------------- report
    def report(self) -> str:
        ts = datetime.datetime.fromtimestamp(self.timestamp, datetime.timezone.utc)
        lines = [
            "machine     : %s (0x%x), %s" % (MACHINES.get(self.machine, "?"), self.machine,
                                              "PE32+" if self.is64 else "PE32"),
            "type        : %s, subsystem %d" % ("DLL" if self.is_dll else "EXE", self.subsystem),
            "timestamp   : %s UTC (can be faked)" % ts.strftime("%Y-%m-%d %H:%M"),
            "image base  : 0x%x   entry RVA: 0x%x" % (self.image_base, self.entry_rva),
            ".NET (CLR)  : %s" % ("yes - managed assembly" if self.is_dotnet else "no - native code"),
            "sections    :",
        ]
        for s in self.sections:
            lines.append("    %-8s VA 0x%08x  vsize 0x%06x  raw 0x%06x  %s"
                         % (s.name, s.virtual_address, s.virtual_size, s.raw_size, s.flags))
        try:
            by_dll: Dict[str, List[str]] = {}
            for imp in self.imports():
                by_dll.setdefault(imp.dll, []).append(imp.name or "#%d" % (imp.ordinal or 0))
            lines.append("imports     : %d functions from %d DLLs" % (sum(map(len, by_dll.values())), len(by_dll)))
            for dll, names in by_dll.items():
                lines.append("    %-20s %d" % (dll, len(names)))
        except PEError as e:
            lines.append("imports     : unreadable (%s)" % e)
        return "\n".join(lines)


def rename_import(data: bytes, old: str, new: str) -> Tuple[bytes, List[str]]:
    """Return a copy of ``data`` where imported function ``old`` is renamed to ``new``.

    The new name must not be longer than the old one (the string is patched in place
    and padded with NUL bytes). The hint is set to 0 so the loader looks the name up.
    """
    if len(new) > len(old):
        raise PEError("the new name must not be longer than the old one")
    pe = PE.parse(data)
    out = bytearray(data)
    hits = []
    for imp in pe.imports():
        if imp.name == old and imp.name_offset is not None:
            n = imp.name_offset
            out[n:n + len(old)] = new.encode() + b"\0" * (len(old) - len(new))
            struct.pack_into("<H", out, n - 2, 0)
            hits.append("%s!%s @ file offset 0x%x" % (imp.dll, old, n))
    return bytes(out), hits
