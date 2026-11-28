"""Inspect marshalled Python code objects without executing them.

``marshal.loads`` only rebuilds a code object; nothing runs unless it is passed to
``exec``/``eval``, which this module never does. Marshal formats differ between
Python versions, so load a blob with the version that produced it (3.11 for the
analysed sample); :func:`load_code` reports a clear error otherwise.

Also contains the stage-4 helper: find the 32-byte key and 12-byte nonce constants
of a reflective loader and decrypt its encrypted payload file.
"""
from __future__ import annotations

import dis
import io
import marshal
import os
import sys
import types
from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple

from ..crypto import chacha20_xor



class CodeLoadError(ValueError):
    pass


def load_code(data: bytes, skip_pyc_header: bool = True) -> types.CodeType:
    """Load a code object from raw marshal data or a .pyc file (header skipped)."""
    candidates = [data]
    if skip_pyc_header and len(data) > 16:
        candidates.append(data[16:])
    last = None
    for blob in candidates:
        try:
            obj = marshal.loads(blob)
        except Exception as e:          # ValueError, EOFError, TypeError on version mismatch
            last = e
            continue
        if isinstance(obj, types.CodeType):
            return obj
        last = TypeError("marshal data is a %s, not a code object" % type(obj).__name__)
    raise CodeLoadError("could not load a code object with Python %s (%s). Marshal data must be read "
                        "with the Python version that created it." % (sys.version.split()[0], last))


def walk(code: types.CodeType, path: str = "") -> Iterator[Tuple[str, types.CodeType]]:
    name = "%s.%s" % (path, code.co_name) if path else code.co_name
    yield name, code
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            yield from walk(c, name)


def summarize(code: types.CodeType, outdir: str = "", blob_min: int = 64) -> Tuple[str, List[Tuple[str, int]]]:
    """Readable summary of every code object; bytes constants >= blob_min saved to outdir."""
    lines, blobs = [], []
    for name, co in walk(code):
        lines.append("\n=== %s  (line %d, args=%d) ===" % (name, co.co_firstlineno, co.co_argcount))
        lines.append("  names   : %s" % list(co.co_names))
        lines.append("  locals  : %s" % list(co.co_varnames))
        for i, c in enumerate(co.co_consts):
            if isinstance(c, types.CodeType):
                lines.append("  const[%d]: <function %s>" % (i, c.co_name))
            elif isinstance(c, (bytes, bytearray)) and len(c) >= blob_min and outdir:
                safe = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in co.co_name)
                fn = os.path.join(outdir, "const_%s_%d.bin" % (safe, i))
                with open(fn, "wb") as fh:
                    fh.write(c)
                blobs.append((fn, len(c)))
                lines.append("  const[%d]: <%d bytes -> %s> starts %s" % (i, len(c), os.path.basename(fn), bytes(c[:16]).hex()))
            else:
                r = repr(c)
                lines.append("  const[%d]: %s%s" % (i, r[:300], "...(%d chars)" % len(r) if len(r) > 300 else ""))
    return "\n".join(lines) + "\n", blobs


def disassemble(code: types.CodeType) -> str:
    buf = io.StringIO()
    dis.dis(code, file=buf, depth=None)
    return buf.getvalue()


@dataclass
class KeyCandidate:
    function: str
    key: bytes
    nonce: bytes


def find_key_nonce(code: types.CodeType) -> List[KeyCandidate]:
    """Every function holding both a 32-byte and a 12-byte bytes constant."""
    out = []
    for name, co in walk(code):
        b = [c for c in co.co_consts if isinstance(c, bytes)]
        keys = [c for c in b if len(c) == 32]
        nonces = [c for c in b if len(c) == 12]
        for k in keys:
            for n in nonces:
                out.append(KeyCandidate(name, k, n))
    return out


def decrypt_payload(enc: bytes, candidates: List[KeyCandidate], counters=(0, 1),
                    magic: bytes = b"MZ") -> Optional[Tuple[KeyCandidate, int, bytes]]:
    """Try every (key, nonce, counter); return the first whose output starts with ``magic``."""
    for cand in candidates:
        for ctr in counters:
            if chacha20_xor(cand.key, cand.nonce, enc[:64], ctr).startswith(magic):
                return cand, ctr, chacha20_xor(cand.key, cand.nonce, enc, ctr)
    return None
