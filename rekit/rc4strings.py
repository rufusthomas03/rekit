"""Find and decrypt ``Base64(RC4(key, text))`` strings stored in a PE file.

Works on the file only. With no key, every printable string in the file is tried
as a key and scored by how many sample ciphertexts decrypt to readable text
(a key is never scored against itself).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence, Tuple

from .crypto import b64decode_lenient, printable_ratio, rc4
from .pe import PE

B64_RE = re.compile(r"^[A-Za-z0-9+/]{2,}={0,2}$")


@dataclass
class FoundString:
    va: int
    text: str
    section: str


@dataclass
class Decrypted:
    va: int
    encrypted: str
    plain: bytes
    readable: bool

    @property
    def text(self) -> str:
        return self.plain.decode("latin1") if self.readable else "<not text: %s>" % self.plain[:16].hex()


def ascii_strings(pe: PE, min_len: int = 2, sections: Optional[Sequence[str]] = None) -> Iterator[FoundString]:
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    for s in pe.sections:
        if sections and s.name not in sections:
            continue
        raw = pe.data[s.raw_offset:s.raw_offset + s.raw_size]
        for m in pat.finditer(raw):
            yield FoundString(pe.image_base + s.virtual_address + m.start(), m.group().decode("ascii"), s.name)


def looks_encrypted(s: str) -> bool:
    """Heuristic for Base64 of random bytes (rejects words, hex IDs and format patterns)."""
    if not B64_RE.match(s) or len(s) % 4:
        return False
    body = s.rstrip("=")
    mixed = any(c.isupper() for c in s) and any(c.islower() for c in s)
    return (any(c.isdigit() or c in "+/=" for c in s)
            and (mixed or s.endswith("="))
            and not all(c in "0123456789abcdefABCDEF" for c in body)
            and len(set(body)) > min(len(body) * 0.5, 16))


def candidates(pe: PE, sections=(".rdata",), include_all: bool = False) -> List[Tuple[int, str, bytes]]:
    out = []
    for fs in ascii_strings(pe, 4, sections):
        if not B64_RE.match(fs.text):
            continue
        if not include_all and not looks_encrypted(fs.text):
            continue
        try:
            raw = b64decode_lenient(fs.text)
        except ValueError:
            continue
        if len(raw) >= 2:
            out.append((fs.va, fs.text, raw))
    return out


def rank_keys(pe: PE, encrypted: List[Tuple[int, str, bytes]], sample: int = 40,
              min_len: int = 4, max_len: int = 64, threshold: float = 0.9) -> List[Tuple[float, int, str]]:
    test = [(s, raw) for _, s, raw in encrypted[:sample]]
    scores = []
    seen = set()
    for fs in ascii_strings(pe, min_len):
        if not (min_len <= len(fs.text) <= max_len) or fs.text in seen:
            continue
        seen.add(fs.text)
        k = fs.text.encode()
        pool = [raw for es, raw in test if es != fs.text]
        if not pool:
            continue
        sc = sum(printable_ratio(rc4(k, r)) >= threshold for r in pool) / len(pool)
        scores.append((sc, fs.va, fs.text))
    scores.sort(key=lambda t: (-t[0], t[1]))
    return scores


def decrypt_all(encrypted: List[Tuple[int, str, bytes]], key: bytes, min_printable: float = 0.9) -> List[Decrypted]:
    out = []
    for va, s, raw in encrypted:
        p = rc4(key, raw)
        out.append(Decrypted(va, s, p, printable_ratio(p) >= min_printable))
    return out
