"""Recover a ChaCha20 key whose first part is a short decimal number.

The Python loader in the analysed chain builds its key as
``8 ASCII digits + 24 fixed bytes`` and checks the guess by comparing the first
bytes of the decrypted blob with a known header (the Python ``marshal`` header).
It counts the digits *down* from 99999999, which makes a cold start take hours.

This module does the same search offline, much faster:
  * the known plaintext turns the check into a keystream comparison,
  * the C ChaCha20 from ``cryptography`` is used when installed,
  * the range is split across all CPU cores.

Every hit is re-verified with the pure-Python ChaCha20 before it is reported.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from multiprocessing import Pool
from typing import Callable, Iterable, List, Optional, Tuple

from ..crypto import HAVE_FAST_CHACHA, chacha20_block, chacha20_keystream, chacha20_xor

_G: dict = {}


@dataclass
class KeySpec:
    fixed: bytes           # the constant part of the key
    nonce: bytes           # 12 bytes
    known: bytes           # known plaintext at the start of the blob
    digits: int = 8        # width of the numeric part
    digits_first: bool = True
    counter: int = 0

    def key_for(self, n: int) -> bytes:
        d = b"%0*d" % (self.digits, n)
        return d + self.fixed if self.digits_first else self.fixed + d

    def validate(self):
        if len(self.nonce) != 12:
            raise ValueError("nonce must be 12 bytes, got %d" % len(self.nonce))
        if self.digits + len(self.fixed) != 32:
            raise ValueError("digits (%d) + fixed part (%d) must be 32 bytes" % (self.digits, len(self.fixed)))
        if not self.known:
            raise ValueError("known plaintext is empty")


def _init(spec: KeySpec, target: bytes):
    _G["spec"], _G["target"] = spec, target


def _search(rng: Tuple[int, int]) -> Optional[int]:
    hi, lo = rng
    spec, target = _G["spec"], _G["target"]
    n = len(target)
    step = -1 if hi >= lo else 1
    for v in range(hi, lo + step, step):
        if chacha20_keystream(spec.key_for(v), spec.nonce, n, spec.counter) == target:
            return v
    return None


def make_ranges(start: int, stop: int, chunk: int) -> List[Tuple[int, int]]:
    """Split [start..stop] (inclusive, either direction) into chunks, preserving order."""
    out = []
    if start >= stop:
        hi = start
        while hi >= stop:
            out.append((hi, max(hi - chunk + 1, stop)))
            hi -= chunk
    else:
        lo = start
        while lo <= stop:
            out.append((lo, min(lo + chunk - 1, stop)))
            lo += chunk
    return out


def search(blob: bytes, spec: KeySpec, start: Optional[int] = None, stop: int = 0,
           workers: Optional[int] = None, chunk: int = 250_000,
           progress: Optional[Callable[[int, float], None]] = None) -> Optional[int]:
    """Return the numeric part of the key, or None. ``start`` defaults to 10**digits - 1."""
    spec.validate()
    if start is None:
        start = 10 ** spec.digits - 1
    n = min(len(spec.known), len(blob))
    target = bytes(a ^ b for a, b in zip(blob[:n], spec.known[:n], strict=True))
    ranges = make_ranges(start, stop, chunk)
    workers = workers or os.cpu_count() or 1
    t0 = time.time()
    found = None
    if workers == 1:
        _init(spec, target)
        it: Iterable = map(_search, ranges)
        for i, r in enumerate(it):
            if r is not None:
                found = r
                break
            if progress:
                progress(abs(start - ranges[i][1]) + 1, time.time() - t0)
    else:
        with Pool(workers, initializer=_init, initargs=(spec, target)) as pool:
            for i, r in enumerate(pool.imap(_search, ranges)):
                if r is not None:
                    found = r
                    pool.terminate()
                    break
                if progress:
                    progress(abs(start - ranges[i][1]) + 1, time.time() - t0)
    if found is not None and not verify(blob, spec, found):
        raise RuntimeError("candidate %d failed verification with the reference ChaCha20" % found)
    return found


def verify(blob: bytes, spec: KeySpec, value: int) -> bool:
    """Check a candidate with the slow reference implementation (independent of the fast path)."""
    key = spec.key_for(value)
    n = min(len(spec.known), len(blob), 64)
    ks = chacha20_block(key, spec.nonce, spec.counter)[:n]
    return bytes(a ^ b for a, b in zip(blob[:n], ks, strict=True)) == spec.known[:n]


def decrypt(blob: bytes, spec: KeySpec, value: int) -> bytes:
    return chacha20_xor(spec.key_for(value), spec.nonce, blob, spec.counter)


__all__ = ["KeySpec", "search", "verify", "decrypt", "make_ranges", "HAVE_FAST_CHACHA"]
