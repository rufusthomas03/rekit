"""Small, dependency-free implementations of the ciphers seen in the analysed chain.

* RC4         - payload string encryption and C2 traffic encryption
* ChaCha20    - RFC 7539 variant (32-bit counter, 96-bit nonce) used by the Python
                loader and the reflective PE loader
* Base64      - lenient decoding (missing padding is common in malware)

The pure-Python ChaCha20 is slow but exact; :func:`chacha20_keystream` uses the C
implementation from the ``cryptography`` package when it is installed.
"""
from __future__ import annotations

import base64
import binascii
import struct

__all__ = [
    "rc4", "chacha20_block", "chacha20_xor", "chacha20_keystream", "HAVE_FAST_CHACHA",
    "b64decode_lenient", "printable_ratio",
]


# --------------------------------------------------------------------------- RC4
def rc4(key: bytes, data: bytes) -> bytes:
    """RC4 encrypt/decrypt (the same operation)."""
    if not key:
        raise ValueError("RC4 key must not be empty")
    s = list(range(256))
    j = 0
    for i in range(256):                       # key-scheduling algorithm
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):               # pseudo-random generation + XOR
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


# ---------------------------------------------------------------------- ChaCha20
_M = 0xFFFFFFFF
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)   # "expand 32-byte k"


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & _M; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _M; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    """One 64-byte ChaCha20 keystream block (RFC 7539 layout)."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and a 12-byte nonce")
    init = list(_SIGMA) + list(struct.unpack("<8I", key)) + [counter & _M] + list(struct.unpack("<3I", nonce))
    s = init[:]
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)
    return struct.pack("<16I", *[(s[i] + init[i]) & _M for i in range(16)])


def _py_keystream(key: bytes, nonce: bytes, n: int, counter: int = 0) -> bytes:
    out = bytearray()
    blk = counter
    while len(out) < n:
        out += chacha20_block(key, nonce, blk)
        blk += 1
    return bytes(out[:n])


try:  # optional fast path
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    def _fast_keystream(key: bytes, nonce: bytes, n: int, counter: int = 0) -> bytes:
        # cryptography's 16-byte "nonce" = 4-byte little-endian counter + 12-byte nonce
        enc = Cipher(algorithms.ChaCha20(key, struct.pack("<I", counter & _M) + nonce), mode=None).encryptor()
        return enc.update(b"\x00" * n)

    HAVE_FAST_CHACHA = True
except Exception:  # pragma: no cover - depends on the environment
    _fast_keystream = None
    HAVE_FAST_CHACHA = False


def chacha20_keystream(key: bytes, nonce: bytes, n: int, counter: int = 0) -> bytes:
    """``n`` keystream bytes starting at block ``counter`` (fast path when available)."""
    if _fast_keystream is not None:
        return _fast_keystream(key, nonce, n, counter)
    return _py_keystream(key, nonce, n, counter)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """Encrypt/decrypt ``data`` with ChaCha20."""
    ks = chacha20_keystream(key, nonce, len(data), counter)
    return bytes(a ^ b for a, b in zip(data, ks, strict=True))


# ------------------------------------------------------------------------ helpers
def b64decode_lenient(s) -> bytes:
    """Base64-decode ``s`` (str or bytes), tolerating whitespace and missing padding.

    Raises ``ValueError`` if the text contains characters outside the Base64 alphabet.
    """
    if isinstance(s, str):
        s = s.encode("ascii", "strict")
    s = b"".join(s.split())
    body = s.rstrip(b"=")
    try:
        return base64.b64decode(body + b"=" * (-len(body) % 4), validate=True)
    except binascii.Error as e:
        raise ValueError(str(e)) from None


def printable_ratio(data: bytes) -> float:
    """Share of bytes that are printable ASCII or common whitespace."""
    if not data:
        return 0.0
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in data) / len(data)
