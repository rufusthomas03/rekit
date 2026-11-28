"""Check what an attacker can actually read from stolen Chromium browser files.

Given a stolen ``Login Data`` / ``Cookies`` database and a stolen key file, decrypt the
``v10`` / ``v20`` values with AES-256-GCM. Requires the ``cryptography`` package.

Key files are accepted in the formats seen in the analysed stealer's uploads:
  * Base64 of the raw 32-byte key                    (``keys/<browser>/v10.txt``)
  * Base64 of the key written as 64 hex characters   (``keys/<browser>/v20.txt``)
  * the 64 hex characters directly, or the raw 32 bytes

Passwords are masked unless ``reveal=True``. Use only on data from your own lab.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import shutil
import sqlite3
import string
import tempfile
from dataclasses import dataclass
from typing import List, Optional


class CredsError(ValueError):
    pass


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise CredsError("this command needs the 'cryptography' package: pip install cryptography") from None
    return AESGCM


def load_key(path_or_bytes) -> bytes:
    """Return a 32-byte AES key from any of the supported key-file formats."""
    raw = path_or_bytes
    if isinstance(path_or_bytes, str):
        with open(path_or_bytes, "rb") as fh:
            raw = fh.read()
    raw = bytes(raw)
    if len(raw) == 32 and not _is_hex(raw.strip()):
        return raw
    text = raw.strip()
    if _is_hex(text) and len(text) == 64:
        return binascii.unhexlify(text)
    try:
        dec = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    except binascii.Error:
        raise CredsError("key file is not Base64, hex or a raw 32-byte key") from None
    if len(dec) == 32:
        return dec
    if len(dec) == 64 and _is_hex(dec):
        return binascii.unhexlify(dec)
    raise CredsError("decoded key is %d bytes; expected 32 (or 64 hex characters)" % len(dec))


def _is_hex(b: bytes) -> bool:
    return bool(b) and all(chr(c) in string.hexdigits for c in b)


def decrypt_value(blob: bytes, key: bytes) -> bytes:
    """Decrypt a Chromium ``v10``/``v11``/``v20`` value (prefix + 12-byte nonce + ct + 16-byte tag)."""
    blob = bytes(blob or b"")
    if blob[:3] not in (b"v10", b"v11", b"v20"):
        raise CredsError("unsupported value prefix %r (older DPAPI-only values need Windows)" % blob[:3])
    if len(blob) < 3 + 12 + 16:
        raise CredsError("value too short")
    try:
        return _aesgcm()(key).decrypt(blob[3:15], blob[15:], None)
    except CredsError:
        raise
    except Exception:
        raise CredsError("authentication failed: wrong key for this %s value" % blob[:3].decode()) from None


@dataclass
class Credential:
    source: str
    url: str
    username: str
    version: str
    password: Optional[str]
    error: Optional[str] = None

    def shown(self, reveal: bool) -> str:
        if self.error:
            return "<%s>" % self.error
        if reveal or self.password is None:
            return self.password or ""
        p = self.password
        return p[:1] + "*" * max(len(p) - 2, 1) + p[-1:] if len(p) > 2 else "*" * len(p)


def _copy_db(path: str) -> str:
    """Work on a temporary copy so the evidence file is never modified."""
    tmp = tempfile.mkdtemp(prefix="rekit_db_")
    dst = os.path.join(tmp, "db")
    shutil.copy2(path, dst)
    return dst


def read_logins(db_path: str, key: Optional[bytes]) -> List[Credential]:
    tmp = _copy_db(db_path)
    try:
        con = sqlite3.connect(tmp)
        try:
            rows = con.execute("SELECT origin_url, username_value, password_value FROM logins").fetchall()
        except sqlite3.DatabaseError as e:
            raise CredsError("%s: not a Chromium 'Login Data' database (%s)" % (db_path, e)) from None
        finally:
            con.close()
    finally:
        shutil.rmtree(os.path.dirname(tmp), ignore_errors=True)
    out = []
    for url, user, pw in rows:
        pw = bytes(pw or b"")
        ver = pw[:3].decode("latin1") if pw[:1] == b"v" else "?"
        if key is None:
            out.append(Credential(db_path, url, user, ver, None, "no key"))
            continue
        try:
            out.append(Credential(db_path, url, user, ver, decrypt_value(pw, key).decode("utf-8", "replace")))
        except CredsError as e:
            out.append(Credential(db_path, url, user, ver, None, str(e)))
    return out


@dataclass
class Cookie:
    host: str
    name: str
    version: str
    value: Optional[str]
    error: Optional[str] = None


def read_cookies(db_path: str, key: Optional[bytes]) -> List[Cookie]:
    """Cookie values. For v20 cookies Chromium prepends SHA-256(host_key) to the plaintext; it is removed."""
    tmp = _copy_db(db_path)
    try:
        con = sqlite3.connect(tmp)
        try:
            rows = con.execute("SELECT host_key, name, encrypted_value, value FROM cookies").fetchall()
        except sqlite3.DatabaseError as e:
            raise CredsError("%s: not a Chromium 'Cookies' database (%s)" % (db_path, e)) from None
        finally:
            con.close()
    finally:
        shutil.rmtree(os.path.dirname(tmp), ignore_errors=True)
    out = []
    for host, name, enc, plain in rows:
        enc = bytes(enc or b"")
        if not enc:
            out.append(Cookie(host, name, "plain", plain))
            continue
        ver = enc[:3].decode("latin1")
        if key is None:
            out.append(Cookie(host, name, ver, None, "no key"))
            continue
        try:
            v = decrypt_value(enc, key)
            if len(v) >= 32 and v[:32] == hashlib.sha256(host.encode()).digest():
                v = v[32:]
            out.append(Cookie(host, name, ver, v.decode("utf-8", "replace")))
        except CredsError as e:
            out.append(Cookie(host, name, ver, None, str(e)))
    return out
