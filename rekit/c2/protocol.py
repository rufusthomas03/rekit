"""The C2 wire format recovered from the payload, plus shared helpers.

Wire format (both directions)::

    HTTP body = Base64( RC4( key, UTF-8 JSON ) )

Requests are ``POST /`` with ``Content-Type: application/json`` and no User-Agent.
The client requires status 200 and decodes the reply the same way before parsing it
(``FUN_14000c6d4`` in the analysed build). Request types seen:

=============  ==========================================================  ==========================
type           fields                                                       reply the client accepts
=============  ==========================================================  ==========================
create         build, hwid                                                  configuration object
upload_file    access_token, filename (Base64), data (Base64),              {"opcode": "success"}
               part_index, total_parts
done           access_token                                                 {"opcode": "success"}
loader         access_token                                                 {"opcode": "success",
                                                                             "loader": [ ...tasks... ]}
set_load       access_token, loader_id                                      {"opcode": "success"}
=============  ==========================================================  ==========================

A configuration with ``"opcode": "blocked"`` makes the client exit (kill switch).
A missing field or a field of the wrong type in the configuration makes the client
call ``abort()`` (exit code 0xC0000409).
"""
from __future__ import annotations

import base64
import csv
import datetime
import hashlib
import json
import os
import re
import threading
from typing import Dict, Optional, Tuple

from ..crypto import b64decode_lenient, rc4

DEFAULT_KEY = b"ZH29EQfFE9gbsuqFZ2"

#: A configuration that makes the client run every collection module once and keep its files.
DEFAULT_CONFIG: Dict = {
    "opcode": "success",
    "access_token": "LAB-FAKE-TOKEN-0001",
    "self_delete": False,
    "take_screenshot": True,
    "loader": False,
    "steal_steam": True,
    "steal_outlook": True,
    "steal_foxmail": True,
    "steal_winscp": True,
    # type 1 = Chromium profile folder under %LOCALAPPDATA%, 2 = under %APPDATA%, 3 = Gecko.
    # "path" is appended to that folder. "soft_path" is passed unchanged to CreateProcessA
    # when use_v20 is true, so it must be an absolute path to the browser executable.
    "browsers": [
        {"name": "Chrome", "path": "\\Google\\Chrome\\User Data",
         "soft_path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
         "use_v20": False, "type": 1,
         "parse_cookies": True, "parse_logins": True, "parse_history": True, "parse_webdata": True},
        {"name": "Edge", "path": "\\Microsoft\\Edge\\User Data",
         "soft_path": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
         "use_v20": False, "type": 1,
         "parse_cookies": True, "parse_logins": True, "parse_history": True, "parse_webdata": True},
    ],
}

#: Fields the client insists on (name -> required JSON type) when opcode is "success".
REQUIRED_CONFIG_FIELDS = {
    "access_token": str, "self_delete": bool, "take_screenshot": bool, "loader": bool,
    "steal_steam": bool, "steal_outlook": bool, "steal_foxmail": bool, "steal_winscp": bool,
}
REQUIRED_BROWSER_FIELDS = {"name": str, "path": str, "soft_path": str}
NUMERIC_BROWSER_FIELDS = ("use_v20", "type", "parse_cookies", "parse_logins", "parse_history", "parse_webdata")


class Codec:
    """Encode/decode C2 message bodies for one RC4 key."""

    def __init__(self, key: bytes = DEFAULT_KEY):
        if isinstance(key, str):
            key = key.encode()
        self.key = key

    def encode(self, obj) -> bytes:
        raw = obj if isinstance(obj, (bytes, bytearray)) else json.dumps(obj).encode()
        return base64.b64encode(rc4(self.key, bytes(raw)))

    def decrypt(self, body) -> bytes:
        """Base64 + RC4 only. Raises ValueError if the body is not Base64."""
        return rc4(self.key, b64decode_lenient(body.strip() if isinstance(body, (bytes, str)) else body))

    def decode(self, body) -> Tuple[Optional[object], Optional[bytes]]:
        """Return ``(json_object_or_None, plaintext_or_None)``; never raises."""
        try:
            plain = self.decrypt(body)
        except (ValueError, UnicodeError):
            return None, None
        try:
            return json.loads(plain.decode("utf-8")), plain
        except (ValueError, UnicodeError):
            return None, plain


def validate_config(cfg) -> list:
    """Problems that would make the real client abort or exit. Empty list = looks valid."""
    errs = []
    if not isinstance(cfg, dict):
        return ["config must be a JSON object"]
    op = cfg.get("opcode")
    if not isinstance(op, str):
        return ["'opcode' must be a string"]
    if op == "blocked":
        return []                       # valid: the kill switch
    if op != "success":
        errs.append("opcode %r is neither 'success' nor 'blocked'" % op)
    for k, t in REQUIRED_CONFIG_FIELDS.items():
        if k not in cfg:
            errs.append("missing field %r" % k)
        elif type(cfg[k]) is not t:
            errs.append("field %r must be %s" % (k, t.__name__))
    for k in ("browsers", "plugins", "files"):
        if k in cfg and not isinstance(cfg[k], list):
            errs.append("field %r must be an array" % k)
    for i, b in enumerate(cfg.get("browsers") or []):
        if not isinstance(b, dict):
            errs.append("browsers[%d] must be an object" % i)
            continue
        for k, t in REQUIRED_BROWSER_FIELDS.items():
            if not isinstance(b.get(k), t):
                errs.append("browsers[%d].%s must be a string" % (i, k))
        for k in NUMERIC_BROWSER_FIELDS:
            if k not in b or not isinstance(b[k], (bool, int, float)):
                errs.append("browsers[%d].%s must be a bool or number" % (i, k))
        if b.get("use_v20") and isinstance(b.get("soft_path"), str) and not re.match(r"^[A-Za-z]:\\", b["soft_path"]):
            errs.append("browsers[%d].soft_path must be an absolute path when use_v20 is on" % i)
    return errs


# ----------------------------------------------------------------- upload store
def decode_name(raw: str) -> str:
    """Base64-decoded file name, or ``raw`` unchanged if it is not Base64 of printable text."""
    try:
        name = b64decode_lenient(raw).decode("utf-8")
    except (ValueError, UnicodeError):
        return raw
    return name if name and name.isprintable() else raw


def safe_relpath(name: str) -> str:
    """'browsers\\Chrome\\Default\\Login Data' -> safe relative path (no drive, no '..')."""
    parts = [re.sub(r"[^A-Za-z0-9 ._()-]", "_", p).strip(" .") for p in re.split(r"[\\/]+", name)]
    parts = [p for p in parts if p and p != ".."]
    return os.path.join(*parts) if parts else "upload.bin"


def _int(v, default: int) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


class UploadStore:
    """Saves ``upload_file`` requests under their real names, joining multi-part files.

    Thread-safe. Every part is listed in ``<root>/manifest.csv`` with size and SHA-256.
    """

    MANIFEST_FIELDS = ["request", "time", "filename", "filename_b64", "part_index",
                       "total_parts", "bytes", "sha256", "saved_as"]

    def __init__(self, root: str):
        self.root = root
        self._open: Dict[str, str] = {}
        self._lock = threading.Lock()
        os.makedirs(root, exist_ok=True)

    def save(self, req: dict, request_id, when: Optional[str] = None) -> str:
        raw_name = str(req.get("filename", "")) or "upload.bin"
        name = decode_name(raw_name)
        rel = safe_relpath(name)
        data = str(req.get("data", ""))
        try:
            content = b64decode_lenient(data)
        except ValueError:
            content = data.encode("utf-8", "replace")
        part = _int(req.get("part_index"), 0)
        total = _int(next((v for k, v in req.items() if k.startswith("total_part")), 1), 1)
        when = when or datetime.datetime.now().isoformat(timespec="seconds")
        with self._lock:
            if part > 0 and name in self._open:
                path, mode = self._open[name], "ab"
            else:
                path = os.path.join(self.root, rel)
                n = 2
                while os.path.exists(path):
                    path = os.path.join(self.root, "%s_%d" % (rel, n))
                    n += 1
                mode = "wb"
            os.makedirs(os.path.dirname(path) or self.root, exist_ok=True)
            with open(path, mode) as fh:
                fh.write(content)
            if total > 1 and part + 1 < total:
                self._open[name] = path
            else:
                self._open.pop(name, None)
            mpath = os.path.join(self.root, "manifest.csv")
            new = not os.path.exists(mpath)
            with open(mpath, "a", newline="") as fh:
                w = csv.writer(fh)
                if new:
                    w.writerow(self.MANIFEST_FIELDS)
                w.writerow([request_id, when, name, raw_name, part, total, len(content),
                            hashlib.sha256(content).hexdigest(), os.path.relpath(path, self.root)])
        rel_saved = os.path.relpath(path, self.root)
        return "%s (part %d/%d)" % (rel_saved, part + 1, total) if total > 1 else rel_saved
