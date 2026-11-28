"""Decrypt C2 traffic from a packet capture and optionally rebuild the uploaded files."""
from __future__ import annotations

import datetime
import json
from dataclasses import dataclass
from typing import Iterator, List, Optional

from ..netcap import http_exchanges
from .protocol import Codec, UploadStore, decode_name


@dataclass
class DecodedExchange:
    index: int
    time: str
    client: str
    server: str
    port: int
    method_line: str
    headers: dict
    request: Optional[object]
    reply_status: Optional[str]
    reply: Optional[object]
    request_bytes: int
    reply_bytes: int

    @property
    def type(self) -> str:
        return self.request.get("type", "?") if isinstance(self.request, dict) else "<undecodable>"

    def summary(self) -> dict:
        req = dict(self.request) if isinstance(self.request, dict) else self.request
        if isinstance(req, dict):
            if "data" in req:
                req["data"] = "<%d chars>" % len(str(req["data"]))
            if "filename" in req:
                req["filename_decoded"] = decode_name(str(req["filename"]))
        rep = self.reply
        if isinstance(rep, dict) and len(json.dumps(rep)) > 400:
            rep = "<%d-byte object, keys: %s>" % (len(json.dumps(rep)), ", ".join(sorted(rep)))
        return {"index": self.index, "time": self.time, "client": self.client,
                "server": "%s:%d" % (self.server, self.port), "request_line": self.method_line,
                "user_agent": self.headers.get("user-agent"), "type": self.type, "request": req,
                "reply_status": self.reply_status, "reply": rep,
                "request_bytes": self.request_bytes, "reply_bytes": self.reply_bytes}


def decode_capture(path: str, codec: Codec, host: Optional[str] = None,
                   port: Optional[int] = None, only_decodable: bool = True) -> List[DecodedExchange]:
    out = []
    for ex in http_exchanges(path, host, port):
        req, _ = codec.decode(ex.request.body) if ex.request.body else (None, None)
        if only_decodable and not isinstance(req, dict):
            continue
        rep = None
        if ex.response is not None and ex.response.body:
            rep, _ = codec.decode(ex.response.body)
        out.append(DecodedExchange(
            len(out) + 1,
            datetime.datetime.fromtimestamp(ex.ts, datetime.timezone.utc).isoformat(timespec="milliseconds"),
            ex.client, ex.server, ex.port, ex.request.start_line, dict(ex.request.headers), req,
            ex.response.start_line if ex.response else None, rep,
            len(ex.request.body), len(ex.response.body) if ex.response else 0))
    return out


def extract_uploads(exchanges: List[DecodedExchange], outdir: str) -> Iterator[str]:
    store = UploadStore(outdir)
    for ex in exchanges:
        if isinstance(ex.request, dict) and ex.request.get("type") == "upload_file":
            yield store.save(ex.request, ex.index, ex.time)
