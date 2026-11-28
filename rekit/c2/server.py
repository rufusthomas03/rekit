"""Fake C2 server for running the stealer inside an isolated lab.

Every request is decrypted and appended to ``<out>/requests.jsonl``; uploaded files are
saved under their real names in ``<out>/uploads/`` (see :class:`UploadStore`).

Never expose this server outside an isolated analysis network.
"""
from __future__ import annotations

import datetime
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Optional

from .protocol import DEFAULT_CONFIG, Codec, UploadStore

MAX_BODY = 256 * 1024 * 1024     # refuse absurd Content-Length values


class C2State:
    def __init__(self, out: str, config: dict, codec: Codec, kill_switch: bool = False,
                 echo: Optional[Callable[[str], None]] = print):
        self.out = out
        self.config = config
        self.codec = codec
        self.kill_switch = kill_switch
        self.echo = echo
        self.count = 0
        self.lock = threading.Lock()
        self.uploads = UploadStore(os.path.join(out, "uploads"))
        os.makedirs(out, exist_ok=True)

    def next_id(self) -> int:
        with self.lock:
            self.count += 1
            return self.count

    def log(self, rec: dict):
        with self.lock:
            with open(os.path.join(self.out, "requests.jsonl"), "a") as fh:
                fh.write(json.dumps(rec) + "\n")
        if self.echo:
            t = rec.get("type", rec.get("method", "?"))
            req = json.dumps(rec.get("request", rec.get("path", "")))
            self.echo("[%s] #%s %-12s %s %s" % (rec.get("time", ""), rec.get("id", "-"), t,
                                               req[:150], rec.get("saved_as", "")))

    def reply_for(self, req) -> dict:
        if self.kill_switch:
            return {"opcode": "blocked"}
        if isinstance(req, dict) and req.get("type") == "create":
            return self.config
        # upload_file / done / set_load read only "opcode"; the task check needs "loader" to be an array.
        return {"opcode": "success", "loader": []}


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):          # silence the default stderr log
        pass

    @property
    def state(self) -> C2State:
        return self.server.state  # type: ignore[attr-defined]

    def _send(self, obj, code: int = 200):
        data = self.state.codec.encode(obj)
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _now(self) -> str:
        return datetime.datetime.now().isoformat(timespec="seconds")

    def do_GET(self):
        self.state.log({"time": self._now(), "method": "GET", "path": self.path,
                        "client": self.client_address[0]})
        self._send({"opcode": "success"})

    def do_POST(self):
        st = self.state
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n < 0 or n > MAX_BODY:
            self.send_error(413)
            return
        body = self.rfile.read(n)
        rid = st.next_id()
        rec = {"id": rid, "time": self._now(), "client": self.client_address[0], "path": self.path,
               "body_len": len(body), "user_agent": self.headers.get("User-Agent")}
        req, _plain = st.codec.decode(body)
        if not isinstance(req, dict):
            rec["note"] = "could not decode body"
            rec["raw_preview"] = body[:200].decode("latin1")
            reply = {"opcode": "success"}
        else:
            rtype = req.get("type", "?")
            rec["type"] = rtype
            shown = dict(req)
            if rtype == "upload_file":
                try:
                    rec["saved_as"] = st.uploads.save(req, rid, rec["time"])
                except OSError as e:
                    rec["note"] = "upload not saved: %s" % e
                shown["data"] = "<%d chars>" % len(str(req.get("data", "")))
            rec["request"] = shown
            reply = st.reply_for(req)
        txt = json.dumps(reply)
        rec["reply"] = reply if len(txt) < 400 else "<config, %d bytes>" % len(txt)
        st.log(rec)
        self._send(reply)


def make_server(bind: str, port: int, state: C2State) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((bind, port), Handler)
    srv.daemon_threads = True
    srv.state = state  # type: ignore[attr-defined]
    return srv


def serve(bind: str = "0.0.0.0", port: int = 8080, out: str = "c2_out", config: Optional[dict] = None,
          key: bytes = None, kill_switch: bool = False):
    from .protocol import DEFAULT_KEY
    state = C2State(out, config or DEFAULT_CONFIG, Codec(key or DEFAULT_KEY), kill_switch)
    srv = make_server(bind, port, state)
    print("[*] fake C2 listening on %s:%d, logging to %s/" % (bind, srv.server_address[1], out), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopped")
    finally:
        srv.server_close()
