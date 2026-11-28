"""Command-line interface: ``rekit <group> <command> ...``  (``rekit -h`` for help)."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from typing import List, Optional

from . import __version__


def _int(s: str) -> int:
    return int(s, 0)


def _write_or_print(text: str, out: Optional[str]):
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("[+] wrote %s" % out, file=sys.stderr)
    else:
        sys.stdout.write(text)


def _fmt_from(out: Optional[str], fmt: Optional[str]) -> str:
    if fmt:
        return fmt
    if out and out.lower().endswith((".html", ".htm")):
        return "html"
    if out and out.lower().endswith(".json"):
        return "json"
    return "md"


# ----------------------------------------------------------------------- pe
def cmd_pe_info(a):
    from .pe import PE
    print(PE.parse(open(a.file, "rb").read()).report())


def cmd_pe_imports(a):
    from .pe import PE
    for imp in PE.parse(open(a.file, "rb").read()).imports():
        print("%-20s %s" % (imp.dll, imp.name or "#%d" % (imp.ordinal or 0)))


def cmd_pe_carve(a):
    from .pe import PE
    data = PE.parse(open(a.file, "rb").read()).read_va(a.va, a.size)
    with open(a.output, "wb") as fh:
        fh.write(data)
    import hashlib
    print("[+] wrote %d bytes from VA 0x%x to %s (sha256 %s)" % (len(data), a.va, a.output, hashlib.sha256(data).hexdigest()))


def cmd_pe_rename(a):
    from .pe import rename_import
    data, hits = rename_import(open(a.src, "rb").read(), a.old, a.new)
    if not hits:
        sys.exit("[-] %s is not imported by name; nothing written" % a.old)
    with open(a.dst, "wb") as fh:
        fh.write(data)
    for h in hits:
        print("[+] renamed %s -> %s" % (h, a.new))
    print("[+] wrote %s" % a.dst)


# ----------------------------------------------------------------------- py
def cmd_py_deobf(a):
    from .unpack.pydeobf import deobfuscate
    src = open(a.file, encoding="utf-8", errors="replace").read()
    res = deobfuscate(src, a.output, a.blob_min)
    out = os.path.join(a.output, "deobfuscated.py")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("# DEOBFUSCATED FOR READING ONLY - DO NOT RUN\n" + res.source + "\n")
    print("[+] helper lambdas inlined : %s" % (res.lambdas or "-"))
    print("[+] import aliases renamed : %s" % (res.aliases or "-"))
    for name, n, p in res.blobs:
        print("[+] blob %s: %d bytes -> %s" % (name, n, p))
    print("[+] readable code -> %s" % out)


def _const_bytes(consts, name, what):
    if name not in consts:
        sys.exit("[-] constant %r (%s) not found in the deobfuscated file" % (name, what))
    v = consts[name]
    return v.encode("latin1") if isinstance(v, str) else v


def cmd_py_keysearch(a):
    from .unpack import keysearch
    from .unpack.pydeobf import module_constants
    if a.deobfuscated:
        c = module_constants(open(a.deobfuscated, encoding="utf-8").read())
        fixed = _const_bytes(c, a.fixed_name, "fixed key part")
        nonce = _const_bytes(c, a.nonce_name, "nonce")
        known = _const_bytes(c, a.known_name, "known plaintext")
        if a.known_len_name in c:
            known = known[:int(c[a.known_len_name])]
        start = int(c[a.start_name]) if a.start_name in c and a.start is None else a.start
    else:
        if not (a.fixed_hex and a.nonce_hex and a.known_hex):
            sys.exit("[-] give a deobfuscated file, or --fixed-hex, --nonce-hex and --known-hex")
        fixed, nonce, known = bytes.fromhex(a.fixed_hex), bytes.fromhex(a.nonce_hex), bytes.fromhex(a.known_hex)
        start = a.start
    spec = keysearch.KeySpec(fixed, nonce, known, a.digits, not a.digits_last, a.counter)
    blob = open(a.blob, "rb").read()
    print("[*] blob %d bytes, nonce %s, %d known bytes, %s ChaCha20, %s workers"
          % (len(blob), nonce.hex(), len(known), "C" if keysearch.HAVE_FAST_CHACHA else "pure-Python (slow)",
             a.workers or os.cpu_count()))

    def prog(n, t):
        print("    %12s keys tried  (%5.0fs)" % (format(n, ","), t), flush=True)
    found = keysearch.search(blob, spec, start, a.stop, a.workers, progress=prog)
    if found is None:
        sys.exit("[-] key not found in the range")
    key = spec.key_for(found)
    print("[+] found numeric part %0*d (verified with the reference ChaCha20)" % (a.digits, found))
    plain = keysearch.decrypt(blob, spec, found)
    with open(a.output, "wb") as fh:
        fh.write(plain)
    with open(a.output + ".key.txt", "w") as fh:
        fh.write("number=%0*d\nkey_hex=%s\nnonce_hex=%s\ncounter=%d\n" % (a.digits, found, key.hex(), nonce.hex(), a.counter))
    print("[+] wrote %s (%d bytes) and %s.key.txt" % (a.output, len(plain), a.output))


def cmd_py_dump(a):
    from .unpack import pycode
    code = pycode.load_code(open(a.file, "rb").read())
    os.makedirs(a.output, exist_ok=True)
    summary, blobs = pycode.summarize(code, a.output)
    with open(os.path.join(a.output, "summary.txt"), "w") as fh:
        fh.write(summary)
    with open(os.path.join(a.output, "disassembly.txt"), "w") as fh:
        fh.write(pycode.disassemble(code))
    print("[+] %d code objects" % sum(1 for _ in pycode.walk(code)))
    for fn, n in blobs:
        print("[+] bytes constant (%d bytes) -> %s" % (n, fn))
    print("[+] wrote %s/summary.txt and %s/disassembly.txt" % (a.output, a.output))


def cmd_py_payload(a):
    from .pe import PE, PEError
    from .unpack import pycode
    code = pycode.load_code(open(a.marshal, "rb").read())
    cands = pycode.find_key_nonce(code)
    if not cands:
        sys.exit("[-] no function holds both a 32-byte and a 12-byte bytes constant")
    for c in cands:
        print("[*] candidate in %s: key %s nonce %s" % (c.function, c.key.hex(), c.nonce.hex()))
    hit = pycode.decrypt_payload(open(a.encrypted, "rb").read(), cands)
    if not hit:
        sys.exit("[-] no candidate produced an MZ header with counter 0 or 1")
    cand, ctr, plain = hit
    with open(a.output, "wb") as fh:
        fh.write(plain)
    print("[+] decrypted with key from %s, counter %d -> %s (%d bytes)" % (cand.function, ctr, a.output, len(plain)))
    try:
        print(PE.parse(plain).report())
    except PEError as e:
        print("[!] output starts with MZ but is not a valid PE: %s" % e)


# ------------------------------------------------------------------ strings
def cmd_strings(a):
    from . import rc4strings
    from .pe import PE
    pe = PE.parse(open(a.file, "rb").read())
    enc = rc4strings.candidates(pe, tuple(a.section), a.all)
    print("[*] %d strings look like encrypted Base64 in %s" % (len(enc), ", ".join(a.section)), file=sys.stderr)
    key = a.key.encode() if a.key else None
    if key is None:
        ranked = rc4strings.rank_keys(pe, enc)
        print("[*] best key candidates (share of sample strings that decrypt to readable text):", file=sys.stderr)
        for sc, va, s in ranked[:8]:
            print("    %.2f  0x%x  %r" % (sc, va, s), file=sys.stderr)
        if not ranked or ranked[0][0] < a.min_score:
            sys.exit("[-] no candidate scored >= %.2f; pass --key" % a.min_score)
        key = ranked[0][2].encode()
        print("[+] using %r" % key.decode(), file=sys.stderr)
    rows = rc4strings.decrypt_all(enc, key, a.min_printable)
    good = sum(r.readable for r in rows)
    for r in rows:
        print("0x%x  %-44s  %s" % (r.va, r.encrypted[:44], r.text))
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["address", "encrypted", "decrypted", "readable"])
            for r in rows:
                w.writerow(["0x%x" % r.va, r.encrypted, r.text, r.readable])
    print("[+] %d/%d decrypted to readable text%s" % (good, len(rows), "; CSV: " + a.csv if a.csv else ""), file=sys.stderr)


# ---------------------------------------------------------------------- c2
def _codec(a):
    from .c2.protocol import DEFAULT_KEY, Codec
    return Codec(a.key.encode() if a.key else DEFAULT_KEY)


def _load_config(path):
    from .c2.protocol import DEFAULT_CONFIG
    if not path:
        return DEFAULT_CONFIG
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cmd_c2_serve(a):
    from .c2.protocol import validate_config
    from .c2.server import serve
    cfg = _load_config(a.config)
    problems = validate_config(cfg)
    if problems and not a.force:
        for p in problems:
            print("[-] config: %s" % p, file=sys.stderr)
        sys.exit("[-] the client would abort on this config (use --force to serve it anyway)")
    serve(a.bind, a.port, a.out, cfg, a.key.encode() if a.key else None, a.kill_switch)


def cmd_c2_config(a):
    from .c2.protocol import DEFAULT_CONFIG, validate_config
    if a.validate:
        problems = validate_config(_load_config(a.validate))
        for p in problems:
            print("[-] %s" % p)
        print("[+] config looks valid" if not problems else "[-] %d problem(s)" % len(problems))
        sys.exit(1 if problems else 0)
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if a.v20:
        for b in cfg["browsers"]:
            b["use_v20"] = True
    print(json.dumps(cfg, indent=2))


def cmd_c2_decode(a):
    codec = _codec(a)
    data = open(a.input, "rb").read() if os.path.exists(a.input) else a.input.encode()
    obj, plain = codec.decode(data)
    if obj is not None:
        print(json.dumps(obj, indent=2))
    elif plain is not None:
        sys.stdout.buffer.write(plain)
    else:
        sys.exit("[-] input is not Base64")


def cmd_c2_encode(a):
    data = open(a.input, "rb").read() if os.path.exists(a.input) else a.input.encode()
    print(_codec(a).encode(data).decode())


def cmd_c2_pcap(a):
    from .c2.pcapdecode import decode_capture, extract_uploads
    ex = decode_capture(a.pcap, _codec(a), a.host, a.port)
    if not ex:
        sys.exit("[-] no HTTP bodies in the capture decoded with this key")
    lines = []
    for e in ex:
        s = e.summary()
        lines.append(json.dumps(s))
        fn = s["request"].get("filename_decoded", "") if isinstance(s["request"], dict) else ""
        print("#%-3d %s  %s -> %s  %-12s %8d B  reply %s %s" % (
            e.index, e.time[11:23], e.client, s["server"], e.type, e.request_bytes,
            (e.reply_status or "-").split(" ", 1)[-1][:6], fn))
    ua = {x.headers.get("user-agent") for x in ex}
    print("[*] %d C2 requests; User-Agent header(s): %s" % (len(ex), ", ".join(map(str, ua))))
    if a.jsonl:
        with open(a.jsonl, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        print("[+] wrote %s" % a.jsonl)
    if a.extract:
        n = 0
        for saved in extract_uploads(ex, a.extract):
            n += 1
            print("    rebuilt %s" % saved)
        print("[+] %d upload parts written under %s (see manifest.csv)" % (n, a.extract))


def cmd_c2_organize(a):
    from .c2.organize import organize
    n = 0
    for src, dst in organize(a.src, a.dst):
        n += 1
        print("%s -> %s" % (src, dst))
    print("[+] %d files copied to %s" % (n, a.dst))


# ------------------------------------------------------------------- creds
def cmd_creds(a):
    from .creds import CredsError, load_key, read_cookies, read_logins
    try:
        key = load_key(a.key) if a.key else None
        if a.kind == "logins":
            rows = read_logins(a.db, key)
            for c in rows:
                print("%-40s %-20s %-4s %s" % (c.url, c.username, c.version, c.shown(a.reveal)))
            ok = sum(1 for c in rows if c.password is not None)
        else:
            rows = read_cookies(a.db, key)
            for c in rows:
                v = c.value if c.value is not None else "<%s>" % c.error
                if not a.reveal and c.value:
                    v = c.value[:4] + "..." if len(c.value) > 4 else "****"
                print("%-30s %-25s %-5s %s" % (c.host, c.name, c.version, v))
            ok = sum(1 for c in rows if c.value is not None)
    except CredsError as e:
        sys.exit("[-] %s" % e)
    print("[*] %d of %d values readable%s" % (ok, len(rows), "" if a.reveal else " (masked; --reveal to show)"),
          file=sys.stderr)


# ------------------------------------------------------------------ report
def cmd_report_procmon(a):
    from .report.procmon import ProcmonAnalyzer
    from .report.render import render
    if not a.process and not a.pid:
        sys.exit("[-] name at least one starting process (--process NAME) or PID (--pid N)")
    an = ProcmonAnalyzer(a.process, a.pid, not a.no_children, a.exclude, a.kill_window)
    an.feed_csv(a.csv)
    if not an.procs:
        sys.exit("[-] none of the given processes appear in %s" % a.csv)
    rep = an.report(a.title, a.limit, a.timeline_limit, not a.no_reads, os.path.basename(a.csv))
    _write_or_print(render(rep, _fmt_from(a.output, a.format)), a.output)


def cmd_report_regshot(a):
    from .report import regshot
    from .report.render import render
    rep = regshot.report(a.file, a.include, a.denoise, a.noise, a.limit)
    _write_or_print(render(rep, _fmt_from(a.output, a.format)), a.output)


# --------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rekit", description="rekit: static-first reverse-engineering toolkit for multi-stage "
                                "Windows infostealers.\nNothing here executes code taken from a sample. "
                                "Use 'rekit <group> -h' for the commands in each group.",
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="rekit " + __version__)
    g = p.add_subparsers(dest="group", metavar="<group>")
    g.required = True

    # pe
    pe = g.add_parser("pe", help="PE triage: info, imports, carve bytes, rename an import").add_subparsers(dest="cmd", metavar="<command>")
    pe.required = True
    s = pe.add_parser("info", help="headers, sections, import summary"); s.add_argument("file"); s.set_defaults(fn=cmd_pe_info)
    s = pe.add_parser("imports", help="list every imported function"); s.add_argument("file"); s.set_defaults(fn=cmd_pe_imports)
    s = pe.add_parser("carve", help="save bytes at a virtual address (e.g. an embedded shellcode blob)")
    s.add_argument("file"); s.add_argument("--va", type=_int, required=True, help="virtual address, e.g. 0x140093d20")
    s.add_argument("--size", type=_int, required=True); s.add_argument("-o", "--output", required=True)
    s.set_defaults(fn=cmd_pe_carve)
    s = pe.add_parser("rename-import", help="copy a PE with one imported function renamed")
    s.add_argument("src"); s.add_argument("dst")
    s.add_argument("--old", default="GetSystemTimePreciseAsFileTime"); s.add_argument("--new", default="GetSystemTimeAsFileTime")
    s.set_defaults(fn=cmd_pe_rename)

    # py
    py = g.add_parser("py", help="Python-loader stages: deobfuscate, key search, marshal dump, payload decrypt").add_subparsers(dest="cmd", metavar="<command>")
    py.required = True
    s = py.add_parser("deobf", help="statically deobfuscate a chr()-obfuscated script")
    s.add_argument("file"); s.add_argument("-o", "--output", default="deobf_out")
    s.add_argument("--blob-min", type=int, default=200, help="save bytes literals at least this long (default 200)")
    s.set_defaults(fn=cmd_py_deobf)
    s = py.add_parser("keysearch", help="recover a digits+fixed ChaCha20 key by known plaintext and decrypt the blob")
    s.add_argument("blob", help="encrypted blob (e.g. blob_t.bin from deobf)")
    s.add_argument("--deobfuscated", help="deobfuscated.py to read the constants from")
    s.add_argument("--fixed-name", default="o1"); s.add_argument("--nonce-name", default="l1")
    s.add_argument("--known-name", default="i1"); s.add_argument("--known-len-name", default="n1")
    s.add_argument("--start-name", default="d1")
    s.add_argument("--fixed-hex"); s.add_argument("--nonce-hex"); s.add_argument("--known-hex")
    s.add_argument("--digits", type=int, default=8); s.add_argument("--digits-last", action="store_true")
    s.add_argument("--start", type=int, help="first number to try (default: from --start-name or 10**digits-1)")
    s.add_argument("--stop", type=int, default=0); s.add_argument("--counter", type=int, default=0)
    s.add_argument("--workers", type=int); s.add_argument("-o", "--output", default="stage3.marshal")
    s.set_defaults(fn=cmd_py_keysearch)
    s = py.add_parser("dump", help="summarise + disassemble marshalled code (run with the matching Python version)")
    s.add_argument("file"); s.add_argument("-o", "--output", default="pycode_out"); s.set_defaults(fn=cmd_py_dump)
    s = py.add_parser("payload", help="find key/nonce constants in marshalled code and decrypt the PE payload")
    s.add_argument("marshal"); s.add_argument("encrypted"); s.add_argument("-o", "--output", default="payload.bin")
    s.set_defaults(fn=cmd_py_payload)

    # strings
    s = g.add_parser("strings", help="find and decrypt Base64(RC4) strings in a PE (key given or recovered)")
    s.add_argument("file"); s.add_argument("--key", help="RC4 key; omit to recover it automatically")
    s.add_argument("--section", action="append", default=None, help="section to scan (default .rdata; repeatable)")
    s.add_argument("--all", action="store_true", help="also try Base64 strings that look like ordinary words")
    s.add_argument("--min-printable", type=float, default=0.9); s.add_argument("--min-score", type=float, default=0.6)
    s.add_argument("--csv", help="also save the results as CSV")
    s.set_defaults(fn=cmd_strings)

    # c2
    c2 = g.add_parser("c2", help="C2 protocol: fake server, codec, pcap decoder, upload organiser").add_subparsers(dest="cmd", metavar="<command>")
    c2.required = True

    def keyarg(sp):
        sp.add_argument("--key", help="RC4 traffic key (default: the analysed build's key)")
    s = c2.add_parser("serve", help="run the fake C2 server (isolated lab only)")
    s.add_argument("--bind", default="0.0.0.0"); s.add_argument("--port", type=int, default=8080)
    s.add_argument("--config", help="JSON reply to 'create' (default: built-in lab config)")
    s.add_argument("--out", default="c2_out"); s.add_argument("--kill-switch", action="store_true",
                                                             help="answer every request with opcode 'blocked'")
    s.add_argument("--force", action="store_true", help="serve a config that fails validation")
    keyarg(s); s.set_defaults(fn=cmd_c2_serve)
    s = c2.add_parser("config", help="print the default lab config, or validate one")
    s.add_argument("--validate", metavar="FILE"); s.add_argument("--v20", action="store_true",
                                                                 help="enable use_v20 for every browser")
    s.set_defaults(fn=cmd_c2_config)
    s = c2.add_parser("decode", help="decode one message body (file or literal)"); s.add_argument("input"); keyarg(s)
    s.set_defaults(fn=cmd_c2_decode)
    s = c2.add_parser("encode", help="encode JSON (file or literal) as a message body"); s.add_argument("input"); keyarg(s)
    s.set_defaults(fn=cmd_c2_encode)
    s = c2.add_parser("pcap", help="decrypt C2 traffic in a pcap/pcapng; optionally rebuild uploads")
    s.add_argument("pcap"); s.add_argument("--host", help="C2 IP to filter on"); s.add_argument("--port", type=int)
    s.add_argument("--jsonl", help="write decoded exchanges as JSON lines")
    s.add_argument("--extract", metavar="DIR", help="rebuild uploaded files into DIR")
    keyarg(s); s.set_defaults(fn=cmd_c2_pcap)
    s = c2.add_parser("organize", help="copy uploads saved as NNN_<base64> to their real file names")
    s.add_argument("src"); s.add_argument("dst"); s.set_defaults(fn=cmd_c2_organize)

    # creds
    s = g.add_parser("creds", help="test whether stolen Chromium data can be decrypted with a stolen key")
    s.add_argument("kind", choices=["logins", "cookies"]); s.add_argument("db", help="'Login Data' or 'Cookies' file")
    s.add_argument("--key", help="key file (v10.txt / v20.txt format, hex, or raw)")
    s.add_argument("--reveal", action="store_true", help="show values in full (lab data only)")
    s.set_defaults(fn=cmd_creds)

    # report
    rp = g.add_parser("report", help="behaviour reports from ProcMon CSV / Regshot output").add_subparsers(dest="cmd", metavar="<command>")
    rp.required = True
    s = rp.add_parser("procmon", help="grouped report of what the given processes and their children did")
    s.add_argument("csv", help="ProcMon export (File > Save > All events > CSV)")
    s.add_argument("-p", "--process", action="append", default=[], help="process name to start from (repeatable)")
    s.add_argument("--pid", action="append", default=[], help="PID to start from (repeatable)")
    s.add_argument("--no-children", action="store_true", help="do not follow processes started by the tracked ones")
    s.add_argument("--no-reads", action="store_true", help="leave out the 'Files read' section")
    s.add_argument("--exclude", help="regex of paths to ignore")
    s.add_argument("--kill-window", type=float, default=1.0,
                   help="seconds after a Restart Manager registration in which another process's exit is flagged")
    s.add_argument("--limit", type=int, default=300, help="max rows per table (default 300)")
    s.add_argument("--timeline-limit", type=int, default=400, help="max timeline rows (default 400)")
    s.add_argument("--title", default="ProcMon behaviour report", help="report heading")
    s.add_argument("-f", "--format", choices=["md", "html", "json"], help="output format (default: from -o extension, else md)")
    s.add_argument("-o", "--output", help="output file (default: print to the terminal)")
    s.set_defaults(fn=cmd_report_procmon)
    s = rp.add_parser("regshot", help="filter a Regshot comparison by keywords and/or Windows noise")
    s.add_argument("file"); s.add_argument("-i", "--include", action="append", default=[], help="keep lines matching (regex, repeatable)")
    s.add_argument("--denoise", action="store_true", help="drop well-known Windows background changes")
    s.add_argument("--noise", action="append", default=[], help="extra regex to drop (repeatable)")
    s.add_argument("--limit", type=int, default=500)
    s.add_argument("-f", "--format", choices=["md", "html", "json"]); s.add_argument("-o", "--output")
    s.set_defaults(fn=cmd_report_regshot)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "section", "x") is None:
        args.section = [".rdata"]
    try:
        args.fn(args)
    except (OSError, ValueError) as e:
        print("[-] %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
