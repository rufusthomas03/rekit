# rekit

**A static-first reverse-engineering toolkit for multi-stage Windows infostealers.**

`rekit` grew out of a full analysis of a six-layer infostealer chain (an Inno Setup installer → an
encrypted 7-Zip archive → an obfuscated Python loader → a reflective PE loader → a native x64 stealer).
Every step that was first done by hand during that analysis is now one tested command: deobfuscating the
loader, recovering its brute-forced ChaCha20 key, decrypting the payload, recovering the payload's RC4
string key, emulating and decoding its C2 protocol, and turning hours of ProcMon/Regshot output into a
readable behaviour report.

![python](https://img.shields.io/badge/python-3.10%20%E2%80%93%203.14-blue)
![deps](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)
![tests](https://github.com/rufusthomas03/rekit/actions/workflows/tests.yml/badge.svg)

> **Static first, never executes samples.** Python loaders are parsed with `ast`, marshalled code is only
> disassembled, PE files are parsed byte by byte, and stolen browser databases are opened as read-only
> copies. The only dynamic piece, the fake C2 server, is for isolated lab networks.

---

## What it does

| Stage of the analysis | Command | What you get |
|---|---|---|
| Obfuscated Python loader | `rekit py deobf` | Readable source: `chr()` chains folded, helper lambdas inlined, `__import__` aliases renamed, embedded blobs saved |
| Brute-forced loader key | `rekit py keysearch` | The `8 digits + 24 bytes` ChaCha20 key found by known plaintext on all cores (seconds instead of hours), verified against a reference implementation |
| Marshalled next stage | `rekit py dump` | Per-function names, constants and full disassembly, without ever running the code |
| Encrypted PE payload | `rekit py payload` | Key/nonce found in the loader's constants, payload decrypted and triaged |
| PE triage | `rekit pe info / imports / carve / rename-import` | Headers, sections, imports, bytes at a virtual address (e.g. embedded shellcode), Win7-compatible import patch |
| Encrypted strings | `rekit strings` | `Base64(RC4)` strings found and decrypted; the key is **recovered automatically** by scoring every string in the binary |
| Ghidra | `ghidra/AnnotateRC4Strings.py` | Decrypted text as comments at every use, `enc_`/`str_` labels, CSV export |
| C2 emulation | `rekit c2 serve` | Fake C2 that speaks the recovered protocol, validates its config against what the client accepts, logs every request and rebuilds every stolen file |
| C2 traffic | `rekit c2 pcap` | Dependency-free pcap/pcapng reader with TCP reassembly; decrypts every request/reply and rebuilds uploads **from the capture alone** |
| Impact check | `rekit creds` | Decrypts stolen Chromium `Login Data`/`Cookies` with the stolen `v10`/`v20` key file to show what an attacker can actually read |
| Behaviour (ProcMon) | `rekit report procmon` | Process tree, files created/written/read/deleted, temp files, registry, probed software, network, DLLs, **processes the sample killed**, timeline in Markdown/HTML/JSON |
| Behaviour (Regshot) | `rekit report regshot` | A 45,000-line Regshot diff filtered to the ~200 lines that matter |

## Install

```bash
git clone https://github.com/rufusthomas03/rekit && cd rekit

# recommended: a virtual environment keeps rekit separate from other projects
python3 -m venv .venv
source .venv/bin/activate              # Windows PowerShell: .venv\Scripts\Activate.ps1

python -m pip install -e ".[crypto]"   # 'crypto' adds the fast ChaCha20 and AES-GCM for `rekit creds`
rekit --help
```

Use `pip install -e .` for the standard library only, or `pip install -e ".[dev]"` to run the tests
(`pytest -q`) and the linter (`ruff check rekit tests`).

For `rekit py dump` / `py payload`, use the Python version that produced the marshalled code (3.11 in the
analysed sample); marshal formats differ between versions.

## Walkthrough

The commands below follow the order of the original analysis. File names match what each step produces.

```mermaid
flowchart LR
  A[Inno Setup installer] -->|innounp| B[data.7z<br/>password from Pascal script]
  B --> C[main.pyw<br/>obfuscated loader]
  C -->|rekit py deobf| D[blob + constants]
  D -->|rekit py keysearch| E[stage3.marshal]
  E -->|rekit py dump / payload| F[payload.bin<br/>native x64 stealer]
  F -->|rekit strings, pe, Ghidra script| G[config, C2, keys]
  G -->|rekit c2 serve + ProcMon/Regshot/tcpdump| H[lab run]
  H -->|rekit report, c2 pcap, creds| I[findings]
```

```bash
# 1. Python loader -> readable code + encrypted blob
rekit py deobf main.pyw -o deobf_out

# 2. Recover the brute-forced ChaCha20 key and decrypt the next stage
rekit py keysearch deobf_out/blob_t.bin --deobfuscated deobf_out/deobfuscated.py -o stage3.marshal

# 3. Inspect it, then decrypt the PE payload with the key it carries (Python 3.11)
python3.11 -m rekit py dump stage3.marshal -o stage3_out
python3.11 -m rekit py payload stage3.marshal rjIIb.ncm -o payload.bin

# 4. Triage the payload and decrypt its strings (the RC4 key is recovered automatically)
rekit pe info payload.bin
rekit strings payload.bin --csv strings.csv
rekit pe carve payload.bin --va 0x140093d20 --size 0x6600 -o injected_shellcode.bin

# 5. Lab run: fake C2 (isolated network only), then decode what happened
rekit c2 config > lab.json                       # edit, or `--v20` to enable the v20 path
rekit c2 serve --config lab.json --port 8080 --out run1
rekit c2 pcap run1.pcap --host 162.35.243.151 --extract rebuilt --jsonl c2.jsonl
rekit creds logins "rebuilt/browsers/Chrome/Default/Login Data" --key rebuilt/keys/Chrome/v20.txt
rekit report procmon run1.csv -p installer.exe -o run1_report.html
rekit report regshot regshot_diff.txt --denoise -o regshot.md
```

See [`docs/workflow.md`](docs/workflow.md) for the lab setup (network isolation, INetSim, redirecting the
C2 IP, snapshots) and [`docs/protocol.md`](docs/protocol.md) for the C2 protocol and configuration format.

## Example: what the ProcMon report found automatically

From a 1.26-million-event capture (3 seconds to process), starting from only the installer's name:

```
7c2700…738.exe (PID 2228)
└─ 7c2700…738.tmp (PID 876)                         Inno Setup engine
    └─ 7c2700…738.exe (PID 3192) /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
        └─ 7c2700…738.tmp (PID 2548)
            ├─ 7za.exe x data.7z -p… -o"C:\ProgramData\e22889…"
            └─ pythonw.exe main.pyw                 exit 0 after 13 s
```

| Section | Finding |
|---|---|
| Temporary files | 8 random-named copies in `C:\ProgramData\` (browser databases copied, read, deleted) |
| Third-party software probed | `Aerofox\FoxmailPreview`, `Martin Prikryl\WinSCP 2`, `Valve\Steam` |
| Other processes that exited | `msedge.exe (3740)`, exit 0, **0.12 s after pythonw registered Edge's Cookies file with Restart Manager** |
| Network | 15 connections, 2.6 MB sent to the C2 |

## Design notes

* **No sample code is executed.** `ast` for Python, `marshal.loads` + `dis` for bytecode (never `exec`),
  byte-level PE parsing, SQLite opened on temporary copies.
* **Zero runtime dependencies.** pcap/pcapng parsing, TCP reassembly, HTTP parsing, RC4 and ChaCha20 are
  implemented in the standard library; `cryptography` is optional and only used where speed or AES-GCM matter.
* **Streams large inputs.** ProcMon exports with millions of rows are processed row by row.
* **Defensive parsing.** Malformed PEs, captures and CSVs raise clear errors; uploaded file names are
  sanitised so a hostile client cannot write outside the output folder.
* **Tested without malware.** 79 tests use synthetic inputs only (a tiny PE builder, generated pcap/pcapng
  files, fabricated ProcMon rows, RFC/standard crypto vectors). CI runs Python 3.10–3.14 on Linux and Windows.

## Repository layout

```
rekit/
  crypto.py          RC4, ChaCha20 (RFC 7539), lenient Base64
  pe.py              PE parser, VA carving, import renaming
  rc4strings.py      encrypted-string discovery, key ranking, decryption
  netcap.py          pcap/pcapng reader, TCP reassembly, HTTP parsing
  creds.py           Chromium v10/v20 value decryption (impact assessment)
  unpack/            pydeobf (AST deobfuscator), keysearch, pycode (marshal tools)
  c2/                protocol (codec, config validation, upload store), server, pcapdecode, organize
  report/            procmon, regshot, render (Markdown / HTML / JSON)
  cli.py             `rekit` command
ghidra/              AnnotateRC4Strings.py (Jython / PyGhidra)
docs/                workflow, protocol, IOCs
examples/            lab C2 configurations
tests/               pytest suite + synthetic input builders
```

## Responsible use

This project is for malware analysis and education. Run samples only in isolated virtual machines with no
route to the internet, and only serve the fake C2 on a host-only network. Do not commit samples, captures,
or data collected from lab runs. The repository's `.gitignore` blocks the common ones.

## References

* Sikorski & Honig, *Practical Malware Analysis* (No Starch Press, 2012)
* RFC 7539, *ChaCha20 and Poly1305 for IETF Protocols*
* Microsoft Sysinternals documentation: Process Monitor, Autoruns
* Microsoft documentation: Restart Manager (`RmStartSession`, `RmRegisterResources`, `RmGetList`), `QueueUserAPC`
* Sample source and family label: MalwareBazaar (abuse.ch)

## License

MIT, see [LICENSE](LICENSE).
