# Changelog

## 1.0.0 (2026-11-28)

First public version, consolidating the scripts written during the CSCE 652 final project:

* `rekit py deobf | keysearch | dump | payload`: unpack the Python-loader stages statically
* `rekit pe info | imports | carve | rename-import` and `rekit strings` (automatic RC4 key recovery)
* `rekit c2 serve | config | encode | decode | pcap | organize`: C2 emulation and traffic decoding
* `rekit creds`: Chromium v10/v20 impact check
* `rekit report procmon | regshot`: behaviour reports in Markdown, HTML and JSON
* Ghidra script `AnnotateRC4Strings.py`
* 79 tests on synthetic inputs; CI on Python 3.10 to 3.14, Linux and Windows
