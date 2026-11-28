import base64

from builders import build_pe, rdata_with_strings
from rekit import crypto, rc4strings
from rekit.pe import PE

KEY = "Qw7ZrT2pLx9KvB4m"
PLAIN = ["kernel32.dll", "GetProcAddress", "LoadLibraryA", "http://10.66.0.7", "Local State",
         "Login Data", "screenshot.jpg", "upload_file", "access_token", "CreateMutexA"]


def _enc(s):
    return base64.b64encode(crypto.rc4(KEY.encode(), s.encode())).decode()


def _pe():
    strings = [_enc(p) for p in PLAIN] + [KEY, "Sunday", "operator", "0123456789abcdef", "MM/dd/yy"]
    return PE.parse(build_pe(rdata_with_strings(strings)))


def test_looks_encrypted_filters_words():
    assert rc4strings.looks_encrypted(_enc("GetProcAddress"))
    for word in ("Sunday", "operator", "0123456789abcdef", "MM/dd/yy", "abc"):
        assert not rc4strings.looks_encrypted(word)


def test_recover_key_and_decrypt():
    pe = _pe()
    enc = rc4strings.candidates(pe)
    assert len(enc) >= len(PLAIN) - 1          # a short ciphertext can look like a word
    best = rc4strings.rank_keys(pe, enc)[0]
    assert best[2] == KEY and best[0] > 0.9
    out = {d.text for d in rc4strings.decrypt_all(enc, KEY.encode()) if d.readable}
    assert {"GetProcAddress", "http://10.66.0.7", "Login Data"} <= out


def test_wrong_key_is_not_readable():
    enc = rc4strings.candidates(_pe())
    assert not any(d.readable for d in rc4strings.decrypt_all(enc, b"wrong key"))
