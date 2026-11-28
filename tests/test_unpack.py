import marshal
import os

import pytest

from rekit import crypto
from rekit.unpack import keysearch, pycode
from rekit.unpack.pydeobf import deobfuscate, module_constants

OBFUSCATED = r'''
open("PWNED_IF_EXECUTED", "w").write("x")
b2 = lambda a, b: a & b
x9 = lambda a, b: a ^ b
m = __import__(chr(111) + chr(115))
p = getattr(m, chr(103) + chr(101) + chr(116) + chr(99) + chr(119) + chr(100))
k = (chr(104) + '\x01' + chr(105)).replace('\x01', '')
n = 3 * 6 + 3
f = b2(21, 0xF0) == 16
big = ''' + repr(bytes(range(256)) * 2) + r'''
huge = 'a' * 10 ** 9
'''


def test_deobfuscate_folds_and_never_executes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    res = deobfuscate(OBFUSCATED, str(tmp_path / "out"))
    src = res.source
    assert not (tmp_path / "PWNED_IF_EXECUTED").exists()
    assert "os = __import__('os')" in src and "p = os.getcwd" in src
    assert "k = 'hi'" in src and "n = 21" in src and "f = True" in src
    assert res.aliases == {"m": "os"} and res.lambdas == ["b2", "x9"]
    name, size, path = res.blobs[0]
    assert name == "big" and size == 512 and open(path, "rb").read() == bytes(range(256)) * 2
    assert "10 ** 9" in src or "1000000000" in src     # the huge string was NOT built


def test_module_constants():
    c = module_constants("a = 1\nb = b'xy'\nc = foo()\nd: int = 2\n")
    assert c == {"a": 1, "b": b"xy"}


# ------------------------------------------------------------------ key search
FIXED = bytes(range(100, 124))           # 24 bytes
NONCE = bytes(range(12))
HEADER = b"\xe3" + bytes(20)             # stand-in for a marshal header


def _blob(number, digits=8, digits_first=True):
    spec = keysearch.KeySpec(FIXED, NONCE, HEADER, digits, digits_first)
    plain = HEADER + b"payload " * 40
    return crypto.chacha20_xor(spec.key_for(number), NONCE, plain), plain, spec


@pytest.mark.parametrize("workers", [1, 2])
def test_keysearch_finds_number_counting_down(workers):
    blob, plain, spec = _blob(4242)
    assert keysearch.search(blob, spec, start=5000, stop=4000, workers=workers, chunk=97) == 4242
    assert keysearch.decrypt(blob, spec, 4242) == plain
    assert keysearch.verify(blob, spec, 4242) and not keysearch.verify(blob, spec, 4243)


def test_keysearch_digits_last_and_not_found():
    blob, _, spec = _blob(77, digits_first=False)
    assert keysearch.search(blob, spec, start=0, stop=100, workers=1) == 77
    assert keysearch.search(blob, spec, start=200, stop=100, workers=1) is None


def test_keyspec_validation():
    with pytest.raises(ValueError):
        keysearch.search(b"x" * 64, keysearch.KeySpec(b"short", NONCE, HEADER), workers=1)


def test_make_ranges():
    assert keysearch.make_ranges(10, 0, 4) == [(10, 7), (6, 3), (2, 0)]
    assert keysearch.make_ranges(0, 5, 4) == [(0, 3), (4, 5)]


# ------------------------------------------------------------------ marshal code
KEY32, NONCE12 = os.urandom(32), os.urandom(12)
LOADER_SRC = '''
def u():
    k = %r
    n = %r
    return k, n

def other():
    return b"not a key" * 20
''' % (KEY32, NONCE12)


def _code():
    return compile(LOADER_SRC, "<stage3>", "exec")


def test_load_code_raw_and_pyc(tmp_path):
    raw = marshal.dumps(_code())
    assert pycode.load_code(raw).co_name == "<module>"
    pyc = b"\x00" * 16 + raw
    assert pycode.load_code(pyc).co_name == "<module>"
    with pytest.raises(pycode.CodeLoadError):
        pycode.load_code(b"garbage that is not marshal")
    with pytest.raises(pycode.CodeLoadError):
        pycode.load_code(marshal.dumps([1, 2, 3]))


def test_summary_saves_large_constants(tmp_path):
    text, blobs = pycode.summarize(_code(), str(tmp_path), blob_min=64)
    assert "=== <module>.u" in text and "=== <module>.other" in text
    assert len(blobs) == 1 and os.path.getsize(blobs[0][0]) == 180
    assert "RETURN" in pycode.disassemble(_code())


def test_find_key_and_decrypt_payload():
    cands = pycode.find_key_nonce(_code())
    assert [(c.function, c.key, c.nonce) for c in cands] == [("<module>.u", KEY32, NONCE12)]
    fake_pe = b"MZ" + os.urandom(500)
    for ctr in (0, 1):
        enc = crypto.chacha20_xor(KEY32, NONCE12, fake_pe, ctr)
        cand, got_ctr, plain = pycode.decrypt_payload(enc, cands)
        assert plain == fake_pe and got_ctr == ctr
    assert pycode.decrypt_payload(os.urandom(100), cands) is None
