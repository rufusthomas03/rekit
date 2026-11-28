import pytest

from rekit import crypto


@pytest.mark.parametrize("key,plain,cipher_hex", [
    (b"Key", b"Plaintext", "bbf316e8d940af0ad3"),
    (b"Wiki", b"pedia", "1021bf0420"),
    (b"Secret", b"Attack at dawn", "45a01f645fc35b383552544b9bf5"),
])
def test_rc4_known_vectors(key, plain, cipher_hex):
    assert crypto.rc4(key, plain).hex() == cipher_hex
    assert crypto.rc4(key, bytes.fromhex(cipher_hex)) == plain


def test_rc4_rejects_empty_key():
    with pytest.raises(ValueError):
        crypto.rc4(b"", b"x")


def test_chacha20_block_rfc7539_vector():
    # RFC 7539 section 2.3.2
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    assert crypto.chacha20_block(key, nonce, 1)[:16].hex() == "10f1e7e4d13b5915500fdd1fa32071c4"


@pytest.mark.parametrize("counter", [0, 1, 7])
def test_chacha20_pure_and_fast_paths_agree(counter):
    key, nonce = bytes(range(32)), bytes(range(12))
    data = bytes(range(256)) * 3
    ref = bytes(a ^ b for a, b in zip(data, crypto._py_keystream(key, nonce, len(data), counter), strict=True))
    assert crypto.chacha20_xor(key, nonce, data, counter) == ref
    assert crypto.chacha20_xor(key, nonce, ref, counter) == data


def test_chacha20_bad_sizes():
    with pytest.raises(ValueError):
        crypto.chacha20_block(b"short", bytes(12), 0)


@pytest.mark.parametrize("text,expected", [
    ("aGVsbG8=", b"hello"), ("aGVsbG8", b"hello"), (b" aGVs\nbG8= ", b"hello"), ("", b""),
])
def test_b64decode_lenient(text, expected):
    assert crypto.b64decode_lenient(text) == expected


def test_b64decode_lenient_rejects_garbage():
    with pytest.raises(ValueError):
        crypto.b64decode_lenient("not base64!!")


def test_printable_ratio():
    assert crypto.printable_ratio(b"hello\n") == 1.0
    assert crypto.printable_ratio(b"\x00\x01ab") == 0.5
    assert crypto.printable_ratio(b"") == 0.0
