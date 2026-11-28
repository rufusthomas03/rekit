import base64
import hashlib
import os
import sqlite3

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from rekit.creds import CredsError, decrypt_value, load_key, read_cookies, read_logins  # noqa: E402

KEY = bytes(range(32))


def _enc(prefix: bytes, plain: bytes, key=KEY) -> bytes:
    nonce = os.urandom(12)
    return prefix + nonce + AESGCM(key).encrypt(nonce, plain, None)


def _login_db(path, rows):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB)")
    con.executemany("INSERT INTO logins VALUES (?,?,?)", rows)
    con.commit()
    con.close()


@pytest.mark.parametrize("fmt", ["b64raw", "b64hex", "hex", "raw"])
def test_load_key_formats(tmp_path, fmt):
    data = {"b64raw": base64.b64encode(KEY), "b64hex": base64.b64encode(KEY.hex().encode()),
            "hex": KEY.hex().encode() + b"\n", "raw": KEY}[fmt]
    p = tmp_path / "k.txt"
    p.write_bytes(data)
    assert load_key(str(p)) == KEY


def test_load_key_rejects_bad(tmp_path):
    p = tmp_path / "k.txt"
    p.write_bytes(base64.b64encode(b"too short"))
    with pytest.raises(CredsError):
        load_key(str(p))


def test_logins_v10_v20_wrong_key_and_evidence_untouched(tmp_path):
    db = tmp_path / "Login Data"
    _login_db(str(db), [("https://a.example/", "alice", _enc(b"v20", b"Secret123!")),
                        ("https://b.example/", "bob", _enc(b"v10", b"hunter2")),
                        ("https://c.example/", "carol", _enc(b"v20", b"other", key=os.urandom(32)))])
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    rows = read_logins(str(db), KEY)
    assert [(r.username, r.version, r.password) for r in rows] == [
        ("alice", "v20", "Secret123!"), ("bob", "v10", "hunter2"), ("carol", "v20", None)]
    assert "wrong key" in rows[2].error
    assert rows[0].shown(False) == "S********!" and rows[0].shown(True) == "Secret123!"
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    assert all(r.error == "no key" for r in read_logins(str(db), None))


def test_cookies_strip_v20_host_hash(tmp_path):
    db = tmp_path / "Cookies"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, encrypted_value BLOB, value TEXT)")
    host = ".example.com"
    con.executemany("INSERT INTO cookies VALUES (?,?,?,?)", [
        (host, "sid", _enc(b"v20", hashlib.sha256(host.encode()).digest() + b"abc123"), ""),
        (host, "pref", _enc(b"v10", b"dark"), ""),
        (host, "plain", b"", "visible")])
    con.commit()
    con.close()
    vals = [(c.name, c.value) for c in read_cookies(str(db), KEY)]
    assert vals == [("sid", "abc123"), ("pref", "dark"), ("plain", "visible")]


def test_decrypt_value_errors():
    with pytest.raises(CredsError):
        decrypt_value(b"\x01\x00\x00\x00DPAPI blob", KEY)
    with pytest.raises(CredsError):
        decrypt_value(b"v10short", KEY)


def test_not_a_login_db(tmp_path):
    db = tmp_path / "x"
    sqlite3.connect(str(db)).execute("CREATE TABLE t (a)").connection.commit()
    with pytest.raises(CredsError):
        read_logins(str(db), KEY)
