import base64
import os
import uuid
from types import SimpleNamespace

import httpx
import pytest

from app.vault import crypto
from app.vault.keys import FileKeyProvider, KeyUnavailable, TransitKeyProvider

PLAIN = b"FAKE-NOT-A-REAL-SECRET-123"


def make_key(dir_, key_id, mode=0o600, raw=None):
    path = dir_ / f"{key_id}.key"
    path.write_text(base64.b64encode(raw or os.urandom(32)).decode())  # ephemeral test key
    path.chmod(mode)


@pytest.fixture()
def ring(tmp_path):
    make_key(tmp_path, "k1")
    return tmp_path


def row(s: crypto.Sealed):
    return SimpleNamespace(**s.__dict__)


def test_roundtrip_and_no_plaintext_in_stored_bytes(ring):
    p, sid = FileKeyProvider(str(ring), "k1"), uuid.uuid4()
    s = crypto.seal(p, sid, 1, PLAIN)
    assert crypto.unseal(p, sid, 1, row(s)) == PLAIN
    assert PLAIN not in s.ciphertext + s.nonce + s.wrapped_dek
    assert s.algorithm == "AES-256-GCM" and s.key_id == "k1"


def test_fresh_nonce_and_dek_each_time(ring):
    p, sid = FileKeyProvider(str(ring), "k1"), uuid.uuid4()
    a, b = crypto.seal(p, sid, 1, PLAIN), crypto.seal(p, sid, 1, PLAIN)
    assert a.nonce != b.nonce and a.ciphertext != b.ciphertext and a.wrapped_dek != b.wrapped_dek


def test_aad_binds_secret_and_version(ring):
    p, sid = FileKeyProvider(str(ring), "k1"), uuid.uuid4()
    s = crypto.seal(p, sid, 1, PLAIN)
    for other_id, ver in ((uuid.uuid4(), 1), (sid, 2)):  # swapped rows must not decrypt
        with pytest.raises((KeyUnavailable, crypto.DecryptionError)):
            crypto.unseal(p, other_id, ver, row(s))


def test_tampered_ciphertext_detected(ring):
    p, sid = FileKeyProvider(str(ring), "k1"), uuid.uuid4()
    s = crypto.seal(p, sid, 1, PLAIN)
    s.ciphertext = bytes([s.ciphertext[0] ^ 1]) + s.ciphertext[1:]
    with pytest.raises(crypto.DecryptionError):
        crypto.unseal(p, sid, 1, row(s))


def test_size_limits(ring):
    p = FileKeyProvider(str(ring), "k1")
    with pytest.raises(ValueError):
        crypto.seal(p, uuid.uuid4(), 1, b"")
    with pytest.raises(ValueError):
        crypto.seal(p, uuid.uuid4(), 1, b"x" * (crypto.MAX_VALUE_BYTES + 1))


def test_key_unavailable_fails_closed(ring, tmp_path_factory):
    sid = uuid.uuid4()
    s = crypto.seal(FileKeyProvider(str(ring), "k1"), sid, 1, PLAIN)
    (ring / "k1.key").unlink()
    with pytest.raises(KeyUnavailable) as e:
        crypto.unseal(FileKeyProvider(str(ring), "k1"), sid, 1, row(s))
    assert PLAIN.decode() not in str(e.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_open_permissions_and_bad_keys_rejected(tmp_path):
    make_key(tmp_path, "open", mode=0o644)
    make_key(tmp_path, "short", raw=b"x" * 16)
    (tmp_path / "junk.key").write_text("not base64!!")
    (tmp_path / "junk.key").chmod(0o600)
    for kid in ("open", "short", "junk", "missing", "../etc/passwd", ""):
        with pytest.raises(KeyUnavailable):
            FileKeyProvider(str(tmp_path), kid if kid else "x").wrap(b"d" * 32, b"aad")


def test_kek_rotation_rewrap(tmp_path):
    make_key(tmp_path, "k1")
    sid = uuid.uuid4()
    s = crypto.seal(FileKeyProvider(str(tmp_path), "k1"), sid, 1, PLAIN)
    make_key(tmp_path, "k2")
    new = FileKeyProvider(str(tmp_path), "k2")
    assert crypto.unseal(new, sid, 1, row(s)) == PLAIN  # old key id still honoured
    r = row(s)
    r.wrapped_dek, r.key_id = crypto.rewrap(new, sid, 1, r)
    assert r.key_id == "k2" and r.ciphertext == s.ciphertext
    (tmp_path / "k1.key").unlink()  # old KEK can now be retired
    assert crypto.unseal(new, sid, 1, r) == PLAIN


# ---- Transit (OpenBao/Vault) provider, against a fake in-process server -----------------
def fake_vault(fail=False):
    def handler(request: httpx.Request) -> httpx.Response:
        if fail:
            return httpx.Response(500)
        assert request.headers["x-vault-token"] == "fake-test-token"
        import json
        body = json.loads(request.content)
        ctx = body["context"]
        if request.url.path.startswith("/v1/transit/encrypt/"):
            return httpx.Response(200, json={"data": {"ciphertext": f"vault:v1:{ctx}:{body['plaintext']}"}})
        _, _, c, pt = body["ciphertext"].split(":")
        if c != ctx:
            return httpx.Response(400)
        return httpx.Response(200, json={"data": {"plaintext": pt}})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_transit_roundtrip_and_aad_context():
    p = TransitKeyProvider("https://vault.example.internal:8200", "sm", "fake-test-token", fake_vault())
    sid = uuid.uuid4()
    s = crypto.seal(p, sid, 1, PLAIN)
    assert s.key_id == "transit:sm" and crypto.unseal(p, sid, 1, row(s)) == PLAIN
    with pytest.raises(KeyUnavailable):
        crypto.unseal(p, uuid.uuid4(), 1, row(s))


def test_transit_failure_and_config_checks():
    bad = TransitKeyProvider("https://v.example", "sm", "fake-test-token", fake_vault(fail=True))
    with pytest.raises(KeyUnavailable):
        bad.wrap(b"d" * 32, b"aad")
    for url in ("http://vault.example.com", "ftp://x", ""):
        with pytest.raises(KeyUnavailable):
            TransitKeyProvider(url, "sm", "t")
    TransitKeyProvider("http://127.0.0.1:8200", "sm", "t")  # plain http only for localhost
