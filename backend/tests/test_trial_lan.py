"""The trial's mutual-TLS helper: certificates are well formed and the listener really
refuses connections that lack a certificate signed by the trial CA."""
import hashlib
import http.server
import importlib.util
import ssl
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_spec = importlib.util.spec_from_file_location(
    "trial_lan", Path(__file__).resolve().parents[2] / "scripts" / "trial_lan.py")
trial_lan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(trial_lan)

NAMES = ["localhost", "127.0.0.1"]


def _pem_files(tmp_path, p12, password):
    key, cert, _ = pkcs12.load_key_and_certificates(p12.read_bytes(), password.encode())
    c, k = tmp_path / "c.pem", tmp_path / "k.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return cert, str(c), str(k)


def test_device_certificate_is_well_formed(tmp_path):
    ca_dir = tmp_path / "ca"
    p12, password, fp = trial_lan.issue_device_cert(ca_dir, "My Phone!")
    cert, _c, _k = _pem_files(tmp_path, p12, password)
    ca = x509.load_pem_x509_certificate((ca_dir / "ca.crt").read_bytes())
    assert hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest() == fp
    assert cert.issuer == ca.subject and p12.name.startswith("My-Phone")
    assert ExtendedKeyUsageOID.CLIENT_AUTH in cert.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage).value
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)   # present
    assert (ca_dir / "ca.key").stat().st_mode & 0o077 == 0 or __import__("os").name != "posix"
    with pytest.raises(ValueError):                                          # wrong import password
        pkcs12.load_key_and_certificates(p12.read_bytes(), b"wrong")


def test_two_devices_get_different_certificates(tmp_path):
    a = trial_lan.issue_device_cert(tmp_path / "ca", "Phone")
    b = trial_lan.issue_device_cert(tmp_path / "ca", "Phone")
    assert a[2] != b[2] and a[1] != b[1] and a[0] != b[0]


def test_server_certificate_covers_names_and_is_reissued_when_they_change(tmp_path):
    crt, _key = trial_lan.ensure_server_cert(tmp_path, NAMES)
    san = x509.load_pem_x509_certificate(crt.read_bytes()).extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    before = crt.read_bytes()
    assert trial_lan.ensure_server_cert(tmp_path, NAMES)[0].read_bytes() == before          # reused
    assert trial_lan.ensure_server_cert(tmp_path, NAMES + ["192.0.2.9"])[0].read_bytes() != before


def _handler(get_fp):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = get_fp(self).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    return H


@pytest.fixture()
def lan(tmp_path):
    ca_dir = tmp_path / "ca"
    ctx = trial_lan.make_ssl_context(ca_dir, NAMES)
    server = trial_lan.serve_lan(ctx, "127.0.0.1", 0, _handler)
    yield ca_dir, server.server_address[1]
    server.shutdown()
    server.server_close()


def _client(ca_dir, cert=None, key=None):
    c = ssl.create_default_context(cafile=str(ca_dir / "ca.crt"))
    if cert:
        c.load_cert_chain(cert, key)
    return httpx.Client(verify=c, trust_env=False, timeout=8)


def test_mtls_listener_refuses_without_or_with_wrong_certificate(lan, tmp_path):
    ca_dir, port = lan
    url = f"https://127.0.0.1:{port}/"
    with pytest.raises(httpx.HTTPError):
        _client(ca_dir).get(url)                                    # no certificate at all
    k = ec.generate_private_key(ec.SECP256R1())                     # self-made certificate
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rogue")])
    import datetime as dt
    now = dt.datetime.now(dt.timezone.utc)
    rogue = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
             .serial_number(1).not_valid_before(now - dt.timedelta(days=1))
             .not_valid_after(now + dt.timedelta(days=2)).sign(k, hashes.SHA256()))
    (tmp_path / "rc.pem").write_bytes(rogue.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "rk.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with pytest.raises(httpx.HTTPError):
        _client(ca_dir, str(tmp_path / "rc.pem"), str(tmp_path / "rk.pem")).get(url)


def test_mtls_listener_identifies_the_device_by_its_certificate_fingerprint(lan, tmp_path):
    ca_dir, port = lan
    p12, password, fp = trial_lan.issue_device_cert(ca_dir, "Laptop")
    _cert, c, k = _pem_files(tmp_path, p12, password)
    r = _client(ca_dir, c, k).get(f"https://127.0.0.1:{port}/")
    assert r.status_code == 200 and r.text == fp
