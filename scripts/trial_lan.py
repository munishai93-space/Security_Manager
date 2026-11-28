"""TRIAL ONLY: real mutual TLS on your local network, so a second physical device
(phone / other PC) can be tried without weakening the device-trust rule.

* A throwaway trial CA (in the git-ignored trial folder) signs a server certificate and one
  client certificate (.p12) per device you issue.
* The LAN proxy only completes a connection for a client certificate signed by that CA, then
  passes the certificate's SHA-256 fingerprint to the app, exactly like the production proxy.
Everything here is for a trial on a network you trust. The CA private key sits on disk
unprotected in the trial folder: in production the CA stays offline (see docs/DEPLOYMENT.md).
"""
import hashlib
import http.server
import ipaddress
import re
import secrets
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DAY = timedelta(days=1)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_key(path: Path, key) -> None:
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    path.write_bytes(pem)
    try:
        path.chmod(0o600)
    except OSError:
        pass  # Windows: file permissions work differently


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def ensure_ca(ca_dir: Path):
    """Create (first time) or load the trial CA. Returns (key, certificate)."""
    ca_dir.mkdir(parents=True, exist_ok=True)
    key_p, crt_p = ca_dir / "ca.key", ca_dir / "ca.crt"
    if key_p.exists() and crt_p.exists():
        return (serialization.load_pem_private_key(key_p.read_bytes(), None),
                x509.load_pem_x509_certificate(crt_p.read_bytes()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name("Security Manager TRIAL CA"))
            .issuer_name(_name("Security Manager TRIAL CA")).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(_now() - DAY)
            .not_valid_after(_now() + 5 * 365 * DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    _write_key(key_p, key)
    crt_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert


def lan_names(extra: str = "") -> list[str]:
    """Names/IPs the server certificate must cover: this PC's LAN address, hostname, localhost."""
    names = ["localhost", "127.0.0.1", socket.gethostname()]
    try:  # the address other devices use; a UDP 'connect' sends no packets
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        names.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    names += [n.strip() for n in extra.split(",") if n.strip()]
    seen: list[str] = []
    for n in names:
        if n and n not in seen:
            seen.append(n)
    return seen


def ensure_server_cert(ca_dir: Path, names: list[str]) -> tuple[Path, Path]:
    """Server certificate for these names, re-issued when the names change (e.g. new Wi-Fi)."""
    ca_key, ca_cert = ensure_ca(ca_dir)
    crt_p, key_p, names_p = ca_dir / "server.crt", ca_dir / "server.key", ca_dir / "server.names"
    if crt_p.exists() and key_p.exists() and names_p.exists() and names_p.read_text() == "\n".join(names):
        return crt_p, key_p
    key = ec.generate_private_key(ec.SECP256R1())
    san = []
    for n in names:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            san.append(x509.DNSName(n))
    cert = (x509.CertificateBuilder().subject_name(_name(names[0])).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - DAY).not_valid_after(_now() + 300 * DAY)
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    _write_key(key_p, key)
    crt_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    names_p.write_text("\n".join(names))
    return crt_p, key_p


def issue_device_cert(ca_dir: Path, device_name: str) -> tuple[Path, str, str]:
    """Issue a client certificate for one device. Returns (.p12 path, import password, fingerprint)."""
    ca_key, ca_cert = ensure_ca(ca_dir)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", device_name).strip("-")[:40] or "device"
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(safe)).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - DAY).not_valid_after(_now() + 300 * DAY)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False,
                                         content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    password = secrets.token_urlsafe(9)
    # Compatibility encryption (3DES/SHA-1) so Windows, Android, iOS and macOS can all import it.
    # It only protects the file in transit to the device; the certificate itself is a trial one.
    enc = (serialization.PrivateFormat.PKCS12.encryption_builder()
           .kdf_rounds(20000).key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
           .hmac_hash(hashes.SHA1()).build(password.encode()))
    out_dir = ca_dir / "devices"
    out_dir.mkdir(exist_ok=True)
    p12 = out_dir / f"{safe}-{secrets.token_hex(2)}.p12"
    p12.write_bytes(pkcs12.serialize_key_and_certificates(safe.encode(), key, cert, None, enc))
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return p12, password, fp


def make_ssl_context(ca_dir: Path, names: list[str]) -> ssl.SSLContext:
    crt, key = ensure_server_cert(ca_dir, names)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(crt), str(key))
    ctx.load_verify_locations(str(ca_dir / "ca.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED          # no certificate signed by our CA = no connection
    return ctx


def serve_lan(ctx: ssl.SSLContext, host: str, port: int, make_handler) -> http.server.ThreadingHTTPServer:
    """Start the mTLS listener in a thread. `make_handler(get_fingerprint)` builds the request handler."""

    class TLSServer(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):
            sock, addr = super().get_request()
            sock.settimeout(15)
            # Handshake happens in the per-connection thread (below), never in the accept loop.
            return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

        def handle_error(self, request, client_address):
            pass  # scanners / wrong certificates are normal; no noisy tracebacks

    def peer_fingerprint(handler) -> str:
        der = handler.connection.getpeercert(binary_form=True)
        return hashlib.sha256(der).hexdigest() if der else ""

    base = make_handler(peer_fingerprint)

    class Handler(base):
        def setup(self):
            self._tls_ok = True
            try:
                self.request.do_handshake()
            except (ssl.SSLError, OSError):
                self._tls_ok = False
            super().setup()

        def handle(self):
            if self._tls_ok:
                super().handle()

    server = TLSServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
