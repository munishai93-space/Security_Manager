"""Key providers: wrap/unwrap a per-secret data key (DEK) under a key-encryption key (KEK).

The KEK never touches the database. Two providers:
  * FileKeyProvider    - KEK files in a root-only directory on the server (AES-256-GCM).
  * TransitKeyProvider - OpenBao/Vault Transit: the KEK never leaves the vault.
Both fail closed with KeyUnavailable and never include key material in errors.
"""
import base64
import os
import re
import stat
from pathlib import Path
from typing import Protocol
from urllib.parse import urlparse

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_ID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
NONCE_LEN = 12


class KeyUnavailable(Exception):
    """Generic: key missing, unreadable, wrong, or vault unreachable."""


class KeyProvider(Protocol):
    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, str]: ...
    def unwrap(self, wrapped: bytes, key_id: str, aad: bytes) -> bytes: ...


class FileKeyProvider:
    def __init__(self, keyring_dir: str, active_key_id: str):
        if not _KEY_ID.match(active_key_id or ""):
            raise KeyUnavailable("invalid active key id")
        self._dir = Path(keyring_dir)
        self._active = active_key_id

    def _load(self, key_id: str) -> bytes:
        if not _KEY_ID.match(key_id or ""):
            raise KeyUnavailable("invalid key id")
        path = self._dir / f"{key_id}.key"
        try:
            if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise KeyUnavailable("key file permissions too open")
            kek = base64.b64decode(path.read_text().strip(), validate=True)
        except KeyUnavailable:
            raise
        except Exception:
            raise KeyUnavailable("key unavailable") from None
        if len(kek) != 32:
            raise KeyUnavailable("key unavailable")
        return kek

    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, str]:
        nonce = os.urandom(NONCE_LEN)
        return nonce + AESGCM(self._load(self._active)).encrypt(nonce, dek, aad), self._active

    def unwrap(self, wrapped: bytes, key_id: str, aad: bytes) -> bytes:
        kek = self._load(key_id)
        try:
            return AESGCM(kek).decrypt(wrapped[:NONCE_LEN], wrapped[NONCE_LEN:], aad)
        except (InvalidTag, ValueError):
            raise KeyUnavailable("unwrap failed") from None


class TransitKeyProvider:
    """Uses the Transit secrets engine API (OpenBao/Vault). The Transit key must be
    created with derived=true so the AAD is bound as the context."""

    def __init__(self, url: str, key_name: str, token: str,
                 client: httpx.Client | None = None):
        u = urlparse(url)
        local = u.hostname in ("localhost", "127.0.0.1", "::1")
        if not (u.scheme == "https" or (u.scheme == "http" and local)) or not key_name or not token:
            raise KeyUnavailable("invalid transit configuration")
        self._base = url.rstrip("/")
        self._name = key_name
        self._headers = {"X-Vault-Token": token}
        self._client = client or httpx.Client(timeout=5.0)

    def _call(self, op: str, payload: dict) -> dict:
        try:
            r = self._client.post(f"{self._base}/v1/transit/{op}/{self._name}",
                                  json=payload, headers=self._headers)
            r.raise_for_status()
            return r.json()["data"]
        except Exception:
            raise KeyUnavailable("transit unavailable") from None

    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, str]:
        data = self._call("encrypt", {"plaintext": base64.b64encode(dek).decode(),
                                      "context": base64.b64encode(aad).decode()})
        return data["ciphertext"].encode(), f"transit:{self._name}"

    def unwrap(self, wrapped: bytes, key_id: str, aad: bytes) -> bytes:
        if key_id != f"transit:{self._name}":
            raise KeyUnavailable("unknown key")
        data = self._call("decrypt", {"ciphertext": wrapped.decode(),
                                      "context": base64.b64encode(aad).decode()})
        return base64.b64decode(data["plaintext"])


def get_key_provider() -> KeyProvider:
    from app.core.config import get_settings
    s = get_settings()
    if s.key_provider == "transit":
        return TransitKeyProvider(s.transit_url, s.transit_key_name, s.transit_token)
    return FileKeyProvider(s.keyring_dir, s.active_key_id)
