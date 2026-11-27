"""Envelope encryption for secret values: AES-256-GCM (cryptography library).

A fresh random 256-bit DEK and 96-bit nonce per version. The DEK is wrapped by the key
provider. The AAD binds ciphertext AND wrapped key to (secret id, version), so rows
cannot be swapped between secrets or versions.
"""
import os
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.vault.keys import KeyProvider, KeyUnavailable

ALGORITHM = "AES-256-GCM"
MAX_VALUE_BYTES = 64 * 1024


class DecryptionError(Exception):
    """Generic; never includes data."""


@dataclass
class Sealed:
    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    key_id: str
    algorithm: str = ALGORITHM


def aad_for(secret_id: uuid.UUID, version: int) -> bytes:
    return f"sm1|secret|{secret_id}|{version}".encode()


def seal(provider: KeyProvider, secret_id: uuid.UUID, version: int, plaintext: bytes) -> Sealed:
    if not plaintext or len(plaintext) > MAX_VALUE_BYTES:
        raise ValueError("invalid secret size")
    aad = aad_for(secret_id, version)
    dek, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    wrapped, key_id = provider.wrap(dek, aad)  # may raise KeyUnavailable
    return Sealed(ciphertext, nonce, wrapped, key_id)


def unseal(provider: KeyProvider, secret_id: uuid.UUID, version: int, row) -> bytes:
    aad = aad_for(secret_id, version)
    dek = provider.unwrap(bytes(row.wrapped_dek), row.key_id, aad)  # may raise KeyUnavailable
    try:
        return AESGCM(dek).decrypt(bytes(row.nonce), bytes(row.ciphertext), aad)
    except (InvalidTag, ValueError):
        raise DecryptionError("decryption failed") from None


def rewrap(provider: KeyProvider, secret_id: uuid.UUID, version: int, row) -> tuple[bytes, str]:
    """Re-wrap the DEK under the provider's current key (KEK rotation). Ciphertext unchanged."""
    aad = aad_for(secret_id, version)
    return provider.wrap(provider.unwrap(bytes(row.wrapped_dek), row.key_id, aad), aad)
