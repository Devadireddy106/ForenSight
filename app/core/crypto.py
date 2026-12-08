"""AES-256-GCM envelope encryption, key wrapping, SHA-256 hashing, and secure wipe."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_DEK_AAD = b"forensight-dek-wrap-v1"
_BLOB_MAGIC = b"FSENC1\x00\x00"
_NONCE_LEN = 12


def compute_sha256(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def generate_data_key() -> bytes:
    """Generate a fresh 256-bit (32-byte) per-case Data Encryption Key (DEK)."""
    return os.urandom(32)


def wrap_data_key(dek: bytes, master_key: bytes) -> str:
    """Encrypt a 32-byte DEK with the master key using AES-256-GCM."""
    if len(dek) != 32 or len(master_key) != 32:
        raise ValueError("Both DEK and master key must be 32 bytes")
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(master_key).encrypt(nonce, dek, _DEK_AAD)
    return base64.b64encode(nonce + ct).decode("ascii")


def unwrap_data_key(wrapped_b64: str, master_key: bytes) -> bytes:
    """Decrypt a wrapped per-case DEK using the master key."""
    if len(master_key) != 32:
        raise ValueError("Master key must be 32 bytes")
    raw = base64.b64decode(wrapped_b64.encode("ascii"))
    if len(raw) < _NONCE_LEN + 16:
        raise ValueError("Wrapped DEK payload is malformed")
    nonce, ct = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
    return AESGCM(master_key).decrypt(nonce, ct, _DEK_AAD)


def encrypt_evidence(plaintext: bytes, dek: bytes, aad: bytes = b"") -> bytes:
    """Encrypt raw evidence bytes with AES-256-GCM and a format magic header."""
    if len(dek) != 32:
        raise ValueError("DEK must be 32 bytes")
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return _BLOB_MAGIC + nonce + ct


def decrypt_evidence(blob: bytes, dek: bytes, aad: bytes = b"") -> bytes:
    """Decrypt an AES-256-GCM encrypted evidence blob."""
    if len(dek) != 32:
        raise ValueError("DEK must be 32 bytes")
    header_len = len(_BLOB_MAGIC) + _NONCE_LEN
    if len(blob) < header_len + 16 or not blob.startswith(_BLOB_MAGIC):
        raise ValueError("Encrypted evidence blob header is invalid or corrupted")
    nonce = blob[len(_BLOB_MAGIC) : header_len]
    ct = blob[header_len:]
    return AESGCM(dek).decrypt(nonce, ct, aad)


def secure_delete_file(path: Path) -> None:
    """Overwrite an encrypted evidence file before unlinking it from disk."""
    if not path.exists() or not path.is_file():
        return
    size = path.stat().st_size
    if size > 0:
        with path.open("r+b") as fh:
            fh.seek(0)
            fh.write(b"\x00" * min(size, 1024 * 1024))
            if size > 1024 * 1024:
                remaining = size - 1024 * 1024
                chunk = b"\x00" * 65536
                while remaining > 0:
                    write_len = min(remaining, len(chunk))
                    fh.write(chunk[:write_len])
                    remaining -= write_len
            fh.flush()
            os.fsync(fh.fileno())
    path.unlink(missing_ok=True)
