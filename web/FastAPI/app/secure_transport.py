"""Application-layer AES-GCM transport envelopes for the public API.

This supplements TLS during a staged rollout. It does not hide the server IP,
HTTP method, or request path; public Web traffic must still move to HTTPS.
"""

from __future__ import annotations

import base64
import binascii
import os
import tempfile
from base64 import b64encode
from pathlib import Path
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


VERSION = "v1"
KEY_HEADER = b"x-nkamg-encrypted-key"
NONCE_HEADER = b"x-nkamg-encrypted-nonce"
TAG_HEADER = b"x-nkamg-encrypted-tag"
METADATA_HEADER = b"x-nkamg-encrypted-metadata"
METADATA_NONCE_HEADER = b"x-nkamg-encrypted-metadata-nonce"
MARKER_HEADER = b"x-nkamg-encrypted"
RESPONSE_NONCE_HEADER = b"x-nkamg-response-nonce"
RESPONSE_TAG_HEADER = b"x-nkamg-response-tag"
SENSITIVE_HEADERS = (
    b"x-detection-id", b"x-expected-sha256", b"x-client-id", b"x-csrf-token", b"authorization",
)
CHUNK_SIZE = 1024 * 1024
TAG_SIZE = 16


class TransportError(ValueError):
    """The encrypted envelope is malformed or failed authentication."""


def _decode_header(value: str | bytes, label: str) -> bytes:
    try:
        raw = value.decode("ascii") if isinstance(value, bytes) else value
        return base64.b64decode(raw, validate=True)
    except (UnicodeDecodeError, binascii.Error, ValueError) as exc:
        raise TransportError(f"invalid {label}") from exc


def unwrap_session_key(private_key_pem: bytes, wrapped_key: str | bytes) -> bytes:
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise TransportError("unsupported private key")
        key = private_key.decrypt(
            _decode_header(wrapped_key, "encrypted key"),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )
    except TransportError:
        raise
    except Exception as exc:
        raise TransportError("unable to unwrap session key") from exc
    if len(key) != 32:
        raise TransportError("invalid session key length")
    return key


def load_private_key(path: str | Path) -> bytes:
    """Read the private key from a separately provisioned server-side file."""
    try:
        key_path = Path(path)
        if os.name != "nt" and key_path.stat().st_mode & 0o077:
            raise TransportError("private key permissions must be owner-only")
        return key_path.read_bytes()
    except TransportError:
        raise
    except OSError as exc:
        raise TransportError("transport private key is unavailable") from exc


def encrypt_stream(source: BinaryIO, target: BinaryIO, key: bytes, nonce: bytes,
                   aad: bytes = b"") -> tuple[int, bytes]:
    if len(key) != 32 or len(nonce) != 12:
        raise TransportError("invalid AES-GCM key or nonce")
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(aad)
    total = 0
    while chunk := source.read(CHUNK_SIZE):
        encrypted = encryptor.update(chunk)
        target.write(encrypted)
        total += len(encrypted)
    final = encryptor.finalize()
    target.write(final)
    return total + len(final), encryptor.tag


def decrypt_stream(source: BinaryIO, target: BinaryIO, key: bytes, nonce: bytes,
                   tag: bytes, aad: bytes = b"") -> int:
    if len(key) != 32 or len(nonce) != 12:
        raise TransportError("invalid AES-GCM key or nonce")
    if len(tag) != TAG_SIZE:
        raise TransportError("invalid authentication tag")
    source.seek(0)
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    decryptor.authenticate_additional_data(aad)
    total = 0
    while chunk := source.read(CHUNK_SIZE):
        plain = decryptor.update(chunk)
        target.write(plain)
        total += len(plain)
    try:
        final = decryptor.finalize()
    except Exception as exc:
        raise TransportError("encrypted body authentication failed") from exc
    target.write(final)
    return total + len(final)


def response_nonce() -> bytes:
    return os.urandom(12)


def encode_header(value: bytes) -> str:
    return b64encode(value).decode("ascii")


def public_key_pem(private_key_pem: bytes) -> bytes:
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise TransportError("unsupported private key")
        return private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except TransportError:
        raise
    except Exception as exc:
        raise TransportError("unable to load transport key") from exc


def wrap_session_key(public_key_pem_bytes: bytes, session_key: bytes) -> str:
    try:
        public_key = serialization.load_pem_public_key(public_key_pem_bytes)
        if not isinstance(public_key, rsa.RSAPublicKey) or len(session_key) != 32:
            raise TransportError("invalid public key or session key")
        wrapped = public_key.encrypt(
            session_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )
        return encode_header(wrapped)
    except TransportError:
        raise
    except Exception as exc:
        raise TransportError("unable to wrap session key") from exc


def temporary_file():
    """Create a disk-backed temporary file suitable for large upload bodies."""
    return tempfile.TemporaryFile(mode="w+b")
