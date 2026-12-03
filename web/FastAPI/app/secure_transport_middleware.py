"""Optional, bounded-memory application-layer envelope for sensitive API routes.

Each request uses a fresh AES-256-GCM key wrapped to TXY's RSA public key.
The matching response is encrypted with that request key. TLS remains required
for production because this layer cannot hide the destination IP or protect the
web page and public key from an active HTTP man-in-the-middle.
"""

from __future__ import annotations

import base64
import json
import tempfile

from starlette.types import ASGIApp, Message, Receive, Scope, Send
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.secure_transport import (
    KEY_HEADER,
    MARKER_HEADER,
    METADATA_HEADER,
    METADATA_NONCE_HEADER,
    NONCE_HEADER,
    RESPONSE_TAG_HEADER,
    RESPONSE_NONCE_HEADER,
    SENSITIVE_HEADERS,
    TAG_HEADER,
    TransportError,
    encrypt_stream,
    load_private_key,
    public_key_pem,
    response_nonce,
    unwrap_session_key,
)


PUBLIC_ROUTES = {b"/health", b"/model-health", b"/transport/public-key"}
SENSITIVE_PREFIXES = (
    b"/detect", b"/api/v1/detect", b"/sample-search", b"/dga", b"/url",
)


def _header(scope: Scope, name: bytes) -> bytes | None:
    return next((value for key, value in scope.get("headers", ()) if key.lower() == name), None)


def _with_headers(scope: Scope, updates: dict[bytes, bytes], remove: set[bytes] = frozenset()) -> Scope:
    headers = [(key, value) for key, value in scope.get("headers", ()) if key.lower() not in remove]
    headers.extend(updates.items())
    copy = dict(scope)
    copy["headers"] = headers
    return copy


class SecureTransportMiddleware:
    """Decrypt authenticated request bodies and encrypt JSON/API responses."""

    def __init__(self, app: ASGIApp, *, enabled: bool, required: bool, private_key_path: str):
        self.app = app
        self.enabled = enabled
        self.required = required
        self.private_key_path = private_key_path

    def _sensitive(self, path: bytes) -> bool:
        if path.startswith(b"/detect/tasks/") and path.endswith(b"/leave"):
            return False
        return any(path.startswith(prefix) for prefix in SENSITIVE_PREFIXES)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "").encode("utf-8")
        marker = _header(scope, MARKER_HEADER)
        is_secure = marker == b"v1"
        if not self.enabled:
            if self.required and self._sensitive(path) and path not in PUBLIC_ROUTES:
                await self._plain_error(scope, send, 426, b"encrypted transport required")
                return
            if is_secure:
                await self._plain_error(scope, send, 503, b"encrypted transport is disabled")
                return
            await self.app(scope, receive, send)
            return
        if not is_secure:
            if self.required and self._sensitive(path) and path not in PUBLIC_ROUTES:
                await self._plain_error(scope, send, 426, b"encrypted transport required")
                return
            await self.app(scope, receive, send)
            return

        plain_body = None
        restored_metadata: dict[bytes, bytes] = {}
        try:
            wrapped_key = _header(scope, KEY_HEADER)
            if not wrapped_key:
                raise TransportError("missing encrypted key")
            private_key = load_private_key(self.private_key_path)
            key = unwrap_session_key(private_key, wrapped_key)
            metadata_header = _header(scope, METADATA_HEADER)
            metadata_nonce_header = _header(scope, METADATA_NONCE_HEADER)
            if bool(metadata_header) != bool(metadata_nonce_header):
                raise TransportError("incomplete encrypted metadata")
            for sensitive_name in SENSITIVE_HEADERS:
                if _header(scope, sensitive_name) is not None:
                    raise TransportError("sensitive metadata was sent in plaintext")
            if metadata_header:
                from app.secure_transport import _decode_header
                metadata_nonce = _decode_header(metadata_nonce_header, "metadata nonce")
                sealed_metadata = _decode_header(metadata_header, "encrypted metadata")
                if len(metadata_nonce) != 12 or len(sealed_metadata) < 16:
                    raise TransportError("invalid encrypted metadata")
                plain_metadata = AESGCM(key).decrypt(
                    metadata_nonce, sealed_metadata,
                    b"META\n" + scope["method"].encode("ascii") + b"\n" + path,
                )
                values = json.loads(plain_metadata.decode("utf-8"))
                allowed_metadata = {name.decode("ascii") for name in SENSITIVE_HEADERS}
                if not isinstance(values, dict) or set(values) - allowed_metadata:
                    raise TransportError("invalid encrypted metadata object")
                for name in SENSITIVE_HEADERS:
                    value = values.get(name.decode("ascii"))
                    if value is not None:
                        if not isinstance(value, str) or "\r" in value or "\n" in value:
                            raise TransportError("invalid sensitive metadata value")
                        restored_metadata[name] = value.encode("utf-8")
            nonce_header = _header(scope, NONCE_HEADER)
            tag_header = _header(scope, TAG_HEADER)
            decryptor = None
            if nonce_header or tag_header:
                if not nonce_header or not tag_header:
                    raise TransportError("missing encrypted body metadata")
                from app.secure_transport import _decode_header
                nonce = _decode_header(nonce_header, "encrypted nonce")
                tag = _decode_header(tag_header, "encrypted tag")
                if len(nonce) != 12 or len(tag) != 16:
                    raise TransportError("invalid encrypted body metadata")
                decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
                decryptor.authenticate_additional_data(scope["method"].encode("ascii") + b"\n" + path)
            plain_body = tempfile.TemporaryFile(mode="w+b")
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    raise TransportError("request disconnected")
                if message["type"] != "http.request":
                    continue
                encrypted_chunk = message.get("body", b"")
                if encrypted_chunk:
                    if decryptor is None:
                        raise TransportError("encrypted body metadata is missing")
                    plain_body.write(decryptor.update(encrypted_chunk))
                if not message.get("more_body", False):
                    break
            if decryptor is not None:
                try:
                    plain_body.write(decryptor.finalize())
                except Exception as exc:
                    raise TransportError("encrypted body authentication failed") from exc
            plain_body.seek(0, 2)
            plain_size = plain_body.tell()
            plain_body.seek(0)
        except TransportError:
            if plain_body:
                plain_body.close()
            await self._plain_error(scope, send, 400, b"invalid encrypted request")
            return
        except OSError:
            if plain_body:
                plain_body.close()
            await self._plain_error(scope, send, 503, b"encrypted transport unavailable")
            return

        stripped = {MARKER_HEADER, KEY_HEADER, NONCE_HEADER, TAG_HEADER,
                    METADATA_HEADER, METADATA_NONCE_HEADER, *SENSITIVE_HEADERS}
        updates = {b"content-length": str(plain_size).encode("ascii")}
        updates.update(restored_metadata)
        inner_scope = _with_headers(scope, updates, stripped | {b"content-length"})

        async def plaintext_receive() -> Message:
            chunk = plain_body.read(1024 * 1024)
            if chunk:
                return {"type": "http.request", "body": chunk, "more_body": plain_body.tell() < plain_size}
            return {"type": "http.request", "body": b"", "more_body": False}

        response_start: Message | None = None
        response_body = tempfile.TemporaryFile(mode="w+b")

        async def capture_response(message: Message) -> None:
            nonlocal response_start
            if message["type"] == "http.response.start":
                response_start = message
            elif message["type"] == "http.response.body":
                response_body.write(message.get("body", b""))

        try:
            await self.app(inner_scope, plaintext_receive, capture_response)
            if response_start is None:
                raise RuntimeError("ASGI app did not start a response")
            status = response_start["status"]
            response_body.seek(0)
            encrypted_response = tempfile.TemporaryFile(mode="w+b")
            response_iv = response_nonce()
            encrypted_size, response_tag = encrypt_stream(
                response_body, encrypted_response, key, response_iv,
                aad=b"RESPONSE\n" + str(status).encode("ascii") + b"\n" + path,
            )
            encrypted_response.seek(0, 2)
            encrypted_size = encrypted_response.tell()
            encrypted_response.seek(0)
            out_headers = [(key, value) for key, value in response_start.get("headers", ())
                           if key.lower() not in {b"content-length", b"content-type", b"content-encoding"}]
            out_headers.extend([
                (b"content-type", b"application/octet-stream"),
                (b"content-length", str(encrypted_size).encode("ascii")),
                (b"x-nkamg-encrypted", b"v1"),
                (RESPONSE_NONCE_HEADER, base64.b64encode(response_iv)),
                (RESPONSE_TAG_HEADER, base64.b64encode(response_tag)),
            ])
            await send({**response_start, "headers": out_headers})
            while chunk := encrypted_response.read(1024 * 1024):
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            encrypted_response.close()
        finally:
            plain_body.close()
            response_body.close()

    def public_key(self) -> bytes:
        return public_key_pem(load_private_key(self.private_key_path))

    @staticmethod
    async def _plain_error(scope: Scope, send: Send, status: int, body: bytes) -> None:
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                (b"content-length", str(len(body)).encode("ascii"))]})
        await send({"type": "http.response.body", "body": body, "more_body": False})
