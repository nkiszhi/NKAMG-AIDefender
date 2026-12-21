import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.secure_transport import public_key_pem
from app.secure_transport_middleware import SecureTransportMiddleware


class SecureTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.private_pem = cls.private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.public_pem = public_key_pem(cls.private_pem)
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.key_path = Path(cls.temp_dir.name) / 'transport.pem'
        cls.key_path.write_bytes(cls.private_pem)
        if os.name != 'nt':
            cls.key_path.chmod(0o600)

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def make_app(self, *, enabled=True, required=False):
        app = FastAPI()

        @app.post('/api/v1/detect')
        async def detect(request: Request):
            return JSONResponse({
                'received': await request.body() == b'sample payload',
                'task_id': request.headers.get('x-detection-id'),
                'expected_sha256': request.headers.get('x-expected-sha256'),
                'csrf_token': request.headers.get('x-csrf-token'),
            })

        @app.post('/detect/tasks/leave')
        async def leave(request: Request):
            return JSONResponse({'task_id': (await request.json())['task_id']})

        app.add_middleware(SecureTransportMiddleware, enabled=enabled, required=required,
                           private_key_path=str(self.key_path))
        return TestClient(app)

    def encrypted_request(self, method='POST', path='/api/v1/detect', body=b'sample payload'):
        session_key = os.urandom(32)
        nonce = os.urandom(12)
        wrapped = self.private_key.public_key().encrypt(
            session_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        ciphertext = AESGCM(session_key).encrypt(nonce, body, method.encode() + b'\n' + path.encode())
        metadata = {
            'x-detection-id': 'a' * 32,
            'x-expected-sha256': 'b' * 64,
            'x-csrf-token': 'session-csrf-token',
        }
        metadata_nonce = os.urandom(12)
        metadata_sealed = AESGCM(session_key).encrypt(
            metadata_nonce, json.dumps(metadata).encode(),
            b'META\n' + method.encode() + b'\n' + path.encode(),
        )
        headers = {
            'X-NKAMG-Encrypted': 'v1',
            'X-NKAMG-Encrypted-Key': base64.b64encode(wrapped).decode(),
            'X-NKAMG-Encrypted-Nonce': base64.b64encode(nonce).decode(),
            'X-NKAMG-Encrypted-Tag': base64.b64encode(ciphertext[-16:]).decode(),
            'X-NKAMG-Encrypted-Metadata': base64.b64encode(metadata_sealed).decode(),
            'X-NKAMG-Encrypted-Metadata-Nonce': base64.b64encode(metadata_nonce).decode(),
        }
        return session_key, headers, ciphertext

    def test_decrypts_request_and_encrypts_response(self):
        client = self.make_app()
        key, headers, sealed = self.encrypted_request()
        headers['X-NKAMG-Encrypted-Tag'] = base64.b64encode(sealed[-16:]).decode()
        ciphertext = sealed[:-16]
        response = client.post('/api/v1/detect', content=ciphertext, headers=headers)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.headers['x-nkamg-encrypted'], 'v1')
        nonce = base64.b64decode(response.headers['x-nkamg-response-nonce'])
        tag = base64.b64decode(response.headers['x-nkamg-response-tag'])
        plain = AESGCM(key).decrypt(nonce, response.content + tag,
                                    b'RESPONSE\n200\n/api/v1/detect')
        self.assertEqual(json.loads(plain), {
            'received': True,
            'task_id': 'a' * 32,
            'expected_sha256': 'b' * 64,
            'csrf_token': 'session-csrf-token',
        })

    def test_invalid_tag_rejected(self):
        client = self.make_app()
        _key, headers, sealed = self.encrypted_request()
        headers['X-NKAMG-Encrypted-Tag'] = base64.b64encode(sealed[-16:]).decode()
        ciphertext = sealed[:-16]
        broken = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        response = client.post('/api/v1/detect', content=broken, headers=headers)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.content, b'invalid encrypted request')

    def test_required_sensitive_route_rejects_plaintext(self):
        client = self.make_app(required=True)
        response = client.post('/api/v1/detect', content=b'plain')
        self.assertEqual(response.status_code, 426)

    def test_encrypted_leave_request_keeps_task_id_out_of_path(self):
        client = self.make_app()
        path = '/detect/tasks/leave'
        task_id = 'c' * 32
        body = json.dumps({'task_id': task_id}).encode()
        key, headers, sealed = self.encrypted_request(path=path, body=body)
        headers['X-NKAMG-Encrypted-Tag'] = base64.b64encode(sealed[-16:]).decode()
        response = client.post(path, content=sealed[:-16], headers=headers)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn(task_id, response.request.url.path)
        nonce = base64.b64decode(response.headers['x-nkamg-response-nonce'])
        tag = base64.b64decode(response.headers['x-nkamg-response-tag'])
        plain = AESGCM(key).decrypt(nonce, response.content + tag,
                                    b'RESPONSE\n200\n' + path.encode())
        self.assertEqual(json.loads(plain), {'task_id': task_id})

    def test_required_mode_rejects_legacy_task_id_path(self):
        client = self.make_app(required=True)
        response = client.post('/detect/tasks/' + 'c' * 32 + '/leave', content=b'')
        self.assertEqual(response.status_code, 426)

    def test_disabled_mode_preserves_existing_plain_api(self):
        client = self.make_app(enabled=False)
        response = client.post('/api/v1/detect', content=b'plain')
        self.assertEqual(response.status_code, 200)


if __name__ == '__main__':
    unittest.main()
