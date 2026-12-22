"""Key API ownership, atomic admission and rolling quotas in isolated stores."""

import asyncio
import hashlib
import importlib.util
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx

import main
from app.api_quota import QuotaExceeded, charge
from app.api_access import ApiKeyService
from app.detection_queue import DetectionTaskStore, QueueFull
from test_pe_structure import make_pe


POLICY = {'minute_limit': 4, 'daily_limit': 500, 'lifetime_limit': None}


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / 'queue.sqlite3'
        self.store = DetectionTaskStore(self.path, 60)

    def create(self, task_id, store=None, policy=None):
        return (store or self.store).create(task_id, 'file', Path('file'), 100,
            sha256='a' * 64, request_source='api', owner_user_id=1, api_policy=policy or POLICY)

    def test_retries_only_charge_once_and_bind_owner_and_sha(self):
        self.create('a' * 32)
        self.create('a' * 32)
        with self.store._connect() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM api_usage').fetchone()[0], 1)
        with self.assertRaises(ValueError):
            self.store.create('a' * 32, 'file', Path('file'), 100, sha256='b' * 64,
                              request_source='api', owner_user_id=1, api_policy=POLICY)
        with self.assertRaises(ValueError):
            self.store.create('a' * 32, 'file', Path('file'), 100, sha256='a' * 64,
                              request_source='api', owner_user_id=2, api_policy=POLICY)

    def test_concurrent_independent_store_instances_do_not_exceed_quota(self):
        stores = [DetectionTaskStore(self.path, 60) for _ in range(10)]
        def submit(index):
            try:
                self.create(f'{index:032x}', stores[index])
                return True
            except QuotaExceeded:
                return False
        with ThreadPoolExecutor(max_workers=10) as executor:
            self.assertEqual(sum(executor.map(submit, range(10))), 4)
        with self.store._connect() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM detection_tasks').fetchone()[0], 4)

    def test_queue_full_has_no_charge(self):
        self.create('a' * 32)
        with self.assertRaises(QueueFull):
            self.store.create('b' * 32, 'file', Path('file'), 1, sha256='a' * 64,
                              request_source='api', owner_user_id=1, api_policy=POLICY)
        with self.store._connect() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM api_usage').fetchone()[0], 1)

    def test_beijing_midnight_rolling_minute_and_lifetime(self):
        # 2026-01-01 16:00 UTC is Beijing midnight.
        midnight = 1767283200
        policy = {'minute_limit': 2, 'daily_limit': 1, 'lifetime_limit': 3}
        with self.store._connect() as connection:
            charge(connection, 1, 'before', policy, midnight - 1)
            charge(connection, 1, 'after', policy, midnight)
            with self.assertRaises(QuotaExceeded):
                charge(connection, 1, 'daily', policy, midnight + 61)
            charge(connection, 1, 'next', policy, midnight + 86400)
            with self.assertRaises(QuotaExceeded):
                charge(connection, 1, 'lifetime', policy, midnight + 172800)
        with self.store._connect() as connection:
            for index in range(2):
                charge(connection, 2, f'minute-{index}', POLICY, midnight)
            charge(connection, 2, 'minute-3', POLICY, midnight)
            charge(connection, 2, 'minute-4', POLICY, midnight)
            with self.assertRaises(QuotaExceeded):
                charge(connection, 2, 'minute-5', POLICY, midnight + 59)
            charge(connection, 2, 'minute-expired', POLICY, midnight + 60)

    def test_polling_is_separate_and_persistent(self):
        for _ in range(60):
            self.store.limit_api_poll(1)
        reopened = DetectionTaskStore(self.path, 60)
        with self.assertRaises(QuotaExceeded):
            reopened.limit_api_poll(1)
        self.create('a' * 32, reopened)


class KeyRouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.store = DetectionTaskStore(self.root / 'queue.sqlite3', 60)
        self.identity = {'user_id': 1, 'policy': POLICY}
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='http://test')
        self.patches = [patch.object(main, 'task_store', self.store),
                        patch.object(main, 'task_wakeup', asyncio.Event()),
                        patch.object(main.settings, 'upload_dir', self.root / 'uploads')]
        for item in self.patches:
            item.start()
        main.app.dependency_overrides[main._api_key_identity] = lambda: self.identity
        self.payload = bytes(make_pe())
        self.sha = hashlib.sha256(self.payload).hexdigest()

    async def asyncTearDown(self):
        main.app.dependency_overrides.pop(main._api_key_identity, None)
        await self.client.aclose()
        for item in reversed(self.patches):
            item.stop()
        self.folder.cleanup()

    async def submit(self, task_id, payload=None, sha=None):
        return await self.client.post('/api/v2/detect', files={'file': ('sample.exe', payload or self.payload)},
            headers={'X-Detection-ID': task_id, 'X-Expected-SHA256': sha or self.sha})

    async def test_owner_retry_and_legacy_routes_cannot_read_key_task(self):
        task_id = 'a' * 32
        response = await self.submit(task_id)
        self.assertEqual(response.status_code, 202, response.text)
        self.assertTrue(response.json()['result_url'].startswith('/api/v2/'))
        self.assertEqual((await self.submit(task_id)).status_code, 202)
        self.assertEqual((await self.client.get(f'/detect/tasks/{task_id}')).status_code, 401)
        self.assertEqual((await self.client.post('/detect/tasks/query',
                         json={'task_id': task_id})).status_code, 404)
        result = await self.client.get(f'/api/v1/detect/tasks/{task_id}?wait_seconds=0')
        self.assertEqual(result.status_code, 404)
        result = await self.client.post('/api/v1/detect/tasks/query',
                                       json={'task_id': task_id, 'wait_seconds': 0})
        self.assertEqual(result.status_code, 404)
        result = await self.client.post('/api/v2/detect/tasks/query',
                                       json={'task_id': task_id, 'wait_seconds': 0})
        self.assertEqual(result.status_code, 202)
        self.identity = {'user_id': 2, 'policy': POLICY}
        result = await self.client.post('/api/v2/detect/tasks/query', json={'task_id': task_id, 'wait_seconds': 0})
        self.assertEqual(result.status_code, 404)
        self.assertEqual((await self.submit(task_id)).status_code, 409)

    async def test_invalid_uploads_do_not_consume_quota_and_minute_limit_returns_retry(self):
        self.assertEqual((await self.submit('a' * 32, sha='b' * 64)).status_code, 422)
        raw = b'not a PE'
        self.assertEqual((await self.submit('b' * 32, payload=raw, sha=hashlib.sha256(raw).hexdigest())).status_code, 422)
        for index in range(4):
            response = await self.submit(f'{index:032x}')
            self.assertEqual(response.status_code, 202, response.text)
        response = await self.submit('f' * 32)
        self.assertEqual(response.status_code, 429, response.text)
        self.assertGreater(int(response.headers['retry-after']), 0)
        self.assertEqual(len(list((self.root / 'uploads').glob('*'))), 4)

    async def test_missing_key_fails_closed(self):
        main.app.dependency_overrides.pop(main._api_key_identity)
        response = await self.submit('a' * 32)
        # Missing credentials are rejected before loading database configuration.
        self.assertEqual(response.status_code, 401)


class KeyIdentityTests(unittest.TestCase):
    def authenticate(self, policy=None, override=None, identity=True, role='user'):
        database = MagicMock()
        cursor = database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
        cursor.fetchone.side_effect = [
            {'user_id': 1, 'key_id': 2, 'role_id': 3, 'role': role} if identity else None,
            policy, override]
        cursor.fetchall.side_effect = [[{'capability': 'detection.file'}], []]
        result = ApiKeyService(database).authenticate('Bearer aid_' + 'a' * 43, 'detection.file')
        return result, cursor

    def test_defaults_and_digest_lookup(self):
        identity, cursor = self.authenticate()
        self.assertEqual(identity['policy']['daily_limit'], 500)
        self.assertEqual(identity['policy']['minute_limit'], 4)
        args = cursor.execute.call_args_list[0].args
        self.assertEqual(args[1], (hashlib.sha256(('aid_' + 'a' * 43).encode()).digest(),))

    def test_advanced_defaults_and_admin_unlimited(self):
        identity, _ = self.authenticate(role='advanced')
        self.assertEqual(identity['policy']['minute_limit'], 20)
        self.assertEqual(identity['policy']['daily_limit'], 5000)
        identity, _ = self.authenticate(role='admin',
            policy={'minute_limit': 20, 'daily_limit': 5000, 'lifetime_limit': 10, 'enabled': True},
            override={'minute_limit': 0, 'daily_limit': 0})
        for name in ('minute_limit', 'daily_limit', 'lifetime_limit'):
            self.assertIsNone(identity['policy'][name])
        self.assertIn('detection.file', identity['capabilities'])

    def test_policy_override_and_disabled(self):
        identity, _ = self.authenticate(override={'minute_limit': 2, 'daily_limit': None})
        self.assertEqual(identity['policy']['minute_limit'], 2)
        self.assertEqual(identity['policy']['daily_limit'], 500)
        with self.assertRaises(main.HTTPException) as caught:
            self.authenticate(override={'enabled': False})
        self.assertEqual(caught.exception.status_code, 403)
        with self.assertRaises(main.HTTPException) as caught:
            self.authenticate(identity=False)
        self.assertEqual(caught.exception.status_code, 401)


class EncryptedClientTests(unittest.TestCase):
    def test_downloadable_client_encrypts_key_upload_and_result(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from app.secure_transport_middleware import SecureTransportMiddleware
        client_path = Path(__file__).resolve().parents[2] / 'Vue/public/aidefender_client.py'
        spec = importlib.util.spec_from_file_location('aidefender_client', client_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            key_path = root / 'transport.pem'
            key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            app = FastAPI()
            @app.get('/transport/public-key')
            def public_key():
                return main.Response(private.public_key().public_bytes(serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo), media_type='text/plain')
            @app.post('/api/v2/detect')
            async def upload(request: main.Request):
                self.assertEqual(request.headers['authorization'], 'Bearer aid_' + 'a' * 43)
                async with request.form() as form:
                    self.assertEqual(await form['file'].read(), b'payload')
                return {'task_id': request.headers['x-detection-id'], 'status': 'queued'}
            @app.post('/api/v2/detect/tasks/query')
            async def result(request: main.Request):
                return {'result': 'Benign', 'task_id': (await request.json())['task_id']}
            app.add_middleware(SecureTransportMiddleware, enabled=True, required=True,
                               private_key_path=str(key_path))
            test_client = TestClient(app)
            class Session:
                def get(self, url, **kwargs):
                    kwargs.pop('allow_redirects', None)
                    return test_client.get(url, **kwargs)
                def post(self, url, **kwargs):
                    kwargs.pop('allow_redirects', None)
                    return test_client.post(url, **kwargs)
            sample = root / 'sample'
            sample.write_bytes(b'payload')
            client = module.AIDefenderClient('http://testserver', 'aid_' + 'a' * 43, Session())
            self.assertEqual(client.submit(sample, 'a' * 32)['status'], 'queued')
            self.assertEqual(client.result('a' * 32)['result'], 'Benign')
