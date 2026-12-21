"""Key batch intake, shared quotas, source isolation and downloadable folder client."""
import hashlib
import importlib.util
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api_quota import QuotaExceeded
from app.batch_routes import create_batch_router
from app.config import settings
from app.detection_batches import BatchConflict, BatchNotFound, DetectionBatchStore
from app.detection_queue import DetectionTaskStore
from test_pe_structure import make_pe


POLICY = {'minute_limit': 2, 'daily_limit': 10, 'lifetime_limit': None}


def manifest(count=2):
    content = bytes(make_pe())
    return {'request_id': 'a' * 32, 'items': [
        {'item_id': f'{index:032x}', 'relative_path': f'目录/{index}.exe',
         'sha256': hashlib.sha256(content).hexdigest(), 'file_size': len(content)}
        for index in range(count)]}


class KeyBatchStoreTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.tasks = DetectionTaskStore(Path(self.folder.name) / 'tasks.sqlite3', 3600)
        self.api = DetectionBatchStore(self.tasks, 'api')
        self.web = DetectionBatchStore(self.tasks)

    def receive(self, store, batch, index=0, owner=1, policy=POLICY, valid=True):
        content = bytes(make_pe())
        return store.receive(batch, f'{index:032x}', owner, Path('staged-file'),
            {'sha256': hashlib.sha256(content).hexdigest(), 'file_size': len(content), 'is_pe': valid}, policy)

    def test_source_isolation_and_shared_single_file_quota(self):
        batch = self.api.create(1, **manifest())
        with self.assertRaises(BatchConflict):
            self.web.create(1, **manifest())
        with self.assertRaises(BatchNotFound):
            self.web.get(batch, 1)
        self.assertEqual(self.web.list_for_owner(1, 20)['batches'], [])
        with self.assertRaises(ValueError):
            self.receive(self.api, batch, policy=None)
        self.receive(self.api, batch)
        self.receive(self.api, batch)
        self.tasks.create('single', 'sample', Path('sample'), 10, request_source='api',
                          owner_user_id=1, api_policy=POLICY, sha256='a' * 64)
        with self.assertRaises(QuotaExceeded):
            self.receive(self.api, batch, 1)
        self.assertEqual(self.api.get(batch, 1)['counts'], {'received': 1, 'pending_upload': 1})
        with self.tasks._connect() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM api_usage').fetchone()[0], 2)

    def test_concurrent_receipts_charge_once_and_invalid_is_free(self):
        batch = self.api.create(1, **manifest())
        stores = [DetectionBatchStore(DetectionTaskStore(self.tasks.path, 3600), 'api') for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda store: self.receive(store, batch), stores))
        self.receive(self.api, batch, 1, valid=False)
        with self.tasks._connect() as connection:
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM api_usage').fetchone()[0], 1)
        reopened = DetectionBatchStore(DetectionTaskStore(self.tasks.path, 3600), 'api')
        self.assertEqual(reopened.get(batch, 1)['counts'], {'received': 1, 'invalid': 1})

    def test_old_batches_gain_account_source_without_losing_rows(self):
        path = Path(self.folder.name) / 'old.sqlite3'
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute('''CREATE TABLE detection_batches (
                batch_id TEXT PRIMARY KEY,owner_user_id INTEGER NOT NULL,request_id TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,sealed_at TEXT,UNIQUE(owner_user_id,request_id))''')
            connection.execute("INSERT INTO detection_batches VALUES('old',1,'r','digest','uploading','now','now',NULL)")
        migrated = DetectionTaskStore(path, 3600)
        self.assertEqual(DetectionBatchStore(migrated).get('old', 1)['total'], 0)
        with self.assertRaises(BatchNotFound):
            DetectionBatchStore(migrated, 'api').get('old', 1)

    def test_web_and_key_batches_share_owner_rotation(self):
        api_batch = self.api.create(1, **manifest())
        for index in range(2):
            self.receive(self.api, api_batch, index)
        self.api.seal(api_batch, 1, [])
        web_batch = self.web.create(2, **manifest(1))
        self.receive(self.web, web_batch, owner=2)
        self.web.seal(web_batch, 2, [])
        first = self.tasks.claim_next(2, batch_capacity=4)
        self.tasks.finish_batch_attempt(first['task_id'], 'completed', result={'is_malicious': False})
        second = self.tasks.claim_next(2, batch_capacity=4)
        self.assertEqual([first['owner_user_id'], second['owner_user_id']], [1, 2])
        self.tasks.finish_batch_attempt(second['task_id'], 'completed', result={'is_malicious': False})
        self.assertEqual(self.tasks.claim_next(2, batch_capacity=4)['owner_user_id'], 1)


class KeyBatchRouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.tasks = DetectionTaskStore(self.root / 'tasks.sqlite3', 3600)
        self.user = {'id': 1, 'role': 'advanced', 'capabilities': ['detection.batch'], 'api_policy': POLICY}
        async def identity(request):
            return {'user': self.user}
        app = FastAPI()
        app.include_router(create_batch_router(lambda: self.tasks, identity,
            prefix='/api/v2/detect/batches', source='api'))
        app.include_router(create_batch_router(lambda: self.tasks, identity))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test')
        self.addAsyncCleanup(self.client.aclose)
        self.patcher = patch.object(settings, 'upload_dir', self.root / 'uploads')
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    async def test_quota_retries_account_isolation_and_export(self):
        base = '/api/v2/detect/batches'
        response = await self.client.post(base + '/create', json=manifest(3))
        batch = response.json()['batch_id']
        content = bytes(make_pe())
        for index in [0, 0, 1]:
            response = await self.client.post(f'{base}/{batch}/items/{index:032x}/upload',
                files={'file': ('sample.exe', content)})
            self.assertEqual(response.status_code, 200, response.text)
        response = await self.client.post(f'{base}/{batch}/items/{2:032x}/upload',
                files={'file': ('sample.exe', content)})
        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers['retry-after']), 0)
        self.assertEqual(len(list((self.root / 'uploads').iterdir())), 2)
        self.assertEqual((await self.client.post(f'/detect/account/batches/{batch}/query')).status_code, 404)
        response = await self.client.post(f'{base}/{batch}/seal', json={'excluded_item_ids': [f'{2:032x}']})
        self.assertEqual(response.status_code, 200)
        self.assertEqual((await self.client.post(f'{base}/{batch}/csv')).status_code, 200)
        self.user = {**self.user, 'id': 2}
        for action in ['query', 'csv', 'cancel']:
            self.assertEqual((await self.client.post(f'{base}/{batch}/{action}')).status_code, 404)
        self.user['capabilities'] = []
        self.assertEqual((await self.client.post(base + '/create', json=manifest())).status_code, 403)

    async def test_admin_polling_unlimited_and_manifest_max_100(self):
        self.user.update(role='admin', api_policy={'minute_limit': None, 'daily_limit': None, 'lifetime_limit': None})
        for _ in range(61):
            self.assertEqual((await self.client.post('/api/v2/detect/batches/list', json={})).status_code, 200)
        self.assertEqual((await self.client.post('/api/v2/detect/batches/create', json=manifest(101))).status_code, 422)
        self.assertEqual((await self.client.post('/api/v2/detect/batches/create', json=manifest(100))).status_code, 200)


class FolderClientTests(unittest.TestCase):
    def test_encrypted_folder_resume_quota_pacing_and_csv(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from app.secure_transport_middleware import SecureTransportMiddleware
        client_path = Path(__file__).resolve().parents[2] / 'Vue/public/aidefender_client.py'
        spec = importlib.util.spec_from_file_location('batch_client', client_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root / 'input'
            folder.mkdir()
            (folder / '中文.exe').write_bytes(bytes(make_pe()))
            (folder / 'other.exe').write_bytes(bytes(make_pe()))
            tasks = DetectionTaskStore(root / 'tasks.sqlite3', 3600)
            policy = {'minute_limit': 1, 'daily_limit': 10, 'lifetime_limit': None}
            async def identity(request):
                return {'user': {'id': 1, 'role': 'advanced', 'capabilities': ['detection.batch'], 'api_policy': policy}}
            app = FastAPI()
            app.include_router(create_batch_router(lambda: tasks, identity, prefix='/api/v2/detect/batches', source='api'))
            private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            key_path = root / 'transport.pem'
            key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            from starlette.responses import Response
            @app.get('/transport/public-key')
            def transport_key():
                return Response(private.public_key().public_bytes(serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo), media_type='text/plain')
            app.add_middleware(SecureTransportMiddleware, enabled=True, required=True, private_key_path=str(key_path))
            test_client = TestClient(app)
            class Session:
                def get(self, url, **kwargs):
                    kwargs.pop('allow_redirects', None)
                    return test_client.get(url, **kwargs)
                def post(self, url, **kwargs):
                    kwargs.pop('allow_redirects', None)
                    return test_client.post(url, **kwargs)
            client = module.AIDefenderClient('http://testserver', 'aid_' + 'a' * 43, Session())
            state_path = root / 'state.json'
            def release_minute(_):
                with tasks._connect() as connection:
                    connection.execute('UPDATE api_usage SET accepted_at=accepted_at-61')
            with patch.object(settings, 'upload_dir', root / 'uploads'), patch.object(module.time, 'sleep', side_effect=release_minute) as sleep:
                batch = client.submit_folder(folder, state_path)
                self.assertEqual(batch['status'], 'pending_schedule')
                sleep.assert_called_once()
                self.assertEqual(client.submit_folder(folder, state_path)['batch_id'], batch['batch_id'])
                self.assertEqual(client.batch_result(batch['batch_id'])['total'], 2)
                self.assertIn('content', client._batch_request(batch['batch_id'] + '/csv'))
                self.assertNotIn(client.key, state_path.read_text(encoding='utf-8'))
                with tasks._connect() as connection:
                    self.assertEqual(connection.execute('SELECT COUNT(*) FROM api_usage').fetchone()[0], 2)
                (folder / '中文.exe').write_bytes(b'changed')
                with self.assertRaises(ValueError):
                    client.submit_folder(folder, state_path)
