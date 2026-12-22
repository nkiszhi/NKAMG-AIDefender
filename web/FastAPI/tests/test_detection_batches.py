import csv
import hashlib
import io
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

from app.batch_model import BatchDeferred, BatchInputFailure, BatchUnknown, directory_result, scan_batch_item, scan_batch_upload
from app.codefender_client import DEFAULT_MODEL_NAMES, ModelServiceBusy
from app.batch_routes import BatchManifest, create_batch_router
from app.config import settings
from app.detection_batches import BatchConflict, BatchNotFound, DetectionBatchStore
from app.detection_queue import DetectionTaskStore
from app.detection_notifications import NotificationDelivery
from app.http_guard import BrowserUploadLimit, PublicAPIGuard


def manifest(count=1, content=b'example'):
    return {'request_id': 'a' * 32, 'items': [
        {'item_id': f'{number:032x}', 'relative_path': f'文件夹/{number}/sample.exe',
         'sha256': hashlib.sha256(content).hexdigest(), 'file_size': len(content)}
        for number in range(count)]}


class BatchStoreTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.tasks = DetectionTaskStore(Path(self.folder.name) / 'tasks.sqlite3', 3600)
        self.store = DetectionBatchStore(self.tasks)

    def create(self, count=1):
        body = BatchManifest(**manifest(count))
        return self.store.create(17, body.request_id, [item.model_dump() for item in body.items])

    def receive(self, batch_id, item_id='0' * 32, valid=True, owner=17):
        path = Path(self.folder.name) / (hashlib.sha256(b'example').hexdigest() + '-' +
                                         (batch_id if item_id == '0' * 32 else item_id))
        path.write_bytes(b'example')
        info = {'sha256': hashlib.sha256(b'example').hexdigest(), 'file_size': 7, 'is_pe': valid}
        self.store.receive(batch_id, item_id, owner, path, info)
        return path

    def test_manifest_limits_paths_and_duplicates(self):
        self.assertEqual(len(BatchManifest(**manifest(100)).items), 100)
        for count in (0, 101):
            with self.assertRaises(ValidationError):
                BatchManifest(**manifest(count))
        for path in ('../x', 'C:/x', '/x', 'x//y', 'x/./y', 'x\x00y'):
            body = manifest()
            body['items'][0]['relative_path'] = path
            with self.assertRaises(ValidationError):
                BatchManifest(**body)
        for field, value in [('file_size', True), ('file_size', 100 * 1024 * 1024 + 1), ('owner_user_id', 18)]:
            body = manifest()
            body['items'][0][field] = value
            with self.assertRaises(ValidationError):
                BatchManifest(**body)
        body = manifest(2)
        body['items'][1]['relative_path'] = body['items'][0]['relative_path']
        with self.assertRaises(ValidationError):
            BatchManifest(**body)
        body = manifest()
        body['items'][0]['file_size'] = 100 * 1024 * 1024
        BatchManifest(**body)

    def test_concurrent_creation_and_manifest_conflict(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            identifiers = list(pool.map(lambda _: self.create(), range(8)))
        self.assertEqual(len(set(identifiers)), 1)
        with self.assertRaises(BatchConflict):
            self.create(2)
        with self.assertRaises(BatchNotFound):
            self.store.get(identifiers[0], 18)
        self.assertEqual(self.store.list_for_owner(18, 20)['batches'], [])

    def test_reopen_seal_idempotency_and_orphan_protection(self):
        batch = self.create(2)
        path = self.receive(batch)
        self.receive(batch, f'{1:032x}', valid=False)
        with self.assertRaises(BatchConflict):
            self.store.seal(batch, 17, [])
        self.assertEqual(self.store.get(batch, 17)['status'], 'uploading')
        reopened = DetectionBatchStore(DetectionTaskStore(self.tasks.path, 3600))
        reopened.seal(batch, 17, [f'{1:032x}'])
        reopened.seal(batch, 17, [f'{1:032x}'])
        with self.assertRaises(BatchConflict):
            reopened.seal(batch, 17, [])
        result = reopened.get(batch, 17)
        self.assertEqual(result['counts'], {'pending_schedule': 1, 'excluded': 1})
        self.assertNotIn('file_path', result['items'][0])
        self.assertNotIn(path, self.tasks.orphan_paths(Path(self.folder.name), 10**12))
        self.assertIsNone(self.tasks.claim_next())

    def test_bounded_fifo_and_owner_rotation(self):
        first = self.create(2)
        self.receive(first)
        self.receive(first, f'{1:032x}')
        self.store.seal(first, 17, [])
        later = self.store.create(18, **manifest())
        self.receive(later, owner=18)
        self.store.seal(later, 18, [])
        self.tasks.create('single', 'single.exe', 'single.exe', capacity=1, request_source='api')

        self.assertEqual(self.tasks.claim_next(1, batch_capacity=1)['task_id'], 'single')
        self.assertEqual(self.store.get(first, 17)['counts'], {'pending_schedule': 2})
        self.tasks.complete('single', {})
        one = self.tasks.claim_next(1, batch_capacity=1)
        self.assertEqual(one['owner_user_id'], 17)
        self.assertIsNone(self.tasks.claim_next(1, batch_capacity=1))
        self.tasks.finish_batch_attempt(one['task_id'], 'failed', error_code='MODEL_ITEM_FAILED')
        two = self.tasks.claim_next(1, batch_capacity=1)
        self.assertEqual(two['owner_user_id'], 18)
        self.tasks.finish_batch_attempt(two['task_id'], 'completed', result={'is_malicious': False})
        three = self.tasks.claim_next(1, batch_capacity=1)
        self.tasks.finish_batch_attempt(three['task_id'], 'completed', result={'is_malicious': True})
        result = self.store.get(first, 17)
        self.assertEqual(result['status'], 'partial_failure')
        self.assertEqual(result['items'][1]['result'], {'is_malicious': True})
        self.assertTrue(Path(one['file_path']).is_file())

    def test_batch_globally_uses_one_slot_and_single_uses_other(self):
        first = self.create()
        self.receive(first)
        self.store.seal(first, 17, [])
        second = self.store.create(18, **manifest())
        self.receive(second, owner=18)
        self.store.seal(second, 18, [])

        batch_task = self.tasks.claim_next(2, batch_capacity=5)
        self.assertEqual(batch_task['request_source'], 'batch')
        self.assertIsNone(self.tasks.claim_next(2, batch_capacity=5))
        self.tasks.create('single', 'single.exe', 'single.exe', capacity=5, request_source='api')
        self.assertEqual(self.tasks.claim_next(2, batch_capacity=5)['task_id'], 'single')
        self.tasks.complete('single', {})
        self.assertIsNone(self.tasks.claim_next(2, batch_capacity=5))
        self.tasks.finish_batch_attempt(batch_task['task_id'], 'completed', result={'is_malicious': False})
        self.assertEqual(self.tasks.claim_next(2, batch_capacity=5)['owner_user_id'], 18)

    def test_batch_upload_validates_models_and_file(self):
        path = Path(self.folder.name) / 'sample.exe'
        path.write_bytes(b'example')
        row = {'file_path': str(path), 'task_id': 'a' * 32,
               'sha256': hashlib.sha256(b'example').hexdigest()}
        models = {name: {'result': 'Benign'} for name in DEFAULT_MODEL_NAMES}
        models['集成结果'] = {'result': 'Benign', 'source': 'models'}
        submitted = Mock()
        with patch('app.batch_model.scan_file', return_value=models):
            result = scan_batch_upload(row, submitted)
        self.assertFalse(result['is_malicious'])
        self.assertEqual(len(result['exe_result']), 34)
        submitted.assert_called_once()
        with patch('app.batch_model.scan_file', side_effect=ModelServiceBusy):
            with self.assertRaises(BatchDeferred):
                scan_batch_upload(row, Mock())
        with patch('app.batch_model.scan_file', return_value={'集成结果': models['集成结果']}):
            with self.assertRaises(BatchInputFailure):
                scan_batch_upload(row, Mock())
        path.write_bytes(b'changed')
        with self.assertRaises(BatchInputFailure):
            scan_batch_upload(row, Mock())

    def test_defer_and_recover_before_and_after_submission(self):
        batch = self.create(2)
        self.receive(batch)
        self.receive(batch, f'{1:032x}')
        self.store.seal(batch, 17, [])
        first = self.tasks.claim_next(1, batch_capacity=1)
        self.tasks.finish_batch_attempt(first['task_id'], 'deferred', error_code='MODEL_BUSY', retry_seconds=30)
        second = self.tasks.claim_next(1, batch_capacity=1)
        self.assertNotEqual(first['file_path'], second['file_path'])
        reopened = DetectionTaskStore(self.tasks.path, 3600)
        self.assertEqual(reopened.recover(), 0)
        recovered = reopened.claim_next(1, batch_capacity=1)
        self.assertEqual(recovered['file_path'], second['file_path'])
        reopened.mark_batch_submitted(recovered['task_id'], '/tmp/test.exe')
        self.assertEqual(reopened.recover(), 1)
        self.assertIsNone(reopened.claim_next(1, batch_capacity=1))
        result = self.store.get(batch, 17)
        self.assertEqual(result['counts'], {'pending_schedule': 1, 'needs_review': 1})
        self.assertEqual(result['items'][1]['error_code'], 'MODEL_STATUS_UNKNOWN')
        self.assertNotIn('/tmp/test.exe', str(result))

    def test_batch_work_uses_normal_worker_and_enqueues_one_summary(self):
        import asyncio
        import main

        batch = self.create()
        self.receive(batch)
        self.store.seal(batch, 17, [])
        result = {'is_malicious': True, 'virus_name': 'Generic.ML.High'}

        def scan(row, mark_submitted):
            mark_submitted(row['task_id'], '/tmp/model/sample.exe')
            return result

        async def run_worker():
            with (patch.object(main, 'task_store', self.tasks),
                  patch.object(main, 'task_wakeup', asyncio.Event()),
                  patch.object(main.settings, 'batch_directory_enabled', True),
                  patch.object(main.model_runtime, 'admission_status', return_value=(True, None)),
                  patch.object(main._endpoint_pool, 'recovering', return_value=[]),
                  patch.object(main, 'scan_batch_item', side_effect=scan)):
                worker = asyncio.create_task(main._detection_worker())
                try:
                    for _ in range(100):
                        if self.store.get(batch, 17)['status'] == 'completed':
                            break
                        await asyncio.sleep(0.01)
                finally:
                    worker.cancel()
                    await asyncio.gather(worker, return_exceptions=True)

        asyncio.run(run_worker())
        public = self.store.get(batch, 17)
        self.assertEqual(public['status'], 'completed')
        self.assertEqual(public['items'][0]['result'], result)
        with self.tasks._connect() as connection:
            events = connection.execute('SELECT task_id FROM detection_notifications').fetchall()
            self.assertEqual([row['task_id'] for row in events], ['batch:' + batch])

    def test_partial_failure_delivers_single_summary_to_verified_owner(self):
        batch = self.create(2)
        self.receive(batch)
        self.receive(batch, f'{1:032x}')
        self.store.seal(batch, 17, [])
        first = self.tasks.claim_next(1, batch_capacity=1)
        self.tasks.finish_batch_attempt(first['task_id'], 'completed', result={
            'is_malicious': True,
            'exe_result': {'MalConv': {'probability': 0.91, 'result': 'Malicious'},
                           '集成结果': {'probability': 0.84, 'result': 'Malicious'}},
        })
        self.assertIsNone(self.store.get(batch, 17)['notification_status'])
        second = self.tasks.claim_next(1, batch_capacity=1)
        self.tasks.finish_batch_attempt(second['task_id'], 'failed', error_code='MODEL_ITEM_FAILED')
        self.tasks.finish_batch_attempt(second['task_id'], 'failed', error_code='MODEL_ITEM_FAILED')
        smtp = Mock()
        recipient = Mock(return_value='owner@example.test')
        delivery = NotificationDelivery(self.tasks, recipient, smtp, settings_loader=lambda: None)
        self.assertTrue(delivery.deliver_one())
        self.assertFalse(delivery.deliver_one())
        recipient.assert_called_once_with(17, is_batch=True)
        smtp.assert_called_once()
        self.assertEqual(smtp.call_args.args[1], 'owner@example.test')
        body = smtp.call_args.args[3]
        self.assertIn('检测成功 1，失败 1', body)
        self.assertIn('建议隔离', body)
        self.assertNotIn('文件夹/', body)
        filename, contents = smtp.call_args.kwargs['csv_attachment']
        self.assertEqual(filename, f'aidefender-{batch}.csv')
        self.assertIn('联合评分,MalConv 评分,MalConv 结果', contents.decode('utf-8-sig'))
        self.assertIn('0.84,0.91,Malicious', contents.decode('utf-8-sig'))
        self.assertIn('MODEL_ITEM_FAILED', contents.decode('utf-8-sig'))
        self.assertEqual(self.store.get(batch, 17)['notification_status'], 'sent')

    def test_cancel_keeps_running_result_and_stops_busy_retry(self):
        batch = self.create(2)
        self.receive(batch)
        self.receive(batch, f'{1:032x}')
        self.store.seal(batch, 17, [])
        running = self.tasks.claim_next(1, batch_capacity=1)
        self.store.cancel(batch, 17)
        self.assertEqual(self.store.get(batch, 17)['counts'], {'running': 1, 'cancelled': 1})
        self.tasks.finish_batch_attempt(running['task_id'], 'deferred',
                                        error_code='MODEL_BUSY', retry_seconds=30)
        self.assertEqual(self.store.get(batch, 17)['counts'], {'cancelled': 2})
        self.assertIsNone(self.tasks.claim_next(1, batch_capacity=1))

    def test_wrong_sha_does_not_confirm_file(self):
        batch = self.create()
        with self.assertRaises(BatchConflict):
            self.store.receive(batch, '0' * 32, 17, Path('untrusted'),
                               {'sha256': 'b' * 64, 'file_size': 7, 'is_pe': True})
        self.assertEqual(self.store.get(batch, 17)['counts'], {'pending_upload': 1})


class BatchApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.tasks = DetectionTaskStore(Path(self.folder.name) / 'tasks.sqlite3', 3600)

        async def identity(request):
            token = request.headers.get('x-test-user')
            if not token:
                raise HTTPException(401)
            if request.headers.get('x-csrf-token') != 'valid':
                raise HTTPException(403)
            return {'user': {'id': int(token), 'capabilities': [] if token == '19' else ['detection.batch']}}

        app = FastAPI()
        app.include_router(create_batch_router(lambda: self.tasks, identity))
        app.add_middleware(BrowserUploadLimit)
        app.add_middleware(PublicAPIGuard, max_body_bytes=101 * 1024 * 1024)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test',
                                        headers={'x-test-user': '17', 'x-csrf-token': 'valid'})
        self.addAsyncCleanup(self.client.aclose)
        self.upload_patch = patch.object(settings, 'upload_dir', Path(self.folder.name))
        self.upload_patch.start()
        self.addCleanup(self.upload_patch.stop)

    async def test_auth_permission_and_owner_isolation(self):
        for headers, status in [({'x-test-user': '', 'x-csrf-token': 'valid'}, 401),
                                ({'x-test-user': '19'}, 403), ({'x-csrf-token': ''}, 403)]:
            result = await self.client.post('/detect/account/batches/create', json=manifest(), headers=headers)
            self.assertEqual(result.status_code, status)
        created = await self.client.post('/detect/account/batches/create', json=manifest())
        batch = created.json()['batch_id']
        result = await self.client.post(f'/detect/account/batches/{batch}/query', headers={'x-test-user': '18'})
        self.assertEqual(result.status_code, 404)
        self.assertIn('no-store', created.headers['cache-control'])

    async def test_csv_download_and_cancel_are_owner_only(self):
        body = manifest()
        body['items'][0]['relative_path'] = '=文件/季度,报告.exe'
        created = await self.client.post('/detect/account/batches/create', json=body)
        batch = created.json()['batch_id']
        prefix = f'/detect/account/batches/{batch}'
        for endpoint in ('csv', 'cancel'):
            denied = await self.client.post(f'{prefix}/{endpoint}', headers={'x-test-user': '18'})
            self.assertEqual(denied.status_code, 404)
        exported = await self.client.post(f'{prefix}/csv')
        content = exported.json()['content']
        self.assertTrue(content.startswith('\ufeff'))
        row = list(csv.reader(io.StringIO(content.removeprefix('\ufeff'))))[1]
        self.assertEqual(row[0], "'=文件/季度,报告.exe")
        self.assertEqual(row[1], '季度,报告.exe')
        self.assertEqual(row[5], '')
        cancelled = await self.client.post(f'{prefix}/cancel')
        self.assertEqual(cancelled.json()['status'], 'cancelled')
        self.assertIsNone(cancelled.json()['notification_status'])

    async def test_unavailable_staging_returns_actionable_error_and_keeps_item_pending(self):
        created = await self.client.post('/detect/account/batches/create', json=manifest())
        batch = created.json()['batch_id']
        upload = f'/detect/account/batches/{batch}/items/{"0" * 32}/upload'
        with patch('app.batch_routes.save_upload', side_effect=OSError(22, 'unavailable')):
            response = await self.client.post(upload, files={'file': ('sample.exe', b'example')})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()['detail']['code'], 'UPLOAD_FILE_UNAVAILABLE')
        self.assertEqual(DetectionBatchStore(self.tasks).get(batch, 17)['counts'], {'pending_upload': 1})

    async def test_actual_stream_hash_validation_invalid_file_and_retry(self):
        created = await self.client.post('/detect/account/batches/create', json=manifest())
        batch = created.json()['batch_id']
        upload = f'/detect/account/batches/{batch}/items/{"0" * 32}/upload'
        wrong = await self.client.post(upload, files={'file': ('sample.exe', b'wrong')})
        self.assertEqual(wrong.status_code, 409)
        self.assertEqual(list(Path(self.folder.name).glob('*-*')), [])
        first = await self.client.post(upload, files={'file': ('sample.exe', b'example')})
        self.assertEqual(first.json()['counts'], {'invalid': 1})
        receipt = await self.client.post(upload, files={'file': ('sample.exe', b'example')})
        self.assertEqual(receipt.json()['counts'], {'invalid': 1})
        self.assertEqual(len(list(Path(self.folder.name).glob('????????????????????????????????????????????????????????????????-*'))), 1)
        seal = await self.client.post(f'/detect/account/batches/{batch}/seal', json={})
        self.assertEqual(seal.status_code, 409)

    async def test_valid_pe_upload_and_seal_survive_reopen(self):
        content = Path(sys.executable).read_bytes()
        if content[:2] != b'MZ':
            self.skipTest('Requires the Windows Python PE executable')
        result = await self.client.post('/detect/account/batches/create', json=manifest(content=content))
        batch = result.json()['batch_id']
        upload = await self.client.post(f'/detect/account/batches/{batch}/items/{"0" * 32}/upload',
                                        files={'file': ('sample.exe', content)})
        self.assertEqual(upload.status_code, 200, upload.text)
        self.assertEqual(upload.json()['counts'], {'received': 1})
        sealed = await self.client.post(f'/detect/account/batches/{batch}/seal', json={})
        self.assertEqual(sealed.json()['status'], 'pending_schedule')
        reopened = DetectionBatchStore(DetectionTaskStore(self.tasks.path, 3600))
        self.assertEqual(reopened.get(batch, 17)['counts'], {'pending_schedule': 1})

    async def test_large_manifest_passes_guard_and_invalid_multipart_rejected(self):
        body = manifest(100)
        for item in body['items']:
            item['relative_path'] = '目录/' + '/'.join(['长' * 100] * 3) + '/' + item['item_id']
        created = await self.client.post('/detect/account/batches/create', json=body)
        self.assertEqual(created.status_code, 200, created.text)
        batch = created.json()['batch_id']
        result = await self.client.post(f'/detect/account/batches/{batch}/items/{"0" * 32}/upload',
                                        files=[('file', ('one.exe', b'example')), ('extra', ('two.exe', b'example'))])
        self.assertEqual(result.status_code, 400)


class BatchModelTests(unittest.TestCase):
    def test_required_feature_error_has_a_specific_code(self):
        path = '/tmp/uploads/sample.exe'
        payload = {'Results': [{'FilePath': path,
                                'Error': 'feature key set mismatch (missing features cannot become zeros): D01'}]}
        with self.assertRaisesRegex(BatchInputFailure, '^MODEL_REQUIRED_FEATURES_MISSING$'):
            directory_result(payload, path, 'a' * 64)

    def test_directory_response_and_staging_lifecycle(self):
        digest = hashlib.sha256(b'example').hexdigest()
        task_id = 'c' * 32
        model_path = f'/tmp/uploads/batch-{task_id}/sample.exe'
        valid = {'FilePath': model_path, 'SHA256': digest, 'IsMalicious': False, 'Score': 0.1,
                 'ScanResult': {'PerModelScores': {'MalConv': 0.61}, 'PerModelPreds': {'MalConv': 1},
                                'ModelStats': {'TotalModels': 1, 'OkModels': 1}}}
        scenarios = [
            (200, valid, None, True),
            (200, {'FilePath': model_path, 'SHA256': '', 'Error': '', 'IsMalicious': False}, BatchInputFailure, True),
            (200, valid | {'SHA256': 'f' * 64}, BatchUnknown, False),
            (200, valid | {'FilePath': '/wrong/path'}, BatchUnknown, False),
            (429, None, BatchDeferred, True),
            (None, None, BatchUnknown, False),
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'input'
            path.write_bytes(b'example')
            row = {'file_path': str(path), 'task_id': task_id, 'sha256': digest}
            for code, model_result, error, cleanup in scenarios:
                with (
                    self.subTest(code=code, error=error, model_result=model_result),
                    patch.multiple(settings, docker_container_name='local-model',
                                   docker_container_upload_dir='/tmp/uploads'),
                    patch('app.batch_model.shutil.which', return_value='docker'),
                    patch('app.batch_model._docker', return_value=Mock(stdout=digest)) as docker,
                    patch('app.batch_model.requests.post') as post,
                    patch('app.batch_model._endpoint_pool') as pool,
                ):
                    pool.acquire.return_value = 'http://model'
                    submit = Mock()
                    if code is None:
                        post.side_effect = requests.Timeout()
                    else:
                        post.return_value.status_code = code
                        post.return_value.json.return_value = {'Results': [model_result]}
                    if error:
                        with self.assertRaises(error):
                            scan_batch_item(row, submit)
                    else:
                        result = scan_batch_item(row, submit)
                        self.assertIs(result['is_malicious'], False)
                        self.assertEqual(result['exe_result']['MalConv']['probability'], 0.61)
                        self.assertEqual(result['exe_result']['MalConv']['result'], 'Malicious')
                        self.assertEqual(result['exe_result']['集成结果']['result'], 'Benign')
                    submit.assert_called_once_with(task_id, model_path)
                    self.assertEqual(post.call_args.kwargs['params']['directory'], model_path.rsplit('/', 1)[0])
                    self.assertEqual(any(call.args[3] == 'rm' for call in docker.call_args_list), cleanup)
                    self.assertEqual(pool.quarantine.called, error is BatchUnknown)
                    pool.release.assert_called_once_with('http://model')
