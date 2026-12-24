import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

import main
from app.detection_queue import DetectionTaskStore


class AccountDetectionAccessTests(unittest.IsolatedAsyncioTestCase):
    async def test_account_list_includes_owned_key_tasks_and_paginates(self):
        with tempfile.TemporaryDirectory() as folder:
            store = DetectionTaskStore(Path(folder) / 'tasks.sqlite3', 3600)
            for number, owner, source in [
                (1, 17, 'account'), (2, 18, 'account'), (3, 17, 'account'),
                (4, 17, 'account'), (5, 17, 'api'), (6, 18, 'api'),
            ]:
                store.create(f'{number:032x}', f'{number}.exe', Path(folder) / str(number), 10,
                             sha256='b' * 64, request_source=source, owner_user_id=owner,
                             api_policy={'enabled': True, 'minute_limit': None, 'daily_limit': None,
                                         'lifetime_limit': None} if source == 'api' else None)

            def identity(token):
                if token == 'owner':
                    return {'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}
                raise HTTPException(401, '请登录账号')

            with patch.object(main, 'task_store', store), \
                 patch.object(main, 'platform_service', return_value=object()), \
                 patch.object(main, 'SessionService') as sessions:
                sessions.return_value.require_capability.side_effect = lambda token, capability: identity(token)
                sessions.return_value.require_csrf.side_effect = lambda token, csrf: identity(token)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='http://test') as client:
                    anonymous = await client.post('/detect/account/tasks/list', json={'limit': 2})
                    client.cookies.set(main.COOKIE_NAME, 'owner')
                    first = await client.post('/detect/account/tasks/list', json={'limit': 2})
                    second = await client.post('/detect/account/tasks/list', json={'limit': 2, 'before_id': first.json()['next_before_id']})
            self.assertEqual(anonymous.status_code, 401)
            self.assertEqual([item['filename'] for item in first.json()['tasks']], ['5.exe', '4.exe'])
            self.assertEqual([item['filename'] for item in second.json()['tasks']], ['3.exe', '1.exe'])
            self.assertIsNone(second.json()['next_before_id'])
            self.assertIn('no-store', first.headers['cache-control'])

    async def test_filters_match_all_owned_rows_and_date_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            store = DetectionTaskStore(Path(folder) / 'tasks.sqlite3', 3600)
            for number, owner, filename, timestamp in [
                (1, 17, 'old.exe', '2026-12-09T23:59:59'),
                (2, 17, 'target_100%.exe', '2026-12-10T00:00:00'),
                (3, 18, 'target_100%.exe', '2026-12-10T12:00:00'),
                (4, 17, 'target_100%.exe', '2026-12-10T23:59:59.999999'),
                (5, 17, 'target_100%.exe', '2026-12-11T00:00:00'),
                (6, 17, 'targetX100Y.exe', '2026-12-10T12:00:00'),
            ]:
                store.create(f'{number:032x}', filename, Path(folder) / str(number), 10,
                             sha256=f'{number:064x}', request_source='account', owner_user_id=owner)
                with store._connect() as connection:
                    connection.execute('UPDATE detection_tasks SET created_at=?,status=? WHERE task_id=?',
                                       (timestamp, 'completed', f'{number:032x}'))
            first = store.list_for_owner(17, 1, q='target_100%', status='completed',
                                         start_at='2026-12-10T00:00:00', end_at='2026-12-11T00:00:00')
            second = store.list_for_owner(17, 1, first['next_before_id'], q='target_100%', status='completed',
                                          start_at='2026-12-10T00:00:00', end_at='2026-12-11T00:00:00')
            self.assertEqual([row['task_id'] for row in first['tasks']], [f'{4:032x}'])
            self.assertEqual([row['task_id'] for row in second['tasks']], [f'{2:032x}'])
            self.assertIsNone(second['next_before_id'])
            self.assertEqual(len(store.list_for_owner(17, 50, q=f'{2:064x}')['tasks']), 1)
            self.assertEqual(store.list_for_owner(17, 50, status='running')['tasks'], [])

    async def test_invalid_filter_dates_and_status_are_rejected(self):
        with patch.object(main, 'platform_service', return_value=object()), \
             patch.object(main, 'SessionService') as sessions:
            sessions.return_value.require_capability.return_value = {'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='http://test') as client:
                for payload in [{'date_from': '2026-12-11', 'date_to': '2026-12-10'},
                                {'date_from': 'invalid'}, {'status': 'invalid'}, {'date_to': '9999-12-31'}]:
                    result = await client.post('/detect/account/tasks/list', json=payload)
                    self.assertEqual(result.status_code, 422)

    async def test_account_preflight_hit_is_persistent_and_owned(self):
        with tempfile.TemporaryDirectory() as folder:
            store = DetectionTaskStore(Path(folder) / 'tasks.sqlite3', 3600)
            body = main.UploadPreflight(sha256='b' * 64, filename='sample.exe', file_size=4)
            current_record = {
                'sha256': 'b' * 64, 'source': 'malicious_pe',
                'model_version': main.settings.model_revision, 'detection_status': 'completed',
                'codefender_result': {'result': 'Malicious'},
                **{name: {'result': 'Malicious'} for name in main.DEFAULT_MODEL_NAMES},
            }
            with patch.object(main, 'task_store', store), \
                 patch.object(main.sample_repository, 'find_malicious', return_value=current_record):
                result = await main._upload_preflight(body, 'a' * 32, 17)
                repeated = await main._upload_preflight(body, 'a' * 32, 17)
                with self.assertRaises(HTTPException) as denied:
                    await main._upload_preflight(body, 'a' * 32, 18)
            self.assertEqual(result, repeated)
            self.assertFalse(result['upload_required'])
            self.assertEqual(denied.exception.status_code, 404)
            self.assertEqual(store.get_for_owner('a' * 32, 17)['status'], 'completed')
            self.assertEqual(store.detection_summary()['received_total'], 1)

    async def test_account_upload_queues_and_checks_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = DetectionTaskStore(root / 'tasks.sqlite3', 3600)
            sample = root / 'upload'
            sample.write_bytes(b'test')
            info = {'filename': 'sample.exe', 'sha256': 'b' * 64, 'file_size': 4, 'is_pe': True}
            with patch.object(main, 'task_store', store), \
                 patch.object(main, '_account_identity', AsyncMock(return_value={'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}})), \
                 patch.object(main, 'save_upload', AsyncMock(return_value=(sample, info))), \
                 patch.object(main, '_lookup_uploaded_sample', AsyncMock(return_value=(None, None))), \
                 patch.object(main, 'task_wakeup'):
                response = main.Response()
                result = await main._account_detect_file({'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}, response, object(), 'a' * 32, 'b' * 64)
                self.assertEqual(result['status'], 'queued')
                self.assertEqual(response.status_code, 202)
                self.assertTrue(sample.exists())
                self.assertIsNone(store.get_for_owner('a' * 32, 18))
                mismatch = root / 'mismatch'
                mismatch.write_bytes(b'test')
                with patch.object(main, 'save_upload', AsyncMock(return_value=(mismatch, info))):
                    with self.assertRaises(HTTPException) as rejected:
                        await main._account_detect_file({'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}, main.Response(), object(), 'c' * 32, 'd' * 64)
                self.assertEqual(rejected.exception.status_code, 409)
                self.assertFalse(mismatch.exists())

    async def test_account_result_requires_the_owning_session(self):
        with tempfile.TemporaryDirectory() as folder:
            store = DetectionTaskStore(Path(folder) / 'tasks.sqlite3', 3600)
            task_id = 'a' * 32
            store.create(task_id, 'sample.exe', Path(folder) / 'sample', 10,
                         sha256='b' * 64, request_source='api', file_size=123, owner_user_id=17,
                         api_policy={'enabled': True, 'minute_limit': None, 'daily_limit': None,
                                     'lifetime_limit': None})
            store.complete(task_id, {'sha256': 'b' * 64})

            def identity(token):
                if token == 'owner':
                    return {'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}
                if token == 'other':
                    return {'user': {'id': 18, 'capabilities': ['detection.file', 'query.sha256']}}
                raise HTTPException(401, '请登录账号')

            transport = httpx.ASGITransport(app=main.app)
            with patch.object(main, 'task_store', store), \
                 patch.object(main, 'platform_service', return_value=object()), \
                 patch.object(main, 'SessionService') as sessions:
                sessions.return_value.require_capability.side_effect = lambda token, capability: identity(token)
                sessions.return_value.require_csrf.side_effect = lambda token, csrf: identity(token)
                async with httpx.AsyncClient(transport=transport, base_url='http://test') as client:
                    payload = {'task_id': task_id}
                    anonymous = await client.post('/detect/account/tasks/query', json=payload)
                    other = await client.post('/detect/account/tasks/query', json=payload,
                                              cookies={main.COOKIE_NAME: 'other'})
                    owner = await client.post('/detect/account/tasks/query', json=payload,
                                              cookies={main.COOKIE_NAME: 'owner'})
                    legacy = await client.post('/detect/tasks/query', json=payload)
                    preflight = await client.post('/detect/preflight', headers={'X-Detection-ID': task_id},
                                                  json={'sha256': 'b' * 64, 'filename': 'sample.exe', 'file_size': 1})
            self.assertEqual(anonymous.status_code, 401)
            self.assertEqual(other.status_code, 404)
            self.assertEqual(owner.status_code, 200)
            self.assertEqual(owner.json()['result']['sha256'], 'b' * 64)
            self.assertIn('no-store', owner.headers['cache-control'])
            self.assertEqual(legacy.status_code, 404)
            self.assertEqual(preflight.status_code, 404)

    async def test_cancel_during_save_cleans_file_after_save_finishes(self):
        with tempfile.TemporaryDirectory() as folder:
            sample = Path(folder) / 'upload'
            entered = asyncio.Event()
            release = asyncio.Event()
            async def save(file):
                entered.set()
                await release.wait()
                sample.write_bytes(b'test')
                return sample, {'filename': 'a.exe', 'sha256': 'b' * 64, 'file_size': 4, 'is_pe': True}
            with patch.object(main, 'save_upload', side_effect=save), patch.object(main, 'task_store') as store:
                store.get.return_value = None
                store.request_was_recorded.return_value = False
                task = asyncio.create_task(main._account_detect_file(
                    {'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}},
                    main.Response(), object(), 'a' * 32, 'b' * 64))
                await asyncio.wait_for(entered.wait(), 5)
                task.cancel()
                release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                store.create.assert_not_called()
            self.assertFalse(sample.exists())

    async def test_cancel_during_admission_preserves_accepted_file(self):
        with tempfile.TemporaryDirectory() as folder:
            sample = Path(folder) / 'upload'
            sample.write_bytes(b'test')
            store = DetectionTaskStore(Path(folder) / 'queue.sqlite3', 3600)
            create = store.create
            entered = threading.Event()
            release = threading.Event()
            def blocked_create(*args, **kwargs):
                entered.set()
                if not release.wait(5):
                    raise RuntimeError('test admission wait timed out')
                return create(*args, **kwargs)
            info = {'filename': 'a.exe', 'sha256': 'b' * 64, 'file_size': 4, 'is_pe': True}
            with patch.object(main, 'task_store', store), patch.object(store, 'create', side_effect=blocked_create), \
                 patch.object(main, 'save_upload', AsyncMock(return_value=(sample, info))), \
                 patch.object(main, '_lookup_uploaded_sample', AsyncMock(return_value=(None, None))), \
                 patch.object(main, 'task_wakeup') as wakeup:
                task = asyncio.create_task(main._account_detect_file(
                    {'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}},
                    main.Response(), object(), 'a' * 32, 'b' * 64))
                try:
                    self.assertTrue(await asyncio.to_thread(entered.wait, 5))
                    task.cancel()
                finally:
                    release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                wakeup.set.assert_called_once()
            self.assertEqual(store.get('a' * 32)['status'], 'queued')
            self.assertTrue(sample.exists())
