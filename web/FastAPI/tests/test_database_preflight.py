import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi import Response

import main
from app.detection_queue import DetectionTaskStore


class DatabasePreflightTests(unittest.TestCase):
    def test_sha_lookup_does_not_access_model_queue(self):
        with patch.object(main, '_query_identity', AsyncMock()), patch.object(main.sample_repository, 'find_malicious', return_value={'sha256': 'a' * 64, 'source': 'malicious_pe'}), \
             patch.object(main, 'task_store') as store, \
             patch.object(main, 'scan_file') as scan:
            result = asyncio.run(main.sample_by_sha256('a' * 64, None))
        self.assertTrue(result['database_hit'])
        store.begin_hash_query.assert_called_once_with('sha256', 'a' * 64)
        store.finish_hash_query.assert_called_once_with(store.begin_hash_query.return_value, 'hit', 'a' * 64, 'malicious_library')
        store.get.assert_not_called()
        store.create.assert_not_called()
        store.claim_next.assert_not_called()
        scan.assert_not_called()

    def run_upload(self, folder, record=None, error=None):
        root = Path(folder)
        sample = root / 'upload.pe'
        sample.write_bytes(b'test fixture')
        info = dict(filename='sample.exe', sha256='a' * 64, md5='b' * 32,
                    file_size=12, file_type='exe64', is_pe=True, pe_info={}, query_result={})
        store = DetectionTaskStore(root / 'tasks.sqlite3', 3600)
        # Fill every model queue slot. Database hits should still return.
        capacity = main.settings.max_queued_scans + main.settings.max_concurrent_scans
        for index in range(capacity):
            store.create(str(index), 'busy', root / str(index), capacity)
        response = Response()
        with patch.object(main, '_query_identity', AsyncMock()), patch.object(main, 'task_store', store), \
             patch.object(main, 'save_upload', AsyncMock(return_value=(sample, info))), \
             patch.object(main.sample_repository, 'find_malicious', return_value=record, side_effect=error) as lookup, \
             patch.object(main, 'scan_file') as scan:
            try:
                result = asyncio.run(main._account_detect_file({'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}, response, object(), 'c' * 32, 'a' * 64))
            except main.HTTPException as exc:
                result = exc
            lookup.assert_called_once_with(info['sha256'])
            scan.assert_not_called()
        self.assertFalse(sample.exists())
        if record:
            self.assertEqual(store.get('c' * 32)['status'], 'completed')
        else:
            self.assertIsNone(store.get('c' * 32))
        return result, response

    @staticmethod
    def current_record(sha):
        return {
            'sha256': sha, 'source': 'malicious_pe', 'model_version': main.settings.model_revision,
            'detection_status': 'completed', 'codefender_result': {'result': 'Malicious'},
            **{name: {'result': 'Malicious'} for name in main.DEFAULT_MODEL_NAMES},
        }

    def test_known_upload_returns_even_when_model_queue_is_full(self):
        with tempfile.TemporaryDirectory() as folder:
            result, response = self.run_upload(folder, record=self.current_record('a' * 64))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(result['result']['database_hit'])
        self.assertTrue(result['result']['model_skipped'])
        self.assertEqual(result['result']['detection_mode'], 'models')

    def test_database_record_appearing_after_preflight_does_not_archive_duplicate_upload(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sample = root / 'upload.pe'
            sample.write_bytes(b'test')
            row = {'request_source': 'web', 'filename': 'sample.exe',
                   'created_at': '2026-11-18T12:00:00', 'sha256': 'a' * 64}
            known = {'sha256': 'a' * 64, 'is_pe': True, 'record_found': True,
                     'model_skipped': True, 'detection_mode': 'models',
                     'exe_result': {'MalConv': {'result': 'Malicious'}}}
            with patch.object(main, 'task_store') as store, \
                 patch.object(main, '_run_detection', return_value=known), \
                 patch.object(main, 'aidpe_outbox') as outbox, \
                 patch.object(main.settings, 'aidpe_sample_root', root / 'archive'):
                store.memory_failure.return_value = False
                asyncio.run(main._process_detection_task('a' * 32, sample, row))
            self.assertFalse(sample.exists())
            self.assertFalse((root / 'archive').exists())
            outbox.enqueue.assert_not_called()

    def test_unknown_upload_still_obeys_model_queue_capacity(self):
        with tempfile.TemporaryDirectory() as folder:
            result, _ = self.run_upload(folder)
        self.assertEqual(result.status_code, 429)

    def test_database_outage_does_not_claim_a_hit_or_bypass_queue(self):
        with tempfile.TemporaryDirectory() as folder:
            result, _ = self.run_upload(folder, error=RuntimeError('private database failure'))
        self.assertEqual(result.status_code, 429)

    def test_unknown_upload_is_queued_without_starting_models_in_request(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sample = root / 'upload.pe'
            sample.write_bytes(b'test')
            info = dict(filename='sample.exe', sha256='a' * 64, is_pe=True, file_size=4)
            store = DetectionTaskStore(root / 'tasks.sqlite3', 3600)
            response = Response()
            with patch.object(main, '_query_identity', AsyncMock()), patch.object(main, 'task_store', store), \
                 patch.object(main, 'save_upload', AsyncMock(return_value=(sample, info))), \
                 patch.object(main.sample_repository, 'find_malicious', return_value=None), \
                 patch.object(main, 'scan_file') as scan:
                result = asyncio.run(main._account_detect_file({'user': {'id': 17, 'capabilities': ['detection.file', 'query.sha256']}}, response, object(), 'c' * 32, 'a' * 64))
                scan.assert_not_called()
            self.assertEqual(response.status_code, 202)
            self.assertEqual(result['status'], 'queued')
            self.assertEqual(store.get('c' * 32)['status'], 'queued')
            self.assertTrue(sample.exists())
