"""Route authentication regression tests use isolated stores and no live database."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi import HTTPException

import main
from app.api_access import ApiKeyService
from app.detection_queue import DetectionTaskStore
from app.platform_sessions import SessionService

SHA = 'a' * 64
TASK = 'b' * 32


class ProtectedRouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.store = DetectionTaskStore(Path(self.folder.name) / 'tasks.sqlite3', 60)
        registration = MagicMock()
        registration.digest.return_value = b'csrf-test-digest'
        self.sessions = SessionService(registration)
        self.capabilities = ['query.sha256', 'detection.file', 'detection.url']
        self.sessions.identity = lambda token: self.session_identity(token)
        self.key_identity = {'user_id': 17, 'role': 'user', 'capabilities': ['query.sha256'],
                             'policy': {'enabled': True, 'minute_limit': 2}}
        self.keys = MagicMock()
        self.keys.authenticate.side_effect = self.authenticate
        self.keys.policy_for.return_value = self.key_identity['policy']
        self.lookup = MagicMock(return_value={'sha256': SHA, 'source': 'malicious_pe',
                                               '_source_db': 'private', '_source_table': 'sample_aa'})
        self.patches = [patch.object(main, 'task_store', self.store),
                        patch.object(main, 'platform_service', return_value=MagicMock()),
                        patch.object(main, 'SessionService', return_value=self.sessions),
                        patch.object(main, 'ApiKeyService', return_value=self.keys),
                        patch.object(main.sample_repository, 'find_by_hash', self.lookup),
                        patch.object(main.sample_repository, 'find_malicious', self.lookup)]
        for item in self.patches:
            item.start()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='http://test')

    async def asyncTearDown(self):
        await self.client.aclose()
        for item in reversed(self.patches):
            item.stop()
        self.folder.cleanup()

    def session_identity(self, token):
        if token != 'owner':
            raise HTTPException(401, '请登录账号')
        return {'user': {'id': 17, 'capabilities': self.capabilities}}

    def authenticate(self, authorization, capability):
        if authorization != 'Bearer valid':
            raise HTTPException(401, 'API Key 无效')
        if capability not in self.key_identity['capabilities'] or not self.key_identity['policy']['enabled']:
            raise HTTPException(403, '当前账号没有此项 API 权限')
        return self.key_identity

    async def test_anonymous_and_forged_identity_are_rejected_before_lookup(self):
        headers = {'X-User-ID': '17', 'X-Role': 'admin'}
        for method, path, body in [
            ('GET', f'/samples/{SHA}', None),
            ('GET', f'/sample-search?value={SHA}', None),
            ('POST', '/detect/account/tasks/query', {'task_id': TASK}),
        ]:
            response = await self.client.request(method, path, json=body, headers=headers)
            self.assertEqual(response.status_code, 401, path)
        self.lookup.assert_not_called()

    async def test_upload_auth_runs_before_multipart_parser(self):
        with patch.object(main, 'single_file_form') as form, patch.object(main, 'save_upload') as save:
            for path in ['/detect/account', '/api/v2/detect']:
                response = await self.client.post(path, content=b'invalid multipart', headers={
                    'Content-Type': 'multipart/form-data; boundary=broken',
                    'X-Detection-ID': TASK, 'X-Expected-SHA256': SHA})
                self.assertEqual(response.status_code, 401, path)
            form.assert_not_called()
            save.assert_not_called()

    async def test_guest_queries_and_explicit_invalid_credentials(self):
        response = await self.client.post('/sample-search', json={'value': SHA})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('private', response.text)
        response = await self.client.post('/sample-search', json={'value': SHA}, headers={'Authorization': 'Bearer invalid'})
        self.assertEqual(response.status_code, 401)
        with patch.object(main, '_dga_predict', AsyncMock(return_value={'verdict': 'Benign'})) as proxy:
            response = await self.client.post('/dga/predict', json={'input': 'example.com'})
            self.assertEqual(response.status_code, 200)
            proxy.assert_awaited_once()
        response = await self.client.post('/detect/preflight',
                                          json={'sha256': SHA, 'filename': 'a.exe', 'file_size': 1},
                                          headers={'X-Detection-ID': TASK})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()['upload_required'])

    async def test_expired_session_cookie_does_not_disable_guest_detection(self):
        body = {'sha256': SHA, 'filename': 'a.exe', 'file_size': 1}
        with patch.object(main, '_upload_preflight', new=AsyncMock(return_value={'upload_required': False})):
            self.client.cookies.set(main.COOKIE_NAME, 'expired')
            response = await self.client.post('/detect/preflight', json=body,
                                              headers={'X-Detection-ID': TASK})
            self.assertEqual(response.status_code, 200)
            self.assertIn('Max-Age=0', response.headers.get('set-cookie', ''))

            self.client.cookies.set(main.COOKIE_NAME, 'owner')
            response = await self.client.post('/detect/preflight', json=body,
                                              headers={'X-Detection-ID': TASK})
            self.assertEqual(response.status_code, 403)

        self.client.cookies.set(main.COOKIE_NAME, 'expired-upload')
        with patch.object(main, '_account_detect_file', new=AsyncMock(return_value={'accepted': True})):
            response = await self.client.post('/detect', files={'file': ('a.exe', b'x')},
                                              headers={'X-Detection-ID': TASK})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['accepted'])
        self.assertIn('Max-Age=0', response.headers.get('set-cookie', ''))

    async def test_expired_session_cookie_does_not_disable_guest_url_detection(self):
        with patch.object(main, '_dga_predict', new=AsyncMock(return_value={'verdict': 'Benign'})) as proxy:
            self.client.cookies.set(main.COOKIE_NAME, 'expired')
            response = await self.client.post('/dga/predict', json={'input': 'example.com'})
            self.assertEqual(response.status_code, 200)
            self.assertIn('Max-Age=0', response.headers.get('set-cookie', ''))
            proxy.assert_awaited_once()

            self.client.cookies.set(main.COOKIE_NAME, 'owner')
            response = await self.client.post('/dga/predict', json={'input': 'example.com'},
                                              headers={'X-CSRF-Token': self.sessions.csrf_token('owner')})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(proxy.await_count, 2)

    async def test_logged_in_url_detection_requires_csrf_and_permission(self):
        self.client.cookies.set(main.COOKIE_NAME, 'owner')
        with patch.object(main, '_dga_predict', new=AsyncMock(return_value={'verdict': 0})) as proxy:
            response = await self.client.post('/dga/predict', json={'input': 'example.com'})
            self.assertEqual(response.status_code, 403)
            for role in ['user', 'advanced']:
                with self.subTest(role=role):
                    identity = self.session_identity('owner')
                    identity['user']['role'] = role
                    with patch.object(self.sessions, 'identity', return_value=identity):
                        response = await self.client.post('/dga/predict', json={'input': 'example.com'},
                            headers={'X-CSRF-Token': self.sessions.csrf_token('owner')})
                    self.assertEqual(response.status_code, 200)
            self.capabilities.remove('detection.url')
            response = await self.client.post('/dga/predict', json={'input': 'example.com'},
                headers={'X-CSRF-Token': self.sessions.csrf_token('owner')})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(proxy.await_count, 2)

    async def test_expired_session_cookie_does_not_disable_guest_sha256_search(self):
        with patch.object(main, '_search_sample_hash', new=AsyncMock(return_value={'success': True})) as search:
            self.client.cookies.set(main.COOKIE_NAME, 'expired')
            response = await self.client.post('/sample-search', json={'value': SHA})
            self.assertEqual(response.status_code, 200)
            self.assertIn('Max-Age=0', response.headers.get('set-cookie', ''))
            search.assert_awaited_once_with(SHA)

            self.client.cookies.set(main.COOKIE_NAME, 'owner')
            response = await self.client.post('/sample-search', json={'value': SHA})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(search.await_count, 1)

    async def test_guest_detection_fails_closed_when_session_store_is_unavailable(self):
        self.sessions.identity = MagicMock(side_effect=RuntimeError('database unavailable'))
        self.client.cookies.set(main.COOKIE_NAME, 'unverifiable')
        response = await self.client.post('/detect/preflight',
                                          json={'sha256': SHA, 'filename': 'a.exe', 'file_size': 1},
                                          headers={'X-Detection-ID': TASK})
        self.assertEqual(response.status_code, 503)

    async def test_auth_me_expires_invalid_session_cookie(self):
        import app.platform_auth as auth_routes
        with patch.object(auth_routes, 'SessionService', return_value=self.sessions), \
             patch.object(auth_routes, 'service', return_value=MagicMock()):
            self.client.cookies.set(main.COOKIE_NAME, 'expired')
            response = await self.client.get('/auth/me')
        self.assertEqual(response.status_code, 401)
        self.assertIn('Max-Age=0', response.headers.get('set-cookie', ''))

    async def test_session_csrf_origin_and_capability(self):
        self.client.cookies.set(main.COOKIE_NAME, 'owner')
        headers = {'X-CSRF-Token': self.sessions.csrf_token('owner')}
        response = await self.client.post('/sample-search', json={'value': SHA})
        self.assertEqual(response.status_code, 403)
        response = await self.client.post('/sample-search', json={'value': SHA},
                                          headers=dict(headers, Origin='https://untrusted.example'))
        self.assertEqual(response.status_code, 403)
        response = await self.client.post('/sample-search', json={'value': SHA}, headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('private', response.text)
        self.assertNotIn('sample_aa', response.text)
        self.capabilities.clear()
        response = await self.client.get('/sample-search', params={'value': SHA})
        self.assertEqual(response.status_code, 403)
        with patch.object(main, '_dga_predict', AsyncMock()) as proxy:
            response = await self.client.post('/dga/predict', json={'input': 'example.com'}, headers=headers)
            self.assertEqual(response.status_code, 403)
            proxy.assert_not_called()

    async def test_query_key_rate_is_persistent_and_zero_is_denied(self):
        headers = {'Authorization': 'Bearer valid'}
        for _ in range(2):
            response = await self.client.post('/sample-search', json={'value': SHA}, headers=headers)
            self.assertEqual(response.status_code, 200)
        with patch.object(main, 'task_store', DetectionTaskStore(self.store.path, 60)):
            response = await self.client.get(f'/samples/{SHA}', headers=headers)
        self.assertEqual(response.status_code, 429)
        self.assertIn('retry-after', response.headers)
        self.key_identity['policy']['minute_limit'] = None
        self.assertEqual((await self.client.get(f'/samples/{SHA}', headers=headers)).status_code, 200)
        self.key_identity['policy']['minute_limit'] = 0
        self.assertEqual((await self.client.get(f'/samples/{SHA}', headers=headers)).status_code, 429)
        self.keys.authenticate.assert_called_with('Bearer valid', 'query.sha256')

    async def test_invalid_disabled_and_query_only_keys(self):
        for authorization, status in [('Bearer invalid', 401), ('Bearer valid', 200)]:
            response = await self.client.get(f'/samples/{SHA}', headers={'Authorization': authorization})
            self.assertEqual(response.status_code, status)
        # A query-only key cannot use detection, even with forged role headers.
        response = await self.client.post('/api/v2/detect', headers={
            'Authorization': 'Bearer valid', 'X-Role': 'admin'})
        self.assertEqual(response.status_code, 403)
        self.key_identity['policy']['enabled'] = False
        self.assertEqual((await self.client.get(f'/samples/{SHA}', headers={
            'Authorization': 'Bearer valid'})).status_code, 403)

    async def test_v1_and_v2_task_ownership_and_poll_limit(self):
        self.key_identity['capabilities'].append('detection.file')
        self.store.create(TASK, 'a.exe', Path('sample'), 10, sha256=SHA,
                          request_source='api', owner_user_id=18, api_policy={})
        headers = {'Authorization': 'Bearer valid', 'X-User-ID': '18', 'X-Role': 'admin'}
        for path in ['/api/v1/detect/tasks/query', '/api/v2/detect/tasks/query']:
            response = await self.client.post(path, json={'task_id': TASK}, headers=headers)
            self.assertEqual(response.status_code, 404)
        response = await self.client.get(f'/api/v1/detect/tasks/{TASK}?wait_seconds=0', headers=headers)
        self.assertEqual(response.status_code, 404)
        self.key_identity['user_id'] = 18
        self.key_identity['policy']['minute_limit'] = 0
        response = await self.client.get(f'/api/v1/detect/tasks/{TASK}?wait_seconds=0', headers=headers)
        self.assertEqual(response.status_code, 404)
        for _ in range(60):
            self.store.limit_api_poll(18)
        self.assertEqual((await self.client.post('/api/v2/detect/tasks/query',
            json={'task_id': TASK}, headers=headers)).status_code, 429)


class PermissionOverrideTests(unittest.TestCase):
    def test_effective_permission_override_and_live_key_status(self):
        for permissions, overrides, capability, expected in [
            (['detection.file'], [{'capability': 'query.sha256', 'effect': 'allow'}], 'query.sha256', 200),
            (['query.sha256'], [{'capability': 'query.sha256', 'effect': 'deny'}], 'query.sha256', 403),
            (['query.sha256'], [], 'detection.file', 403),
        ]:
            with self.subTest(capability=capability, expected=expected):
                database = MagicMock()
                cursor = database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
                cursor.fetchone.side_effect = [
                    {'user_id': 17, 'key_id': 1, 'role_id': 2, 'role': 'user'},
                    {'enabled': True, 'minute_limit': 4}, None]
                cursor.fetchall.side_effect = [[{'capability': value} for value in permissions], overrides]
                service = ApiKeyService(database)
                if expected == 200:
                    identity = service.authenticate('Bearer aid_' + 'a' * 43, capability)
                    self.assertIn(capability, identity['capabilities'])
                else:
                    with self.assertRaises(HTTPException) as denied:
                        service.authenticate('Bearer aid_' + 'a' * 43, capability)
                    self.assertEqual(denied.exception.status_code, expected)
                self.assertIn("k.status='active' AND u.status='active'", cursor.execute.call_args_list[0].args[0])
