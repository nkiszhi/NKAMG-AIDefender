"""Authenticated usage projection shares live policy and durable intake counts."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
import main
from app.api_quota import charge, usage
from app.detection_queue import DetectionTaskStore


class UsageTests(unittest.TestCase):
    def test_day_boundary_owner_isolation_remaining_and_unlimited(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DetectionTaskStore(Path(directory) / 'queue.sqlite3', 3600)
            unlimited = {'minute_limit': None, 'daily_limit': None, 'lifetime_limit': None, 'enabled': True}
            midnight = 1767283200
            with store._connect() as connection:
                charge(connection, 1, 'older', unlimited, midnight - 29 * 86400 - 1)
                charge(connection, 1, 'first_day', unlimited, midnight - 29 * 86400)
                charge(connection, 1, 'yesterday', unlimited, midnight - 1)
                charge(connection, 1, 'single', unlimited, midnight)
                charge(connection, 1, 'batch:b:i', unlimited, midnight + 1)
                charge(connection, 2, 'other', unlimited, midnight + 1)
                limited = usage(connection, 1, dict(unlimited, minute_limit=1, daily_limit=2), midnight + 2)
                self.assertEqual(limited['periods']['daily'], {'used': 2, 'limit': 2, 'remaining': 0})
                self.assertEqual(limited['periods']['minute']['remaining'], 0)
                self.assertEqual(limited['periods']['lifetime']['used'], 5)
                self.assertTrue(limited['reset_at'].endswith('+08:00'))
                history = limited['history']
                self.assertEqual(len(history), 30)
                self.assertEqual(history[0], {'date': '2025-12-04', 'used': 1})
                self.assertEqual(history[1], {'date': '2025-12-05', 'used': 0})
                self.assertEqual(history[-2:], [
                    {'date': '2026-01-01', 'used': 1},
                    {'date': '2026-01-02', 'used': 2},
                ])
                admin = usage(connection, 1, unlimited, midnight + 62)
                self.assertIsNone(admin['periods']['daily']['remaining'])
                self.assertEqual(admin['periods']['minute']['used'], 0)


class UsageRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_identity_csrf_own_counts_and_disabled_policy(self):
        policy = {'minute_limit': 4, 'daily_limit': 500, 'lifetime_limit': None, 'enabled': False}
        with tempfile.TemporaryDirectory() as directory:
            store = DetectionTaskStore(Path(directory) / 'queue.sqlite3', 3600)
            with patch.object(main, 'task_store', store), patch.object(main, 'platform_service'), \
                    patch.object(main, 'SessionService') as sessions, patch.object(main, 'ApiKeyService') as keys:
                sessions.return_value.require_csrf.return_value = {'user': {'id': 17, 'capabilities': ['detection.file']}}
                keys.return_value.account_policy.return_value = policy
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='http://test', cookies={main.COOKIE_NAME: 'owner'}) as client:
                    response = await client.post(
                        '/detect/account/api-usage',
                        json={'user_id': 99},
                        headers={'X-CSRF-Token': 'session-csrf-token'},
                    )
                    self.assertEqual(response.status_code, 200)
                    self.assertIn('no-store', response.headers['cache-control'])
                    self.assertFalse(response.json()['enabled'])
                    self.assertEqual(response.json()['periods']['daily']['remaining'], 500)
                    keys.return_value.account_policy.assert_called_once_with(17)
                    sessions.return_value.require_csrf.assert_called_once_with(
                        'owner', 'session-csrf-token')
                    sessions.return_value.require_csrf.side_effect = main.HTTPException(403)
                    self.assertEqual((await client.post(
                        '/detect/account/api-usage',
                        headers={'X-CSRF-Token': 'invalid-token'},
                    )).status_code, 403)
                    sessions.return_value.require_csrf.side_effect = main.HTTPException(401)
                    self.assertEqual((await client.post(
                        '/detect/account/api-usage',
                        headers={'X-CSRF-Token': 'invalid-token'},
                    )).status_code, 401)
