import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.platform_auth import app


class NotificationPreferenceTests(unittest.TestCase):
    def setUp(self):
        self.registration = MagicMock()
        self.connection = self.registration.database.connect.return_value.__enter__.return_value
        self.cursor = self.connection.cursor.return_value.__enter__.return_value
        self.service_patch = patch('app.platform_auth.service', return_value=self.registration)
        self.session_patch = patch('app.platform_auth.SessionService')
        self.service_patch.start()
        self.sessions = self.session_patch.start().return_value
        self.addCleanup(self.service_patch.stop)
        self.addCleanup(self.session_patch.stop)
        self.sessions.identity.return_value = {'user': {'id': 17}}
        self.sessions.require_csrf.return_value = {'user': {'id': 17}}
        self.client = TestClient(app)

    def test_read_defaults_and_saved_values_are_owned_and_uncached(self):
        for row, single, batch in [(None, False, True),
                                   ({'single_email_enabled': 0, 'batch_email_enabled': 0}, False, False),
                                   ({'single_email_enabled': 1, 'batch_email_enabled': 0}, True, False)]:
            self.cursor.fetchone.return_value = row
            response = self.client.get('/auth/notification-preferences')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'single_email_enabled': single, 'batch_email_enabled': batch,
                                               'detection_email_enabled': single or batch})
            self.assertEqual(response.headers['cache-control'], 'no-store')
            self.assertEqual(self.cursor.execute.call_args.args[1], (17,))

    def test_save_uses_csrf_identity_and_commits_explicit_boolean(self):
        for enabled in (False, True):
            response = self.client.put('/auth/notification-preferences',
                                       json={'detection_email_enabled': enabled},
                                       headers={'X-CSRF-Token': 'fixture-csrf'})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'single_email_enabled': enabled, 'batch_email_enabled': enabled,
                                               'detection_email_enabled': enabled})
            self.assertEqual(self.cursor.execute.call_args.args[1], (17, enabled, enabled, enabled, enabled))
            self.assertIn('ON DUPLICATE KEY UPDATE', self.cursor.execute.call_args.args[0])
            self.assertEqual(self.sessions.require_csrf.call_args.args[1], 'fixture-csrf')
        self.assertEqual(self.connection.commit.call_count, 2)

    def test_independent_switches_are_saved_without_coupling(self):
        for single, batch in [(False, True), (True, False), (False, False), (True, True)]:
            response = self.client.put('/auth/notification-preferences', json={
                'single_email_enabled': single, 'batch_email_enabled': batch})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['single_email_enabled'], single)
            self.assertEqual(response.json()['batch_email_enabled'], batch)
            self.assertEqual(self.cursor.execute.call_args.args[1], (17, single, batch, single, batch))

    def test_anonymous_and_invalid_csrf_cannot_access_database(self):
        self.sessions.identity.side_effect = HTTPException(401)
        self.sessions.require_csrf.side_effect = HTTPException(403)
        self.assertEqual(self.client.get('/auth/notification-preferences').status_code, 401)
        self.assertEqual(self.client.put('/auth/notification-preferences',
                         json={'detection_email_enabled': False}).status_code, 403)
        self.registration.database.connect.assert_not_called()

    def test_cannot_set_other_user_or_coerce_non_boolean_values(self):
        for body in ({'detection_email_enabled': False, 'user_id': 29}, {},
                     {'detection_email_enabled': 'false'}, {'detection_email_enabled': 1},
                     {'single_email_enabled': True}, {'single_email_enabled': None, 'batch_email_enabled': True},
                     {'single_email_enabled': 'false', 'batch_email_enabled': True},
                     {'single_email_enabled': True, 'batch_email_enabled': False, 'detection_email_enabled': True}):
            self.assertEqual(self.client.put('/auth/notification-preferences', json=body).status_code, 422)
        self.registration.database.connect.assert_not_called()

    def test_cross_origin_save_is_rejected(self):
        response = self.client.put('/auth/notification-preferences',
                                   json={'detection_email_enabled': False},
                                   headers={'Origin': 'https://untrusted.example'})
        self.assertEqual(response.status_code, 403)
        self.registration.database.connect.assert_not_called()

    def test_database_failures_are_safe_and_never_acknowledged_as_saved(self):
        self.cursor.execute.side_effect = RuntimeError('private database details')
        for response in (self.client.get('/auth/notification-preferences'),
                         self.client.put('/auth/notification-preferences',
                                         json={'detection_email_enabled': False})):
            self.assertEqual(response.status_code, 503)
            self.assertNotIn('private', response.text)
        self.connection.commit.assert_not_called()

    def test_account_change_reads_the_current_identity(self):
        self.cursor.fetchone.return_value = None
        for user_id in (17, 29):
            self.sessions.identity.return_value = {'user': {'id': user_id}}
            self.client.get('/auth/notification-preferences')
            self.assertEqual(self.cursor.execute.call_args.args[1], (user_id,))
