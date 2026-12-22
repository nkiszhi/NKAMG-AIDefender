"""Administrative settings regressions using only isolated account fixtures."""
import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi import HTTPException
from app.platform_admin import AccountSettings, AdminService
from app.platform_sessions import SessionService
import test_platform_sessions as sessions


@unittest.skipUnless(os.environ.get('AIDEFENDER_PLATFORM_TEST_DB_NAME'), 'Dedicated MySQL test DB required')
class AdminTests(unittest.TestCase):
    setUpClass = classmethod(sessions.SessionTests.setUpClass.__func__)
    setUp = sessions.SessionTests.setUp
    issue = sessions.SessionTests.issue
    register = sessions.SessionTests.register
    client_and_account = sessions.SessionTests.client_and_account
    signin = sessions.SessionTests.signin
    update = sessions.SessionTests.update

    def tearDown(self):
        with self.database.connect() as connection, connection.cursor() as cursor:
            for email in self.emails:
                for table in ('user_permission_overrides', 'api_user_policy_overrides'):
                    cursor.execute(f'DELETE p FROM {table} p JOIN users u ON u.id=p.user_id WHERE u.email_normalized=%s', (email,))
            connection.commit()
        sessions.SessionTests.tearDown(self)

    def prepare(self):
        login = self.client_and_account()
        self.update("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code='admin') WHERE user_id=%s")
        email, challenge = self.issue()
        self.target = self.register(email, challenge)['user_id']
        self.headers = {'X-CSRF-Token': login.json()['csrf_token']}
        self.path = f'/auth/admin/users/{self.target}'
        self.admin = AdminService(SessionService(self.service))
        self.token = self.client.cookies.get('aidefender_session')
        return self.client.get(self.path).json()

    def body(self, detail=None, **changes):
        detail = detail or self.client.get(self.path).json()
        result = dict(detail['settings'], revision=detail['revision'], reason='fixture adjustment', confirmed=True)
        result.update(changes)
        return result

    def save(self, body):
        return self.client.put(self.path, json=body, headers=self.headers)

    def test_overview_counts_real_accounts_and_requires_admin(self):
        self.prepare()
        response = self.client.get('/auth/admin/overview')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute('SELECT COUNT(*) AS total FROM users')
            self.assertEqual(response.json()['accounts']['total'], cursor.fetchone()['total'])
        before = response.json()['accounts']
        self.assertEqual(self.save(self.body(role='advanced', status='disabled')).status_code, 200)
        after = self.client.get('/auth/admin/overview').json()['accounts']
        self.assertEqual(after['total'], before['total'])
        self.assertEqual(after['advanced'], before['advanced'] + 1)
        self.assertEqual(after['user'], before['user'] - 1)
        self.assertEqual(after['disabled'], before['disabled'] + 1)
        self.client.cookies.clear()
        self.assertEqual(self.client.get('/auth/admin/overview').status_code, 401)
        self.update("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code='user') WHERE user_id=%s")
        self.signin()
        self.assertEqual(self.client.get('/auth/admin/overview').status_code, 403)

    def test_authorization_and_safe_reads(self):
        detail = self.prepare()
        self.assertEqual(detail['quota_enforcement'], 'pending')
        self.assertEqual(set(detail['role_defaults']), {'user', 'advanced'})
        self.assertIn('trace.public', detail['role_defaults']['advanced']['capabilities'])
        self.assertNotIn('trace.public', detail['role_defaults']['user']['capabilities'])
        self.assertIn('query.sha256', detail['role_defaults']['advanced']['capabilities'])
        self.assertIn('detection.file', detail['role_defaults']['advanced']['policies'])
        response = self.client.get('/auth/admin/users', params={'search': self.email})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['total'], 1)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        for forbidden in ('password_hash', 'key_ciphertext', 'key_digest', 'nonce', 'token_digest'):
            self.assertNotIn(forbidden, response.text + json.dumps(detail))
        self.assertEqual(self.client.get('/auth/admin/users', params={'search': '%_'}).json()['total'], 0)
        for role in ('user', 'advanced'):
            self.update(f"UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code='{role}') WHERE user_id=%s")
            self.assertEqual(self.client.get(self.path, headers={'X-Role': 'admin'}).status_code, 403)
        self.client.cookies.clear()
        self.assertEqual(self.client.get(self.path).status_code, 401)

    def test_role_overrides_policy_and_audit(self):
        self.prepare()
        target_email = self.emails[-1]
        target_token, _ = SessionService(self.service).login(target_email, 'registration-test-password', self.ip)
        body = self.body(role='advanced', permission_overrides={'trace.public': 'deny'}, api_policies={
            'query.sha256': {'minute_limit': 0, 'daily_limit': 120, 'lifetime_limit': None, 'enabled': True}})
        response = self.save(body)
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result['effective_policies']['query.sha256']['minute_limit'], 0)
        self.assertEqual(result['settings']['api_policies']['query.sha256']['daily_limit'], 120)
        user = SessionService(self.service).identity(target_token)['user']
        self.assertEqual(user['role'], 'advanced')
        self.assertNotIn('trace.public', user['capabilities'])
        self.assertIn('stats.platform', user['capabilities'])
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT sanitized_details FROM audit_events WHERE actor_user_id=%s AND action='admin.account.update'", (self.uid,))
            audit = json.loads(cursor.fetchone()['sanitized_details'])
        self.assertEqual(audit['before']['role'], 'user')
        self.assertEqual(audit['after'], result['settings'])
        self.assertEqual(self.save(self.body(api_policies={}, permission_overrides={})).status_code, 200)
        self.assertEqual(self.client.get(self.path).json()['settings']['api_policies'], {})

    def test_csrf_origin_input_and_protected_admin(self):
        self.prepare()
        body = self.body()
        self.assertEqual(self.client.put(self.path, json=body).status_code, 403)
        self.assertEqual(self.client.put(self.path, json=body, headers={'X-CSRF-Token': 'bad'}).status_code, 403)
        self.assertEqual(self.client.put(self.path, json=body, headers=dict(self.headers, Origin='https://foreign.example')).status_code, 403)
        for changes in ({'confirmed': False}, {'confirmed': 1}, {'reason': '  '}, {'role': 'admin'},
                        {'api_policies': {'query.sha256': {'minute_limit': -1}}},
                        {'api_policies': {'query.sha256': {'minute_limit': True}}},
                        {'api_policies': {'query.sha256': {'daily_limit': 1.5}}},
                        {'api_policies': {'query.sha256': {'enabled': 1}}},
                        {'permission_overrides': {'admin.users': 'allow'}},
                        {'permission_overrides': {'unknown.capability': 'allow'}}):
            self.assertEqual(self.save(dict(body, **changes)).status_code, 422, changes)
        admin_path = f'/auth/admin/users/{self.uid}'
        admin_body = self.body(self.client.get(admin_path).json(), role='user')
        self.assertEqual(self.client.put(admin_path, json=admin_body, headers=self.headers).status_code, 403)
        self.assertEqual(self.client.get('/auth/admin/users/0').status_code, 404)

    def test_disable_and_reenable_do_not_restore_session(self):
        self.prepare()
        target_token, _ = SessionService(self.service).login(self.emails[-1], 'registration-test-password', self.ip)
        self.assertEqual(self.save(self.body(status='disabled', key_status='disabled')).status_code, 200)
        self.assertEqual(self.save(self.body(status='active', key_status='active')).status_code, 200)
        with self.assertRaises(HTTPException) as error:
            SessionService(self.service).identity(target_token)
        self.assertEqual(error.exception.status_code, 401)

    def test_policy_requires_separate_capability(self):
        self.prepare()
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("INSERT INTO user_permission_overrides(user_id,capability,effect,updated_by,reason) VALUES (%s,'admin.policy','deny',%s,'fixture')", (self.uid,self.uid))
            connection.commit()
        self.assertEqual(self.save(self.body(key_status='disabled')).status_code, 403)
        self.assertEqual(self.save(self.body(role='advanced')).status_code, 200)

    def test_stale_edit_and_concurrent_revision(self):
        self.prepare()
        body = self.body(role='advanced')
        model = AccountSettings(**body)
        def attempt(_):
            try:
                self.admin.update(self.token, self.headers['X-CSRF-Token'], self.target, model)
                return 200
            except HTTPException as error:
                return error.status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, range(2)))
        self.assertEqual(sorted(results), [200,409])
        self.assertEqual(self.save(body).status_code, 409)

    def test_audit_failure_rolls_back(self):
        detail = self.prepare()
        import pymysql.cursors
        execute = pymysql.cursors.DictCursor.execute
        def reject_audit(cursor, query, args=None):
            if "'admin.account.update'" in query:
                raise RuntimeError('private fixture failure')
            return execute(cursor, query, args)
        with patch.object(pymysql.cursors.DictCursor, 'execute', reject_audit):
            response = self.save(self.body(detail, role='advanced', key_status='disabled'))
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('private fixture failure', response.text)
        current = self.client.get(self.path).json()
        self.assertEqual(current['settings'], detail['settings'])
        self.assertEqual(current['revision'], detail['revision'])
