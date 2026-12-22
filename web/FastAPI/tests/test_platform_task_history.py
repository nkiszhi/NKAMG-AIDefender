import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException, Response
from starlette.requests import Request

from app.platform_auth import list_user_tasks


class TaskHistoryTests(unittest.TestCase):
    def test_reads_only_current_user_with_bounded_pagination(self):
        registration = MagicMock()
        cursor = registration.database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
        cursor.fetchall.return_value = [{'id': 17}]
        request = Request({'type': 'http', 'method': 'GET', 'path': '/', 'headers': []})
        response = Response()
        with patch('app.platform_auth.service', return_value=registration), \
             patch('app.platform_auth.SessionService') as sessions:
            sessions.return_value.identity.return_value = {'user': {'id': 42}}
            result = list_user_tasks(request, response, before_id=20, limit=1)
        query, params = cursor.execute.call_args.args
        self.assertIn('WHERE user_id=%s AND id<%s', query)
        self.assertEqual(params, (42, 20, 1))
        self.assertEqual(result['next_before_id'], 17)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_filters_preserve_owner_and_use_beijing_day_in_utc(self):
        from datetime import date, datetime
        registration = MagicMock()
        cursor = registration.database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
        cursor.fetchall.return_value = []
        request = Request({'type': 'http', 'method': 'GET', 'path': '/', 'headers': []})
        with patch('app.platform_auth.service', return_value=registration), \
             patch('app.platform_auth.SessionService') as sessions:
            sessions.return_value.identity.return_value = {'user': {'id': 42}}
            list_user_tasks(request, Response(), before_id=20, limit=50, q='a_100%', status='completed',
                            date_from=date(2026, 12, 10), date_to=date(2026, 12, 10))
        sql, params = cursor.execute.call_args.args
        self.assertIn('WHERE user_id=%s AND id<%s', sql)
        self.assertIn("subject LIKE %s ESCAPE '!'", sql)
        self.assertEqual(params, (42, 20, '%a!_100!%%', 'completed',
                                 datetime(2026, 12, 9, 16), datetime(2026, 12, 10, 16), 50))

    def test_rejects_invalid_session_without_reading_history(self):
        registration = MagicMock()
        request = Request({'type': 'http', 'method': 'GET', 'path': '/', 'headers': []})
        with patch('app.platform_auth.service', return_value=registration), \
             patch('app.platform_auth.SessionService') as sessions:
            sessions.return_value.identity.side_effect = HTTPException(401, '登录已失效')
            with self.assertRaises(HTTPException) as error:
                list_user_tasks(request, Response(), before_id=None, limit=50)
        self.assertEqual(error.exception.status_code, 401)
        registration.database.connect.assert_not_called()


if __name__ == '__main__':
    unittest.main()

import os
import test_platform_sessions as session_tests


@unittest.skipUnless(os.environ.get('AIDEFENDER_PLATFORM_TEST_DB_NAME'), 'Dedicated MySQL test DB required')
class TaskHistoryDatabaseTests(unittest.TestCase):
    setUpClass = classmethod(session_tests.SessionTests.setUpClass.__func__)
    setUp = session_tests.SessionTests.setUp
    issue = session_tests.SessionTests.issue
    register = session_tests.SessionTests.register
    client_and_account = session_tests.SessionTests.client_and_account
    signin = session_tests.SessionTests.signin

    def tearDown(self):
        with self.database.connect() as connection, connection.cursor() as cursor:
            for email in self.emails:
                cursor.execute('DELETE t FROM user_task_history t JOIN users u ON u.id=t.user_id '
                               'WHERE u.email_normalized=%s', (email,))
            connection.commit()
        session_tests.SessionTests.tearDown(self)

    def test_migration_and_authenticated_user_isolation(self):
        from app.platform_database import migrate_platform_database
        with self.database.connect() as connection:
            self.assertEqual(migrate_platform_database(connection), [])
        login = self.client_and_account()
        self.assertEqual(login.status_code, 200)
        first_id, first_email = self.uid, self.email
        second_email, challenge = self.issue()
        second_id = self.register(second_email, challenge)['user_id']
        headers = {'X-CSRF-Token': login.json()['csrf_token']}
        payload = {'request_id': 'a' * 32, 'query': 'first sample'}
        self.assertEqual(self.client.post('/auth/tasks/search', json=payload).status_code, 403)
        first = self.client.post('/auth/tasks/search', json=payload, headers=headers)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(self.client.post('/auth/tasks/search', json=payload, headers=headers).json(), first.json())
        self.assertEqual(self.client.post('/auth/tasks/search', json={**payload, 'query': 'other'}, headers=headers).status_code, 409)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute('INSERT INTO user_task_history '
                           '(user_id,request_id,task_type,subject,status) VALUES (%s,%s,%s,%s,%s)',
                           (second_id, 'a' * 32, 'search', 'second sample', 'completed'))
            connection.commit()
        response = self.client.get('/auth/tasks', headers={'X-User-ID': str(second_id)}, params={'limit': 1})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([row['subject'] for row in response.json()['tasks']], ['first sample'])
        before_id = response.json()['next_before_id']
        self.assertEqual(self.client.get('/auth/tasks', params={'before_id': before_id}).json()['tasks'], [])
        self.email = second_email
        self.assertEqual(self.signin().status_code, 200)
        self.assertEqual([row['subject'] for row in self.client.get('/auth/tasks').json()['tasks']], ['second sample'])
        self.email = first_email
        self.client.cookies.clear()
        self.assertEqual(self.client.get('/auth/tasks').status_code, 401)
