"""Registration regressions against the isolated *_test account database."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import os
import secrets
import unittest
from unittest.mock import patch
from uuid import uuid4

from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.platform_auth import app
from app.platform_database import PlatformDatabaseSettings, migrate_platform_database
from app.platform_registration import RegistrationService, normalize_email


@unittest.skipUnless(os.environ.get("AIDEFENDER_PLATFORM_TEST_DB_NAME"), "Dedicated MySQL test DB required")
class RegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.database = replace(PlatformDatabaseSettings.from_environment(), database=os.environ["AIDEFENDER_PLATFORM_TEST_DB_NAME"])
        if not cls.database.database.endswith("_test"):
            raise ValueError("Registration tests require a dedicated *_test database")
        with cls.database.connect() as connection:
            migrate_platform_database(connection)

    def setUp(self):
        self.emails = []
        self.buckets = []
        self.codes = {}
        self.ip = "test-" + uuid4().hex
        self.keys = {"code_hmac": secrets.token_bytes(32), "key_encryption": secrets.token_bytes(32)}
        self.service = RegistrationService(self.database, self.keys, lambda email, code: self.codes.update({email: code}))

    def tearDown(self):
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                for email in self.emails:
                    cursor.execute("SELECT id FROM users WHERE email_normalized=%s", (email,))
                    row = cursor.fetchone()
                    if row:
                        uid = row["id"]
                        cursor.execute("DELETE FROM platform_message_reads WHERE message_id IN (SELECT id FROM platform_messages WHERE created_by=%s) OR user_id=%s", (uid, uid))
                        cursor.execute("DELETE FROM platform_messages WHERE created_by=%s", (uid,))
                        cursor.execute("UPDATE platform_bootstrap SET first_admin_user_id=NULL,claimed_at=NULL WHERE first_admin_user_id=%s", (uid,))
                        for table, field in [("auth_sessions", "user_id"), ("audit_events", "actor_user_id"), ("api_keys", "user_id"), ("user_roles", "user_id")]:
                            cursor.execute(f"DELETE FROM {table} WHERE {field}=%s", (uid,))
                        cursor.execute("DELETE FROM users WHERE id=%s", (uid,))
                    cursor.execute("DELETE FROM email_registration_challenges WHERE email=%s", (email,))
                    self.buckets.append(self.service.digest("rate", "send-email", email))
                self.buckets.extend(self.service.digest("rate", scope, self.ip) for scope in ("send-ip", "register-ip"))
                for bucket in self.buckets:
                    cursor.execute("DELETE FROM registration_rate_limits WHERE bucket=%s", (bucket,))
            connection.commit()

    def issue(self):
        email = "registration-" + uuid4().hex + "@example.com"
        self.emails.append(email)
        return email, self.service.issue_code(email, self.ip)["challenge_id"]

    def register(self, email, challenge, code=None):
        return self.service.register(email, "Fixture", "registration-test-password", challenge, code or self.codes[email], self.ip)

    def test_registration_encrypts_key_and_hashes_password(self):
        email, challenge = self.issue()
        result = self.register(email, challenge)
        self.assertTrue(result["key_created"])
        self.assertNotIn("key", result)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT * FROM api_keys WHERE user_id=%s", (result["user_id"],))
            key = cursor.fetchone()
            aad = f'aidefender:api-key:{result["user_id"]}:{key["id"]}:v1'.encode()
            plaintext = AESGCM(self.keys["key_encryption"]).decrypt(key["nonce"], key["key_ciphertext"], aad)
            self.assertEqual(hashlib.sha256(plaintext).digest(), key["key_digest"])
            self.assertTrue(plaintext.startswith(b"aid_"))
            cursor.execute("SELECT password_hash FROM users WHERE id=%s", (result["user_id"],))
            self.assertTrue(PasswordHasher().verify(cursor.fetchone()["password_hash"], "registration-test-password"))

    def test_inbox_registration_visibility_announcement_and_permissions(self):
        from app.platform_sessions import SessionService
        admin_email, admin_challenge = self.issue()
        admin = self.register(admin_email, admin_challenge)
        self.assertEqual(admin['role'], 'admin')
        user_email, user_challenge = self.issue()
        self.register(user_email, user_challenge)
        sessions = SessionService(self.service)
        admin_token, admin_identity = sessions.login(admin_email, 'registration-test-password', self.ip)
        user_token, user_identity = sessions.login(user_email, 'registration-test-password', self.ip)
        with patch('app.platform_auth.service', return_value=self.service), TestClient(app) as client:
            client.cookies.set('aidefender_session', admin_token)
            response = client.get('/auth/messages')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['unread'], 2)
            headers = {'X-CSRF-Token': admin_identity['csrf_token']}
            self.assertEqual(client.post('/auth/messages', headers=headers, json={'body': '公告测试'}).status_code, 201)
            client.cookies.set('aidefender_session', user_token)
            messages = client.get('/auth/messages').json()
            self.assertEqual(len(messages['messages']), 1)
            self.assertEqual(messages['messages'][0]['body'], '公告测试')
            user_headers = {'X-CSRF-Token': user_identity['csrf_token']}
            self.assertEqual(client.post('/auth/messages', headers=user_headers, json={'body': 'forbidden'}).status_code, 403)
            message_id = messages['messages'][0]['id']
            self.assertEqual(client.post(f'/auth/messages/{message_id}/read', headers=user_headers).status_code, 200)
            self.assertEqual(client.get('/auth/messages').json()['unread'], 0)
            client.cookies.clear()
            self.assertEqual(client.get('/auth/messages').status_code, 401)

    def test_concurrent_first_registration_has_one_admin(self):
        pairs = [self.issue(), self.issue()]
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT first_admin_user_id FROM platform_bootstrap WHERE id=1")
            unclaimed = cursor.fetchone()["first_admin_user_id"] is None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda pair: self.register(*pair), pairs))
        self.assertEqual(sum(row["role"] == "admin" for row in results), int(unclaimed))

    def test_consumed_challenge_cannot_replay(self):
        email, challenge = self.issue()
        self.register(email, challenge)
        with self.assertRaises(HTTPException) as error:
            self.register(email, challenge)
        self.assertEqual(error.exception.status_code, 400)

    def test_five_wrong_attempts_survive_connections(self):
        email, challenge = self.issue()
        wrong = "000001" if self.codes[email] == "000000" else "000000"
        for _ in range(5):
            with self.assertRaises(HTTPException):
                self.register(email, challenge, wrong)
        with self.assertRaises(HTTPException):
            self.register(email, challenge)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT attempts FROM email_registration_challenges WHERE email=%s", (email,))
            self.assertEqual(cursor.fetchone()["attempts"], 5)

    def test_resend_cooldown_and_old_code_invalidation(self):
        email, challenge = self.issue()
        old_code = self.codes[email]
        with self.assertRaises(HTTPException) as error:
            self.service.issue_code(email, self.ip)
        self.assertEqual(error.exception.status_code, 429)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE registration_rate_limits SET last_requested_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 61 SECOND) WHERE bucket=%s", (self.service.digest("rate", "send-email", email),))
            connection.commit()
        replacement = self.service.issue_code(email, self.ip)["challenge_id"]
        with self.assertRaises(HTTPException):
            self.register(email, challenge, old_code)
        self.register(email, replacement)

    def test_expiry_is_checked_by_database_clock(self):
        email, challenge = self.issue()
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE email_registration_challenges SET expires_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND) WHERE email=%s", (email,))
            connection.commit()
        with self.assertRaises(HTTPException):
            self.register(email, challenge)

    def test_ip_limit_persists_across_service_instances(self):
        for _ in range(10):
            self.service.enforce_rate("send-ip", self.ip, 10)
        other = RegistrationService(self.database, self.keys, self.service.deliver)
        with self.assertRaises(HTTPException) as error:
            other.enforce_rate("send-ip", self.ip, 10)
        self.assertEqual(error.exception.status_code, 429)

    def test_concurrent_same_challenge_creates_one_account(self):
        pair = self.issue()

        def attempt(_):
            try:
                return self.register(*pair)
            except HTTPException as error:
                return error.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, range(2)))
        self.assertEqual(sum(isinstance(result, dict) for result in results), 1)
        self.assertIn(400, results)

    def test_mail_failure_does_not_activate_challenge(self):
        email = "registration-" + uuid4().hex + "@example.com"
        self.emails.append(email)
        with patch.object(self.service, "deliver", side_effect=RuntimeError("private mail error")):
            with self.assertRaises(HTTPException) as error:
                self.service.issue_code(email, self.ip)
        self.assertNotIn("private", error.exception.detail)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT email FROM email_registration_challenges WHERE email=%s", (email,))
            self.assertIsNone(cursor.fetchone())

    def test_key_failure_rolls_back_account_role_and_claim(self):
        email, challenge = self.issue()
        with patch("app.platform_registration.AESGCM.encrypt", side_effect=RuntimeError("fixture failure")):
            with self.assertRaises(RuntimeError):
                self.register(email, challenge)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT id FROM users WHERE email_normalized=%s", (email,))
            self.assertIsNone(cursor.fetchone())
            cursor.execute("SELECT consumed FROM email_registration_challenges WHERE email=%s", (email,))
            self.assertFalse(cursor.fetchone()["consumed"])
        self.register(email, challenge)

    def test_http_entry_and_input_validation(self):
        client = TestClient(app)
        email = "registration-" + uuid4().hex + "@example.com"
        self.emails.append(email)
        with patch("app.platform_auth.service", return_value=self.service), patch("app.platform_auth.client_ip", return_value=self.ip):
            response = client.post("/auth/email-code", json={"email": email})
            self.assertEqual(response.status_code, 200)
            self.assertNotIn("code", response.json())
            body = {"email": email, "display_name": "Fixture", "password": "registration-test-password", "code": self.codes[email], "challenge_id": response.json()["challenge_id"]}
            response = client.post("/auth/register", json=body)
            self.assertEqual(response.status_code, 201)
            self.assertNotIn("password", response.text)
            self.assertEqual(client.post("/auth/email-code", json={"email": "invalid"}).status_code, 422)


class EmailNormalizationTests(unittest.TestCase):
    def test_case_and_aliases(self):
        self.assertEqual(normalize_email("  NAME+tag@Example.com "), "name+tag@example.com")
        self.assertNotEqual(normalize_email("a.b@example.com"), normalize_email("ab@example.com"))
