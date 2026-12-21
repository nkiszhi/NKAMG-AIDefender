"""Account-owned key disclosure and audit regressions in isolated MySQL."""

import hashlib
import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.platform_auth import app
import test_platform_sessions as session_tests


@unittest.skipUnless(os.environ.get("AIDEFENDER_PLATFORM_TEST_DB_NAME"), "Dedicated MySQL test DB required")
class KeyTests(unittest.TestCase):
    setUpClass = classmethod(session_tests.SessionTests.setUpClass.__func__)
    setUp = session_tests.SessionTests.setUp
    tearDown = session_tests.SessionTests.tearDown
    issue = session_tests.SessionTests.issue
    register = session_tests.SessionTests.register
    client_and_account = session_tests.SessionTests.client_and_account
    signin = session_tests.SessionTests.signin
    update = session_tests.SessionTests.update

    def reveal(self, response, **kwargs):
        return self.client.post("/auth/api-key/reveal", headers={"X-CSRF-Token": response.json()["csrf_token"]}, **kwargs)

    def test_metadata_mask_and_reveal_integrity_audit(self):
        login = self.client_and_account()
        metadata = self.client.get("/auth/api-key")
        self.assertEqual(metadata.status_code, 200)
        self.assertEqual(metadata.headers["cache-control"], "no-store")
        self.assertNotIn("key_ciphertext", metadata.text)
        self.assertNotIn("key_digest", metadata.text)
        first = self.reveal(login)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.headers["cache-control"], "no-store")
        self.assertEqual(self.reveal(login).json(), first.json())
        plaintext = first.json()["key"]
        self.assertNotIn(plaintext, metadata.text)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT key_digest,last_used_at FROM api_keys WHERE user_id=%s", (self.uid,))
            key = cursor.fetchone()
            self.assertEqual(hashlib.sha256(plaintext.encode()).digest(), key["key_digest"])
            self.assertIsNone(key["last_used_at"])
            cursor.execute("SELECT sanitized_details FROM audit_events WHERE actor_user_id=%s AND action='api_key.reveal'", (self.uid,))
            audit = cursor.fetchall()
            self.assertEqual(len(audit), 2)
            self.assertNotIn(plaintext, str(audit))

    def test_auth_csrf_and_cross_origin(self):
        self.assertEqual(TestClient(app).get("/auth/api-key").status_code, 401)
        login = self.client_and_account()
        self.assertEqual(self.client.post("/auth/api-key/reveal").status_code, 403)
        response = self.client.post("/auth/api-key/reveal", headers={"Origin": "https://untrusted.example", "X-CSRF-Token": login.json()["csrf_token"]})
        self.assertEqual(response.status_code, 403)

    def test_client_cannot_select_another_owner(self):
        login = self.client_and_account()
        other_email, challenge = self.issue()
        other = self.register(other_email, challenge)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code='admin') WHERE user_id=%s", (self.uid,))
            connection.commit()
        own = self.reveal(login).json()["key"]
        attempted = self.reveal(login, params={"user_id": other["user_id"]}, json={"user_id": other["user_id"]})
        self.assertEqual(attempted.json()["key"], own)
        self.assertEqual(self.client.get(f'/auth/api-key/{other["user_id"]}').status_code, 404)

    def test_disabled_account_and_key(self):
        login = self.client_and_account()
        self.update("UPDATE api_keys SET status='disabled' WHERE user_id=%s")
        self.assertEqual(self.client.get("/auth/api-key").json()["key"]["status"], "disabled")
        self.assertEqual(self.reveal(login).status_code, 403)
        self.update("UPDATE users SET status='disabled' WHERE id=%s")
        self.assertEqual(self.reveal(login).status_code, 401)

    def test_revoked_session(self):
        login = self.client_and_account()
        self.update("UPDATE auth_sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=%s")
        self.assertEqual(self.reveal(login).status_code, 401)

    def test_ciphertext_failure_is_sanitized_and_no_audit(self):
        login = self.client_and_account()
        with patch("app.platform_sessions.AESGCM.decrypt", side_effect=RuntimeError("sensitive-fixture-text")):
            result = self.reveal(login)
        self.assertEqual(result.status_code, 503)
        self.assertNotIn("sensitive-fixture-text", result.text)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS count FROM audit_events WHERE actor_user_id=%s AND action='api_key.reveal'", (self.uid,))
            self.assertEqual(cursor.fetchone()["count"], 0)
