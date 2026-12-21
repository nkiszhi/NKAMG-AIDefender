"""Login regressions use only dedicated test database fixture accounts."""

import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.platform_auth import app
import test_platform_registration as registration_tests


@unittest.skipUnless(os.environ.get("AIDEFENDER_PLATFORM_TEST_DB_NAME"), "Dedicated MySQL test DB required")
class SessionTests(unittest.TestCase):
    setUpClass = classmethod(registration_tests.RegistrationTests.setUpClass.__func__)
    setUp = registration_tests.RegistrationTests.setUp
    issue = registration_tests.RegistrationTests.issue
    register = registration_tests.RegistrationTests.register

    def tearDown(self):
        with self.database.connect() as connection, connection.cursor() as cursor:
            for email in self.emails:
                cursor.execute("DELETE s FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE u.email_normalized=%s", (email,))
                cursor.execute("DELETE FROM registration_rate_limits WHERE bucket=%s", (self.service.digest("rate", "login-email", email),))
            cursor.execute("DELETE FROM registration_rate_limits WHERE bucket=%s", (self.service.digest("rate", "login-ip", self.ip),))
            connection.commit()
        registration_tests.RegistrationTests.tearDown(self)

    def client_and_account(self):
        email, challenge = self.issue()
        account = self.register(email, challenge)
        self.email = email
        self.uid = account["user_id"]
        self.client = TestClient(app)
        self.patch_service = patch("app.platform_auth.service", return_value=self.service)
        self.patch_ip = patch("app.platform_auth.client_ip", return_value=self.ip)
        self.patch_cookie = patch.dict(os.environ, {"AIDEFENDER_COOKIE_SECURE": "false"})
        for patcher in (self.patch_service, self.patch_ip, self.patch_cookie):
            patcher.start()
            self.addCleanup(patcher.stop)
        return self.signin()

    def signin(self):
        return self.client.post("/auth/login", json={"email": self.email, "password": "registration-test-password"})

    def update(self, sql):
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(sql, (self.uid,))
            connection.commit()

    def test_login_restore_and_logout(self):
        response = self.client_and_account()
        self.assertEqual(response.status_code, 200)
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        self.assertIn("SameSite=lax", response.headers["set-cookie"])
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.client.get("/auth/me").json()["user"]["id"], self.uid)
        self.assertEqual(self.client.post("/auth/logout").status_code, 403)
        cookie = self.client.cookies.get("aidefender_session")
        self.assertEqual(self.client.post("/auth/logout", headers={"X-CSRF-Token": response.json()["csrf_token"]}).status_code, 204)
        self.client.cookies.set("aidefender_session", cookie)
        self.assertEqual(self.client.get("/auth/me").status_code, 401)

    def test_wrong_password_unknown_and_disabled(self):
        self.client_and_account()
        for email in (self.email, "unknown@example.com"):
            response = self.client.post("/auth/login", json={"email": email, "password": "incorrect-password"})
            self.assertEqual(response.status_code, 401)
        self.buckets.append(self.service.digest("rate", "login-email", "unknown@example.com"))
        self.update("UPDATE users SET status='disabled' WHERE id=%s")
        self.assertEqual(self.signin().status_code, 401)
        self.assertEqual(self.client.get("/auth/me").status_code, 401)

    def test_version_change_invalidates_session(self):
        self.client_and_account()
        self.update("UPDATE users SET auth_version=auth_version+1 WHERE id=%s")
        self.assertEqual(self.client.get("/auth/me").status_code, 401)

    def test_password_change_invalidates_all_sessions(self):
        first = self.client_and_account()
        self.buckets.append(self.service.digest("rate", "password-change", str(self.uid)))
        other = TestClient(app)
        self.addCleanup(other.close)
        login_body = {"email": self.email, "password": "registration-test-password"}
        self.assertEqual(other.post("/auth/login", json=login_body).status_code, 200)
        change = {"current_password": "registration-test-password", "new_password": "updated-test-password"}
        headers = {"X-CSRF-Token": first.json()["csrf_token"]}
        self.assertEqual(self.client.post("/auth/password/change", json=change).status_code, 403)
        self.assertEqual(self.client.post("/auth/password/change", headers=headers,
                                         json={**change, "current_password": "incorrect"}).status_code, 400)
        self.assertEqual(self.client.post("/auth/password/change", headers=headers, json=change).status_code, 204)
        self.assertEqual(self.client.get("/auth/me").status_code, 401)
        self.assertEqual(other.get("/auth/me").status_code, 401)
        self.assertEqual(other.post("/auth/login", json=login_body).status_code, 401)
        login_body["password"] = change["new_password"]
        self.assertEqual(other.post("/auth/login", json=login_body).status_code, 200)

    def test_expiry_and_relogin_rotation(self):
        self.client_and_account()
        previous = self.client.cookies.get("aidefender_session")
        self.assertEqual(self.signin().status_code, 200)
        previous_client = TestClient(app)
        previous_client.cookies.set("aidefender_session", previous)
        self.assertEqual(previous_client.get("/auth/me").status_code, 401)
        self.assertEqual(self.client.get("/auth/me").status_code, 200)
        self.client.cookies.clear()
        self.signin()
        self.update("UPDATE auth_sessions SET expires_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND) WHERE user_id=%s")
        self.assertEqual(self.client.get("/auth/me").status_code, 401)

    def test_role_is_read_fresh_and_origin_rejected(self):
        response = self.client_and_account()
        self.update("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code='user') WHERE user_id=%s")
        user = self.client.get("/auth/me").json()["user"]
        self.assertEqual(user["role"], "user")
        self.assertNotIn("admin.users", user["capabilities"])
        self.assertEqual(self.client.post("/auth/logout", headers={"Origin": "https://untrusted.example", "X-CSRF-Token": response.json()["csrf_token"]}).status_code, 403)
        self.assertEqual(self.client.post("/auth/login", json={"email": self.email, "password": "registration-test-password"}, headers={"Origin": "null"}).status_code, 403)

    def test_persistent_login_rate_limit(self):
        self.client_and_account()
        for _ in range(19):
            self.service.enforce_rate("login-email", self.email, 20)
        self.assertEqual(self.signin().status_code, 429)
