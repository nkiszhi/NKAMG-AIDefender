"""Live capability decisions against isolated MySQL fixture accounts."""

import os
import unittest
from unittest.mock import patch

import test_platform_sessions as sessions


@unittest.skipUnless(os.environ.get("AIDEFENDER_PLATFORM_TEST_DB_NAME"), "Dedicated MySQL test DB required")
class PermissionTests(unittest.TestCase):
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
                cursor.execute("DELETE p FROM user_permission_overrides p JOIN users u ON u.id=p.user_id "
                               "WHERE u.email_normalized=%s", (email,))
            connection.commit()
        sessions.SessionTests.tearDown(self)

    def authorize(self, capability, **kwargs):
        return self.client.get("/auth/authorize", params={"capability": capability}, **kwargs)

    def role(self, code):
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code=%s) WHERE user_id=%s",
                           (code, self.uid))
            connection.commit()

    def override(self, capability, effect):
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("INSERT INTO user_permission_overrides (user_id,capability,effect,updated_by,reason) "
                           "VALUES (%s,%s,%s,%s,'test fixture') ON DUPLICATE KEY UPDATE effect=VALUES(effect)",
                           (self.uid, capability, effect, self.uid))
            connection.commit()

    def test_role_matrix_and_untrusted_headers(self):
        self.client_and_account()
        for role, trace, admin in (("user", 403, 403), ("advanced", 200, 403), ("admin", 200, 200)):
            self.role(role)
            for capability in ("trace.public", "stats.platform"):
                self.assertEqual(self.authorize(capability, headers={"X-Role": "admin", "X-Client-ID": "admin"}).status_code, trace)
            self.assertEqual(self.authorize("admin.users").status_code, admin)
            self.assertEqual(self.authorize("query.sha256").status_code, 200)
        self.client.cookies.clear()
        self.assertEqual(self.authorize("trace.public", headers={"X-Role": "admin"}).status_code, 401)

    def test_overrides_are_effective_without_relogin(self):
        self.client_and_account()
        self.role("user")
        self.override("trace.public", "allow")
        self.assertEqual(self.authorize("trace.public").status_code, 200)
        self.override("trace.public", "deny")
        self.role("admin")
        self.assertEqual(self.authorize("trace.public").status_code, 403)
        self.assertEqual(self.authorize("stats.platform").status_code, 200)

    def test_disabled_revoked_expired_and_version_invalidated(self):
        self.client_and_account()
        for sql in (
            "UPDATE users SET status='disabled' WHERE id=%s",
            "UPDATE auth_sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=%s",
            "UPDATE auth_sessions SET expires_at=UTC_TIMESTAMP(6) WHERE user_id=%s",
            "UPDATE users SET auth_version=auth_version+1 WHERE id=%s",
        ):
            self.update("UPDATE users SET status='active' WHERE id=%s")
            self.signin()
            self.update(sql)
            self.assertEqual(self.authorize("query.sha256").status_code, 401)

    def test_unknown_capability_and_service_failure(self):
        self.client_and_account()
        self.assertEqual(self.authorize("unknown.permission").status_code, 403)
        self.assertEqual(self.authorize("invalid").status_code, 422)
        with patch("app.platform_sessions.SessionService.require_capability", side_effect=RuntimeError("private details")):
            response = self.authorize("trace.public")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private details", response.text)

    def test_legacy_cookie_migration_and_logout(self):
        login = self.client_and_account()
        token = self.client.cookies.get("aidefender_session")
        self.client.cookies.clear()
        self.client.cookies.set("aidefender_session", token, domain="testserver.local", path="/auth")
        response = self.client.get("/auth/me")
        self.assertEqual(response.status_code, 200)
        cookies = list(self.client.cookies.jar)
        self.assertEqual([(cookie.name, cookie.path) for cookie in cookies], [("aidefender_session", "/")])
        self.assertNotIn("Max-Age=43200", response.headers["set-cookie"])
        self.assertEqual(self.client.post("/auth/logout", headers={"X-CSRF-Token": login.json()["csrf_token"]}).status_code, 204)
        self.assertEqual(list(self.client.cookies.jar), [])

    def test_main_stats_routes_use_server_dependencies(self):
        self.client_and_account()
        from fastapi.testclient import TestClient
        import main
        client = TestClient(main.app)
        client.cookies.update(self.client.cookies)
        self.role("user")
        with patch.object(main.task_store, "detection_summary") as read:
            for route in ("/stats", "/detection-stats"):
                self.assertEqual(client.get(route).status_code, 403)
            read.assert_not_called()
        self.role("advanced")
        self.assertEqual(client.get("/stats").status_code, 200)
        with patch.object(main.task_store, "detection_summary") as read:
            self.assertEqual(client.get("/detection-stats").status_code, 403)
            self.assertEqual(client.get("/detect/public-stats").status_code, 404)
            read.assert_not_called()
        self.role("admin")
        with patch.object(main.task_store, "detection_summary", return_value={"test": True}) as read:
            self.assertEqual(client.get("/detection-stats").status_code, 200)
            read.assert_called_once()
