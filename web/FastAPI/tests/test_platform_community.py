import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException, Response
from starlette.requests import Request

from app.platform_auth import (
    CommunityCommentRequest,
    create_sample_community_comment,
    list_sample_community,
    list_own_community_comments,
)


class SampleCommunityTests(unittest.TestCase):
    sha256 = "a" * 64

    def request(self, method="GET", headers=None):
        return Request({"type": "http", "method": method, "path": "/", "headers": headers or []})

    def test_reads_comments_for_requested_sample_and_authenticated_user(self):
        registration = MagicMock()
        cursor = registration.database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
        cursor.fetchone.return_value = {"total": 1}
        cursor.fetchall.return_value = [{"id": 8, "sha256": self.sha256, "author": "普通用户"}]
        with patch("app.platform_auth.service", return_value=registration), \
             patch("app.platform_auth.SessionService") as sessions:
            sessions.return_value.require_capability.return_value = {"user": {"id": 17}}
            response = Response()
            result = list_sample_community(
                self.sha256.upper(), self.request(), response, before_id=None, limit=50)
        self.assertEqual(result["sha256"], self.sha256)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["comments"][0]["author"], "普通用户")
        sessions.return_value.require_capability.assert_called_once()
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_own_comments_always_filter_session_account_and_cursor(self):
        for user_id in (17, 29):
            registration = MagicMock()
            cursor = registration.database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchone.return_value = {"total": 2}
            cursor.fetchall.return_value = [{"id": 8}, {"id": 7}]
            with patch("app.platform_auth.service", return_value=registration), \
                 patch("app.platform_auth.SessionService") as sessions:
                sessions.return_value.require_capability.return_value = {"user": {"id": user_id}}
                response = Response()
                result = list_own_community_comments(self.request(), response, before_id=10, limit=1)
            count_sql, count_params = cursor.execute.call_args_list[0].args
            list_sql, list_params = cursor.execute.call_args_list[1].args
            self.assertIn("WHERE user_id=%s", count_sql)
            self.assertEqual(count_params, (user_id,))
            self.assertIn("WHERE user_id=%s AND id<%s", list_sql)
            self.assertEqual(list_params, (user_id, 10, 2))
            self.assertEqual(result["comments"], [{"id": 8}])
            self.assertEqual(result["next_before_id"], 8)
            self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_own_comments_reject_anonymous_and_missing_permission(self):
        for status in (401, 403):
            with patch("app.platform_auth.service") as registration, \
                 patch("app.platform_auth.SessionService") as sessions:
                sessions.return_value.require_capability.side_effect = HTTPException(status)
                with self.assertRaises(HTTPException) as error:
                    list_own_community_comments(self.request(), Response())
                self.assertEqual(error.exception.status_code, status)
                registration.return_value.database.connect.assert_not_called()

    def test_own_comment_route_and_input_validation(self):
        from fastapi.testclient import TestClient
        from app.platform_auth import app
        with patch("app.platform_auth.service") as registration, \
             patch("app.platform_auth.SessionService") as sessions:
            cursor = registration.return_value.database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchone.return_value = {"total": 0}
            cursor.fetchall.return_value = []
            sessions.return_value.require_capability.return_value = {"user": {"id": 17}}
            client = TestClient(app)
            response = client.get("/auth/community/me/comments")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"total": 0, "comments": [], "next_before_id": None})
            for query in ("?limit=0", "?limit=101", "?before_id=-1"):
                self.assertEqual(client.get("/auth/community/me/comments" + query).status_code, 422)

    def test_rejects_anonymous_or_user_without_community_permission(self):
        with patch("app.platform_auth.service") as service, \
             patch("app.platform_auth.SessionService") as sessions:
            sessions.return_value.require_capability.side_effect = HTTPException(401)
            with self.assertRaises(HTTPException) as error:
                list_sample_community(self.sha256, self.request(), Response())
        self.assertEqual(error.exception.status_code, 401)
        service.return_value.database.connect.assert_not_called()

    def test_rejects_invalid_sha256_before_database_read(self):
        with patch("app.platform_auth.service") as service:
            with self.assertRaises(HTTPException) as error:
                list_sample_community("not-a-hash", self.request(), Response())
        self.assertEqual(error.exception.status_code, 422)
        service.assert_not_called()

    def test_creates_comment_using_session_author_and_sha256(self):
        registration = MagicMock()
        cursor = registration.database.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
        cursor.lastrowid = 25
        cursor.fetchone.return_value = {"id": 25, "sha256": self.sha256, "author": "管理员"}
        request = self.request("POST", [(b"origin", b"http://127.0.0.1:9528"),
                                         (b"x-csrf-token", b"valid")])
        with patch("app.platform_auth.service", return_value=registration), \
             patch("app.platform_auth.SessionService") as sessions:
            sessions.return_value.require_csrf.return_value = {
                "user": {"id": 3, "capabilities": ["community.participate"]}}
            result = create_sample_community_comment(
                self.sha256.upper(), CommunityCommentRequest(body="  已核对样本行为  "), request, Response())
        insert_sql, insert_params = cursor.execute.call_args_list[0].args
        self.assertIn("INSERT INTO sample_community_comments", insert_sql)
        self.assertEqual(insert_params, (self.sha256, 3, "已核对样本行为"))
        self.assertEqual(result["comment"]["author"], "管理员")
        registration.database.connect.return_value.__enter__.return_value.commit.assert_called_once()

    def test_rejects_empty_comment_and_missing_capability(self):
        with self.assertRaises(HTTPException) as empty:
            create_sample_community_comment(
                self.sha256, CommunityCommentRequest(body="   "), self.request("POST"), Response())
        self.assertEqual(empty.exception.status_code, 422)
        with patch("app.platform_auth.service"), patch("app.platform_auth.SessionService") as sessions:
            sessions.return_value.require_csrf.return_value = {"user": {"id": 3, "capabilities": []}}
            with self.assertRaises(HTTPException) as denied:
                create_sample_community_comment(
                    self.sha256, CommunityCommentRequest(body="text"), self.request("POST"), Response())
        self.assertEqual(denied.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
