"""Opt-in MySQL integration tests using an explicitly configured disposable *_test DB."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

import pymysql

from app.platform_database import (
    MIGRATION_DIRECTORY, PlatformDatabaseSettings, migrate_platform_database,
)


@unittest.skipUnless(os.environ.get("AIDEFENDER_PLATFORM_TEST_DB_NAME"), "Dedicated MySQL test DB required")
class PlatformDatabaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = replace(
            PlatformDatabaseSettings.from_environment(),
            database=os.environ["AIDEFENDER_PLATFORM_TEST_DB_NAME"],
        )
        if not cls.settings.database.endswith("_test"):
            raise ValueError("Integration tests require a dedicated database ending in _test")
        with cls.settings.connect() as connection:
            migrate_platform_database(connection)

    def setUp(self):
        self.connection = self.settings.connect()
        self.cursor = self.connection.cursor()

    def tearDown(self):
        self.connection.rollback()
        self.cursor.close()
        self.connection.close()

    def add_user(self, email="foundation@example.test"):
        self.cursor.execute(
            "INSERT INTO users (email_original, email_normalized, display_name, password_hash, "
            "email_verified_at) VALUES (%s, %s, 'Fixture', 'test-only-placeholder', UTC_TIMESTAMP(6))",
            (email, email),
        )
        return self.cursor.lastrowid

    def add_key(self, user_id, digest=b"a" * 32):
        self.cursor.execute(
            "INSERT INTO api_keys (user_id, key_prefix, key_digest, key_ciphertext, nonce, "
            "encryption_key_version) VALUES (%s, 'fixture', %s, %s, %s, 'fixture-v1')",
            (user_id, digest, b"fixture-ciphertext" * 2, b"n" * 12),
        )

    def test_repeat_migration_preserves_claim_and_admin_edits(self):
        user_id = self.add_user()
        self.cursor.execute("UPDATE platform_bootstrap SET first_admin_user_id=%s, "
                            "claimed_at=UTC_TIMESTAMP(6) WHERE id=1", (user_id,))
        self.cursor.execute("DELETE FROM role_permissions WHERE role_id=(SELECT id FROM roles "
                            "WHERE code='user') AND capability='query.sha256'")
        # Migration on another connection must skip seeds and leave account data untouched.
        with self.settings.connect() as other:
            self.assertEqual(migrate_platform_database(other), [])
        self.cursor.execute("SELECT first_admin_user_id FROM platform_bootstrap WHERE id=1")
        self.assertEqual(self.cursor.fetchone()["first_admin_user_id"], user_id)
        self.cursor.execute("SELECT COUNT(*) AS n FROM role_permissions WHERE role_id=(SELECT id "
                            "FROM roles WHERE code='user') AND capability='query.sha256'")
        self.assertEqual(self.cursor.fetchone()["n"], 0)

    def test_email_role_and_key_uniqueness(self):
        user_id = self.add_user()
        with self.assertRaises(pymysql.err.IntegrityError):
            self.add_user()
        self.cursor.execute("INSERT INTO user_roles SELECT %s, id FROM roles WHERE code='user'", (user_id,))
        with self.assertRaises(pymysql.err.IntegrityError):
            self.cursor.execute("INSERT INTO user_roles SELECT %s, id FROM roles WHERE code='admin'", (user_id,))
        self.add_key(user_id)
        with self.assertRaises(pymysql.err.IntegrityError):
            self.add_key(user_id, b"b" * 32)
        second = self.add_user("second@example.test")
        with self.assertRaises(pymysql.err.IntegrityError):
            self.add_key(second)

    def test_ai_chat_permission_is_granted_to_all_account_roles(self):
        self.cursor.execute("SELECT roles.code FROM role_permissions "
                            "JOIN roles ON roles.id=role_permissions.role_id "
                            "WHERE role_permissions.capability='ai.chat'")
        self.assertEqual({row["code"] for row in self.cursor.fetchall()}, {"user", "advanced", "admin"})

    def test_bootstrap_singleton_and_foreign_keys(self):
        with self.assertRaises(pymysql.err.OperationalError):
            self.cursor.execute("INSERT INTO platform_bootstrap (id) VALUES (2)")
        with self.assertRaises(pymysql.err.IntegrityError):
            self.add_key(18446744073709551614)

    def test_account_role_key_and_claim_rollback_together(self):
        user_id = self.add_user()
        self.cursor.execute("SELECT id FROM platform_bootstrap WHERE id=1 FOR UPDATE")
        self.cursor.execute("UPDATE platform_bootstrap SET first_admin_user_id=%s, "
                            "claimed_at=UTC_TIMESTAMP(6) WHERE id=1", (user_id,))
        self.cursor.execute("INSERT INTO user_roles SELECT %s, id FROM roles WHERE code='admin'", (user_id,))
        self.add_key(user_id)
        self.connection.rollback()
        for table in ("users", "user_roles", "api_keys"):
            field = "id" if table == "users" else "user_id"
            self.cursor.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE {field}=%s", (user_id,))
            self.assertEqual(self.cursor.fetchone()["n"], 0)
        self.cursor.execute("SELECT first_admin_user_id FROM platform_bootstrap WHERE id=1")
        self.assertIsNone(self.cursor.fetchone()["first_admin_user_id"])

    def test_concurrent_first_admin_claim_has_one_winner(self):
        def register_fixture(email):
            with self.settings.connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT first_admin_user_id FROM platform_bootstrap WHERE id=1 FOR UPDATE")
                    first = cursor.fetchone()["first_admin_user_id"] is None
                    cursor.execute(
                        "INSERT INTO users (email_original, email_normalized, display_name, password_hash, "
                        "email_verified_at) VALUES (%s, %s, 'Fixture', 'test-only-placeholder', UTC_TIMESTAMP(6))",
                        (email, email),
                    )
                    user_id = cursor.lastrowid
                    cursor.execute("INSERT INTO user_roles SELECT %s, id FROM roles WHERE code=%s",
                                   (user_id, "admin" if first else "user"))
                    cursor.execute(
                        "INSERT INTO api_keys (user_id, key_prefix, key_digest, key_ciphertext, nonce, "
                        "encryption_key_version) VALUES (%s, 'fixture', %s, %s, %s, 'fixture-v1')",
                        (user_id, hashlib.sha256(email.encode()).digest(), b"fixture-ciphertext" * 2, b"n" * 12),
                    )
                    if first:
                        cursor.execute("UPDATE platform_bootstrap SET first_admin_user_id=%s, "
                                       "claimed_at=UTC_TIMESTAMP(6) WHERE id=1", (user_id,))
                    connection.commit()
                    return user_id, first

        emails = [uuid4().hex + "@example.test" for _ in range(2)]
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(register_fixture, emails))
            self.assertEqual(sum(first for _, first in results), 1)
            self.cursor.execute("SELECT COUNT(*) AS n FROM user_roles ur JOIN roles r ON r.id=ur.role_id "
                                "JOIN users u ON u.id=ur.user_id WHERE u.email_normalized IN (%s, %s) "
                                "AND r.code='admin'", emails)
            self.assertEqual(self.cursor.fetchone()["n"], 1)
        finally:
            # These committed fixtures exercise the singleton lock. Cleanup is restricted to their random emails.
            self.connection.rollback()
            self.cursor.execute("UPDATE platform_bootstrap SET first_admin_user_id=NULL, claimed_at=NULL "
                                "WHERE first_admin_user_id IN (SELECT id FROM users "
                                "WHERE email_normalized IN (%s, %s))", emails)
            for table in ("api_keys", "user_roles"):
                self.cursor.execute(f"DELETE FROM {table} WHERE user_id IN "
                                    "(SELECT id FROM users WHERE email_normalized IN (%s, %s))", emails)
            self.cursor.execute("DELETE FROM users WHERE email_normalized IN (%s, %s)", emails)
            self.connection.commit()

    def test_permission_and_quota_overrides(self):
        user_id = self.add_user()
        self.cursor.execute("INSERT INTO user_permission_overrides "
                            "(user_id, capability, effect, updated_by, reason) "
                            "VALUES (%s, 'download.sample', 'deny', %s, 'fixture')", (user_id, user_id))
        self.cursor.execute("INSERT INTO api_user_policy_overrides "
                            "(user_id, capability, minute_limit, daily_limit, updated_by, reason) "
                            "VALUES (%s, 'query.sha256', 0, NULL, %s, 'fixture')", (user_id, user_id))
        self.cursor.execute("SELECT minute_limit, daily_limit FROM api_user_policy_overrides WHERE user_id=%s",
                            (user_id,))
        self.assertEqual(self.cursor.fetchone(), {"minute_limit": 0, "daily_limit": None})
        with self.assertRaises(pymysql.err.DataError):
            self.cursor.execute("UPDATE api_user_policy_overrides SET minute_limit=-1 WHERE user_id=%s", (user_id,))

    def test_concurrent_migrations_and_lock_timeout(self):
        def migrate():
            with self.settings.connect() as connection:
                return migrate_platform_database(connection)
        with ThreadPoolExecutor(max_workers=2) as executor:
            self.assertEqual(list(executor.map(lambda _: migrate(), range(2))), [[], []])
        lock_name = "aidefender-platform-" + hashlib.sha256(self.settings.database.encode()).hexdigest()[:40]
        self.cursor.execute("SELECT GET_LOCK(%s, 0)", (lock_name,))
        try:
            with self.settings.connect() as other:
                with self.assertRaisesRegex(RuntimeError, "already running"):
                    migrate_platform_database(other, lock_timeout=0)
        finally:
            self.cursor.execute("SELECT RELEASE_LOCK(%s)", (lock_name,))

    def test_checksum_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            for source in sorted(MIGRATION_DIRECTORY.glob("*.sql")):
                Path(directory, source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
            source = sorted(MIGRATION_DIRECTORY.glob("*.sql"))[0]
            Path(directory, source.name).write_text(source.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                migrate_platform_database(self.connection, Path(directory))

    def test_partial_ddl_resumes_after_injected_failure(self):
        class FailingCursor:
            def __init__(self, cursor):
                self.cursor = cursor
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.cursor.close()
            def __getattr__(self, name):
                return getattr(self.cursor, name)
            def execute(self, statement, args=None):
                if statement.strip().startswith("INSERT INTO migration_recovery_probe"):
                    raise RuntimeError("injected interruption")
                return self.cursor.execute(statement, args)

        class FailingConnection:
            def __getattr__(self, name):
                return getattr(connection, name)
            def cursor(self):
                return FailingCursor(connection.cursor())

        connection = self.connection
        with tempfile.TemporaryDirectory() as directory:
            for source in MIGRATION_DIRECTORY.glob("*.sql"):
                Path(directory, source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
            Path(directory, "9999_recovery_probe.sql").write_text(
                "CREATE TABLE IF NOT EXISTS migration_recovery_probe (id INT PRIMARY KEY);\n"
                "INSERT INTO migration_recovery_probe VALUES (1) ON DUPLICATE KEY UPDATE id=VALUES(id);",
                encoding="utf-8",
            )
            try:
                with self.assertRaisesRegex(RuntimeError, "injected interruption"):
                    migrate_platform_database(FailingConnection(), Path(directory))
                self.cursor.execute("SELECT status FROM schema_migrations WHERE version='9999_recovery_probe'")
                self.assertEqual(self.cursor.fetchone()["status"], "applying")
                self.assertEqual(migrate_platform_database(connection, Path(directory)), ["9999_recovery_probe"])
                self.cursor.execute("SELECT id FROM migration_recovery_probe")
                self.assertEqual(self.cursor.fetchone()["id"], 1)
            finally:
                # Only this test's synthetic table and migration marker are removed.
                self.cursor.execute("DROP TABLE IF EXISTS migration_recovery_probe")
                self.cursor.execute("DELETE FROM schema_migrations WHERE version='9999_recovery_probe'")
                connection.commit()


if __name__ == "__main__":
    unittest.main()
