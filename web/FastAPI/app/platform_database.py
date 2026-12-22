"""Explicit migrations for the separate platform account database (MySQL 8)."""

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re

import pymysql


MIGRATION_DIRECTORY = Path(__file__).resolve().parents[1] / "migrations" / "platform"


@dataclass(frozen=True)
class PlatformDatabaseSettings:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    database: str

    @classmethod
    def from_environment(cls):
        prefix = "AIDEFENDER_PLATFORM_DB_"
        values = {name: os.environ.get(prefix + name, "")
                  for name in ("HOST", "PORT", "USER", "PASSWORD", "NAME")}
        if not all(values.values()):
            raise ValueError("Set all AIDEFENDER_PLATFORM_DB_HOST/PORT/USER/PASSWORD/NAME variables")
        if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", values["NAME"]):
            raise ValueError("Invalid platform database name")
        port = int(values["PORT"])
        if not 1 <= port <= 65535:
            raise ValueError("Invalid platform database port")
        return cls(values["HOST"], port, values["USER"], values["PASSWORD"], values["NAME"])

    def connect(self):
        return pymysql.connect(
            host=self.host, port=self.port, user=self.user, password=self.password,
            database=self.database, charset="utf8mb4", autocommit=False,
            connect_timeout=5, read_timeout=60, write_timeout=30,
            cursorclass=pymysql.cursors.DictCursor,
            init_command="SET time_zone = '+00:00'",
        )


def migrate_platform_database(connection, migration_directory=MIGRATION_DIRECTORY, lock_timeout=30):
    """Serialize migrations and resume matching partial DDL after a failure.

    MySQL commits DDL implicitly. Each migration must therefore use retryable
    statements. An applying marker survives failures, and its checksum prevents
    a changed migration from silently replacing the original attempt.
    Use a dedicated connection with no pending application transaction.
    """
    with connection.cursor() as cursor:
        cursor.execute("SELECT DATABASE() AS name, VERSION() AS version")
        server = cursor.fetchone()
        version = re.match(r"(\d+)\.(\d+)\.(\d+)", server["version"])
        if (not version or "MariaDB" in server["version"]
                or tuple(map(int, version.groups())) < (8, 0, 16)):
            raise RuntimeError("Platform migrations require MySQL 8.0.16 or newer")
        lock_name = "aidefender-platform-" + hashlib.sha256(server["name"].encode()).hexdigest()[:40]
        cursor.execute("SELECT GET_LOCK(%s, %s) AS acquired", (lock_name, lock_timeout))
        if cursor.fetchone()["acquired"] != 1:
            raise RuntimeError("Platform migration is already running")
        try:
            cursor.execute("SHOW TABLES")
            tables = {next(iter(row.values())) for row in cursor.fetchall()}
            if tables and "schema_migrations" not in tables:
                raise RuntimeError("Platform initialization requires an empty dedicated database")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
                    checksum CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                    status ENUM('applying', 'applied') NOT NULL,
                    started_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                    applied_at DATETIME(6) NULL
                ) ENGINE=InnoDB
            """)
            files = sorted(Path(migration_directory).glob("[0-9]*.sql"))
            if not files:
                raise RuntimeError("No platform migration files found")
            cursor.execute("SELECT version, checksum, status FROM schema_migrations")
            existing = {row["version"]: row for row in cursor.fetchall()}
            available = {path.stem for path in files}
            if existing.keys() - available:
                raise RuntimeError("Database contains migrations missing from this checkout")
            applied = []
            for path in files:
                source = path.read_text(encoding="utf-8")
                checksum = hashlib.sha256(source.replace("\r\n", "\n").encode()).hexdigest()
                previous = existing.get(path.stem)
                if previous and previous["checksum"] != checksum:
                    raise RuntimeError("Platform migration checksum mismatch: " + path.stem)
                if previous and previous["status"] == "applied":
                    continue
                cursor.execute(
                    "INSERT INTO schema_migrations (version, checksum, status) VALUES (%s, %s, 'applying') "
                    "ON DUPLICATE KEY UPDATE status = 'applying'", (path.stem, checksum),
                )
                connection.commit()
                # Files contain plain DDL/DML only, without procedures or semicolons in literals.
                for statement in source.split(";"):
                    if statement.strip():
                        cursor.execute(statement)
                cursor.execute(
                    "UPDATE schema_migrations SET status = 'applied', applied_at = UTC_TIMESTAMP(6) "
                    "WHERE version = %s", (path.stem,),
                )
                connection.commit()
                applied.append(path.stem)
            return applied
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.execute("SELECT RELEASE_LOCK(%s)", (lock_name,))
