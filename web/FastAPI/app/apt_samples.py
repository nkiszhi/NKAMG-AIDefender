"""Read-only APT sample catalog and per-account download quotas."""

import hashlib
import csv
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import HTTPException


SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")
SHANGHAI = ZoneInfo("Asia/Shanghai")


class AptSampleStore:
    def __init__(self, root: Path, database_path: Path, daily_file_limit: int, daily_byte_limit: int):
        self.root = Path(root).resolve()
        self.sample_root = self.root / "samples"
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.daily_file_limit = daily_file_limit
        self.daily_byte_limit = daily_byte_limit
        self._lock = threading.Lock()
        self._manifest_signature = None
        self._metadata = {}
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("""CREATE TABLE IF NOT EXISTS apt_download_usage (
                user_id INTEGER NOT NULL,
                local_date TEXT NOT NULL,
                files INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(user_id, local_date)
            )""")

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def list_samples(self, limit: int = 50, after: str | None = None):
        if not self.sample_root.is_dir():
            raise HTTPException(503, "APT 样本库尚未配置")
        if after is not None and not SHA256_PATTERN.fullmatch(after):
            raise HTTPException(422, "分页 SHA256 格式无效")
        metadata = self.sample_metadata()
        results = []
        for path in sorted(self.sample_root.iterdir(), key=lambda item: item.name):
            sha = path.name.lower()
            if not SHA256_PATTERN.fullmatch(sha) or (after and sha <= after):
                continue
            try:
                info = path.stat(follow_symlinks=False)
            except OSError:
                continue
            if not path.is_file() or path.is_symlink() or info.st_size <= 0:
                continue
            results.append({"sha256": sha, "file_size": info.st_size, **metadata.get(sha, {})})
            if len(results) == limit:
                break
        next_cursor = results[-1]["sha256"] if len(results) == limit else None
        return {"samples": results, "next_cursor": next_cursor}

    def sample_metadata(self):
        manifest = self.root / "manifest.csv"
        try:
            stat = manifest.stat()
            signature = (stat.st_mtime_ns, stat.st_size)
        except FileNotFoundError:
            return {}
        with self._lock:
            if signature != self._manifest_signature:
                with manifest.open(encoding="utf-8-sig", newline="") as stream:
                    rows = csv.DictReader(stream)
                    self._metadata = {
                        row.get("sha256", "").strip().lower(): {
                            field: (row.get(field) or "").strip()
                            for field in ("filetype", "category", "family", "date")
                        }
                        for row in rows
                        if SHA256_PATTERN.fullmatch(row.get("sha256", "").strip().lower())
                    }
                self._manifest_signature = signature
            return self._metadata

    def sample_path(self, sha256: str) -> Path:
        sha = sha256.lower()
        if not SHA256_PATTERN.fullmatch(sha):
            raise HTTPException(422, "SHA256 格式无效")
        path = self.sample_root / sha
        try:
            info = path.stat(follow_symlinks=False)
        except FileNotFoundError:
            raise HTTPException(404, "APT 样本库中没有该 SHA256") from None
        if not path.is_file() or path.is_symlink() or info.st_size <= 0:
            raise HTTPException(404, "APT 样本库中没有该 SHA256")
        return path

    def verify_sample(self, sha256: str, path: Path):
        digest = hashlib.sha256()
        sample = path.open("rb")
        try:
            for chunk in iter(lambda: sample.read(1024 * 1024), b""):
                digest.update(chunk)
            if digest.hexdigest() != sha256.lower():
                raise HTTPException(503, "APT 样本校验失败，已停止下载")
            sample.seek(0)
            return sample
        except Exception:
            sample.close()
            raise

    def reserve_download(self, user_id: int, byte_count: int):
        now = datetime.now(SHANGHAI)
        local_date = now.date().isoformat()
        next_midnight = datetime.combine(now.date() + timedelta(days=1), datetime.min.time(), SHANGHAI)
        retry_after = max(1, int((next_midnight - now).total_seconds()))
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT files,bytes FROM apt_download_usage WHERE user_id=? AND local_date=?",
                (user_id, local_date),
            ).fetchone()
            files = row["files"] if row else 0
            used_bytes = row["bytes"] if row else 0
            if files >= self.daily_file_limit or used_bytes + byte_count > self.daily_byte_limit:
                raise HTTPException(429, "已达到今日 APT 样本下载额度", headers={"Retry-After": str(retry_after)})
            connection.execute(
                "INSERT INTO apt_download_usage(user_id,local_date,files,bytes) VALUES(?,?,1,?) "
                "ON CONFLICT(user_id,local_date) DO UPDATE SET files=files+1,bytes=bytes+excluded.bytes",
                (user_id, local_date, byte_count),
            )
            return {"files_used": files + 1, "bytes_used": used_bytes + byte_count,
                    "files_limit": self.daily_file_limit, "bytes_limit": self.daily_byte_limit}

    def usage(self, user_id: int):
        local_date = datetime.now(SHANGHAI).date().isoformat()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT files,bytes FROM apt_download_usage WHERE user_id=? AND local_date=?",
                (user_id, local_date),
            ).fetchone()
        files = row["files"] if row else 0
        used_bytes = row["bytes"] if row else 0
        return {"files_used": files, "files_limit": self.daily_file_limit,
                "bytes_used": used_bytes, "bytes_limit": self.daily_byte_limit}

    @staticmethod
    def parse_range(range_header: str | None, file_size: int):
        if file_size <= 0:
            raise HTTPException(416, "样本文件为空", headers={"Content-Range": "bytes */0"})
        if not range_header:
            return 0, file_size - 1, 200
        match = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if not match or (not match.group(1) and not match.group(2)):
            raise HTTPException(416, "Range 请求格式无效", headers={"Content-Range": f"bytes */{file_size}"})
        if match.group(1):
            start = int(match.group(1))
            end = int(match.group(2)) if match.group(2) else file_size - 1
        else:
            suffix = int(match.group(2))
            start = max(0, file_size - suffix)
            end = file_size - 1
        if start >= file_size or end < start:
            raise HTTPException(416, "Range 超出样本范围", headers={"Content-Range": f"bytes */{file_size}"})
        return start, min(end, file_size - 1), 206
