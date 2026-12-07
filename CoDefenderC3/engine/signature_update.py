"""Durable, single-writer production signature updates and paired activation."""
from __future__ import annotations

import csv
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import threading
import uuid
import zlib
from collections import Counter
from contextlib import closing, contextmanager
from typing import Optional
from pathlib import Path
from zipfile import BadZipFile

from engine.production_signatures import Pair, ProductionLookup, WHITE, check_white, readonly
from engine.signature_bundle import BundleError, BundleTooLarge, MAX_ZIP, inspect_bundle, open_bundle, prepare_operations
from engine.signature_compaction import VolumeCompactor
from engine.signature_storage import (apply_black, attached, convert_to_incremental, copy_db,
                                      copy_seed_black, probe_black, reclaim_shard, seal, sync_dir,
                                      write_db)


LOG = logging.getLogger(__name__)
CATALOG = "catalog.sqlite3"
DEFAULT_VOLUME = "/var/lib/codefender/signatures"
GENERATION = re.compile(r"[bw]-(?:seed|[0-9a-f]{32})")
JOB_ID = re.compile(r"[0-9a-f]{32}")
SPOOL_ID = re.compile(r"upload-[0-9a-f]{32}")
MAX_PENDING = 8
SCHEMA = """
CREATE TABLE active(id INTEGER PRIMARY KEY CHECK(id=1), black TEXT NOT NULL, white TEXT NOT NULL,
                    previous_black TEXT, previous_white TEXT);
CREATE TABLE jobs(job_id TEXT NOT NULL PRIMARY KEY,
                  digest TEXT NOT NULL, status TEXT NOT NULL, result TEXT);
"""


class QueueFull(Exception):
    pass


class JobCancelled(Exception):
    pass


class VolumeMissing(RuntimeError):
    """The production signature volume was never initialized."""


def lock_volume(root):
    handle = (root / ".writer.lock").open("a+b")
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return handle
    except OSError as exc:
        handle.close()
        raise RuntimeError("production signature volume already has a writer") from exc


def initialize_volume(volume, black_seed, white_seed, original_csv, scanner):
    root = Path(volume).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock_volume(root):
        if {file.name for file in root.iterdir()} != {".writer.lock"}:
            raise ValueError("refusing to initialize a nonempty production signature volume")
        versions = root / "versions"
        versions.mkdir()
        (root / "jobs").mkdir()
        copy_seed_black(Path(black_seed), versions / "b-seed", Path(original_csv), scanner)
        white = versions / "w-seed"
        white.mkdir()
        copy_db(Path(white_seed), white / WHITE)
        # The allowlist is a single database; give it the same reclaimable
        # layout as the blacklist shards so removals do not accumulate.
        convert_to_incremental(white / WHITE)
        check_white(white / WHITE)
        seal(versions)
        with write_db(root / "catalog.new") as conn:
            conn.executescript(SCHEMA)
            conn.execute("INSERT INTO active VALUES(1,'b-seed','w-seed',NULL,NULL)")
        seal(root / "catalog.new")
        (root / "catalog.new").replace(root / CATALOG)
        sync_dir(root)


def public_job(job_id, status, result):
    return {"job_id": job_id, "status": status, **(json.loads(result) if result else {})}


def migrate_catalog(conn):
    """Bring a catalog written before the manifest-free format forward.

    The batch identity lived in the manifest; the job table now keys on the
    ZIP digest, so the old columns are dropped and the digest is kept.
    """
    conn.isolation_level = None
    try:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(jobs)")}
        if "batch_id" not in columns:
            return
        conn.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE jobs_migrated(job_id TEXT NOT NULL PRIMARY KEY,
                                       digest TEXT NOT NULL, status TEXT NOT NULL, result TEXT);
            INSERT INTO jobs_migrated(job_id,digest,status,result)
                SELECT job_id,digest,status,result FROM jobs;
            DROP TABLE jobs;
            ALTER TABLE jobs_migrated RENAME TO jobs;
            COMMIT;
        """)
    finally:
        conn.isolation_level = ""


class SignatureStore:
    def __init__(self, root, scanner):
        # Lexical path only: constructing the store must not touch the disk.
        self.root = Path(os.path.abspath(str(root)))
        self.catalog = self.root / CATALOG
        self.versions = self.root / "versions"
        self.jobs = self.root / "jobs"
        self.scanner = scanner
        self._lock_file = None
        self._worker = None
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._guard = threading.Lock()
        self._cancel_requested = threading.Event()  # only the single claimed job
        self._cleanup_requested = threading.Event()
        self._compactor = None
        # Serializes shard-level work between the updater and the background
        # compactor. The updater copies shards while it builds the next
        # generation, and the compactor rewrites them; both touch the same
        # files, so they must not overlap.
        self._shard_lock = threading.RLock()
        self._pins = Counter()
        self._bad_white = None
        self._started = False
        self.enabled = False
        self.degraded_reason = ""

    def start(self, *, require_allowlist=False):
        if self._started:
            if require_allowlist and self._bad_white is not None:
                raise RuntimeError(f"production allowlist unavailable in version {self._bad_white}")
            return
        if not self.catalog.is_file() or not self.versions.is_dir() or not self.jobs.is_dir():
            raise VolumeMissing(
                "production signature volume is not initialized; run engine.signature_seed")
        self._lock_file = lock_volume(self.root)
        try:
            with write_db(self.catalog) as conn:
                migrate_catalog(conn)
                black, white = self._active(conn)
                probe_black(self.versions / black, self.scanner)
                try:
                    check_white(self.versions / white / WHITE)
                except (OSError, sqlite3.Error, ValueError) as exc:
                    if require_allowlist:
                        raise RuntimeError(f"production allowlist unavailable in version {white}: {exc}") from exc
                    self._bad_white = white
                    LOG.exception("Production allowlist unavailable; model fallback enabled")
                else:
                    self._bad_white = None
                conn.execute("UPDATE jobs SET status='queued' WHERE status='running'")
                conn.execute("UPDATE jobs SET status='cancelled',result=NULL WHERE status='cancelling'")
            self._collect(startup=True)
            self._stop.clear()
            self._worker = threading.Thread(target=self._work, name="production-signature-update", daemon=True)
            self._worker.start()
            self._started = True
            self.enabled = True
            self.degraded_reason = ""
            # Convert the volume to the reclaimable layout in the background.
            # The volume is already serving at this point, so the startup cost
            # of rewriting shards is paid while traffic flows instead of
            # blocking the service. This process holds the writer lock, so the
            # compactor never touches a shard the updater is writing.
            self._compactor = VolumeCompactor(
                self.root, skip=self._compaction_skip, lock=self._shard_lock,
                active_provider=self._active_generations)
            self._compactor.start()
        except BaseException:
            self._lock_file.close()
            self._lock_file = None
            raise

    @property
    def bad_white(self) -> Optional[str]:
        """Version whose allowlist could not be read (allowlist never applies)."""
        return self._bad_white

    def degrade(self, reason: str) -> None:
        """Volume missing: keep serving, but without any signature precheck.

        The allowlist never short-circuits in this state, so a missing volume
        can only lose detections, never grant them.
        """
        self.enabled = False
        self.degraded_reason = reason

    def active_versions(self):
        with closing(readonly(self.catalog)) as conn:
            return self._active(conn)

    def pending_jobs(self) -> int:
        try:
            with closing(readonly(self.catalog)) as conn:
                return conn.execute(
                    "SELECT count(*) FROM jobs WHERE status IN ('queued','running','cancelling')").fetchone()[0]
        except (OSError, sqlite3.Error):
            return 0

    def close(self):
        self._started = False
        if self._compactor is not None:
            self._compactor.stop()
            self._compactor = None
        if self._worker is not None:
            self._stop.set()
            self._wake.set()
            self._worker.join()
            self._worker = None
        if self._lock_file is not None:
            self._lock_file.close()
            self._lock_file = None

    def compaction_status(self):
        """Background conversion progress for the reclaimable volume layout.

        The compactor rewrites shards so that deleting a signature can return
        the pages to the filesystem. It runs after the volume is already
        serving, so a fresh volume reports progress here while it converts.
        """
        compactor = self._compactor
        if compactor is None:
            return {"running": False, "converted": 0, "skipped": 0, "failed": 0,
                    "pending": 0, "finished": False}
        return {
            "running": not compactor.finished,
            "converted": compactor.converted,
            "skipped": compactor.skipped,
            "failed": compactor.failed,
            "pending": compactor.pending,
            "finished": compactor.finished,
        }

    def _active_generations(self):
        """The generations the catalog currently points at."""
        try:
            with closing(readonly(self.catalog)) as conn:
                row = conn.execute(
                    "SELECT black,white,previous_black,previous_white FROM active WHERE id=1"
                ).fetchone()
        except (OSError, sqlite3.Error):
            return ()
        return tuple(value for value in row if value)

    def _compaction_skip(self, path):
        """True when a file belongs to a generation that is serving traffic.

        The active pair and any generation with an open reader are left alone:
        SQLite refuses to rewrite a database that is in use, and those files
        are the ones the hot path depends on. The remaining generations are
        converted in the background.
        """
        versions = self.versions
        try:
            relative = Path(path).resolve().relative_to(versions.resolve())
        except (ValueError, OSError):
            return False
        generation = relative.parts[0] if relative.parts else ""
        if not generation:
            return False
        with self._guard:
            if generation in self._pins:
                return True
            try:
                with closing(readonly(self.catalog)) as conn:
                    row = conn.execute(
                        "SELECT black,white,previous_black,previous_white FROM active WHERE id=1"
                    ).fetchone()
            except (OSError, sqlite3.Error):
                return True
        active = {value for value in row if value}
        return generation in active

    def _active(self, conn):
        row = conn.execute("SELECT black,white FROM active WHERE id=1").fetchone()
        if not row or not GENERATION.fullmatch(row[0]) or not GENERATION.fullmatch(row[1]):
            raise RuntimeError("invalid production signature pointer")
        if not row[0].startswith("b-") or not row[1].startswith("w-"):
            raise RuntimeError("invalid production signature pair")
        return row

    @contextmanager
    def lookup(self, core):
        if not self.enabled:
            raise RuntimeError(
                "production signature store is unavailable: %s"
                % (self.degraded_reason or "not started"))
        with self._guard, closing(readonly(self.catalog)) as conn:
            black, white = self._active(conn)
            self._pins.update((black, white))
        try:
            white_db = None if white == self._bad_white else self.versions / white / WHITE
            # The shard lock is deliberately NOT held across the caller's
            # code: a caller may submit an update while holding this lookup,
            # and the updater needs the same lock to copy the shards it reads.
            # SQLite already refuses to rewrite a database that is open for
            # reading, so the compactor simply retries such a shard later.
            with ProductionLookup(core, Pair(self.versions / black, white_db)) as lookup:
                yield lookup
        finally:
            with self._guard:
                for generation in (black, white):
                    self._pins[generation] -= 1
                    if not self._pins[generation]:
                        del self._pins[generation]

    def status(self, job_id):
        with closing(readonly(self.catalog)) as conn:
            row = conn.execute("SELECT job_id,status,result FROM jobs WHERE job_id=?",
                               (job_id,)).fetchone()
        return public_job(*row) if row else None

    def cancel(self, job_id):
        """Persist cancellation under the same lock as claiming and publication."""
        with self._guard:
            with write_db(self.catalog) as conn:
                row = conn.execute("SELECT status,result FROM jobs WHERE job_id=?", (job_id,)).fetchone()
                if row is None:
                    return None
                status, result = row
                if status not in ("queued", "running"):
                    return public_job(job_id, status, result)
                target = "cancelled" if status == "queued" else "cancelling"
                conn.execute("UPDATE jobs SET status=?,result=NULL WHERE job_id=?", (target, job_id))
            if status == "running":
                self._cancel_requested.set()
            else:
                self._cleanup_requested.set()
        self._wake.set()
        return public_job(job_id, target, None)

    def _check_cancel(self):
        if self._cancel_requested.is_set():
            raise JobCancelled

    def submit(self, upload):
        job_id = uuid.uuid4().hex
        spool, folder = self.jobs / ("upload-" + job_id), self.jobs / job_id
        digest, size = hashlib.sha256(), 0
        spool.mkdir()
        registered = False
        try:
            zip_path = spool / "upload.zip"
            with zip_path.open("xb") as handle:
                while data := upload.read(1024 * 1024):
                    size += len(data)
                    if size > MAX_ZIP:
                        raise BundleTooLarge("ZIP upload limit exceeded")
                    digest.update(data)
                    handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            with open_bundle(zip_path) as archive:
                inspect_bundle(archive)
            checksum = digest.hexdigest()
            sync_dir(spool)
            with self._guard:
                with write_db(self.catalog) as conn:
                    # A retry of an upload that is still pending returns the
                    # same job instead of queueing the batch twice.
                    existing = conn.execute("""SELECT job_id,status,result FROM jobs
                        WHERE digest=? AND status IN ('queued','running')""", (checksum,)).fetchone()
                    if existing:
                        return public_job(*existing)
                    if conn.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running','cancelling')").fetchone()[0] >= MAX_PENDING:
                        raise QueueFull
                    if folder.resolve().parent != self.jobs or spool.resolve().parent != self.jobs:
                        raise OSError("unsafe production signature upload path")
                    spool.rename(folder)
                    sync_dir(self.jobs)
                    conn.execute("INSERT INTO jobs VALUES(?,?, 'queued', NULL)",
                                 (job_id, checksum))
                registered = True
        except (BadZipFile, NotImplementedError, EOFError, zlib.error) as exc:
            raise BundleError("invalid ZIP archive") from exc
        finally:
            if spool.exists():
                self._remove_managed(spool)
            # After rename, ambiguous catalog errors must not discard an upload
            # potentially committed to the catalog; startup can reap orphans.
        if registered:
            self._wake.set()
        return {"job_id": job_id, "status": "queued"}

    def _claim(self):
        with self._guard, write_db(self.catalog) as conn:
            row = conn.execute("SELECT job_id FROM jobs WHERE status='queued' ORDER BY rowid LIMIT 1").fetchone()
            if row is not None:
                conn.execute("UPDATE jobs SET status='running' WHERE job_id=?", row)
                self._cancel_requested.clear()
                return row[0]
        return None

    def _collect(self, *, startup=False):
        # Protect the active/previous pair and pinned readers. Remove stale work
        # from interrupted jobs; retain uploads only for pending jobs.
        with self._guard, closing(readonly(self.catalog)) as conn:
            keep = set(conn.execute("SELECT black,white,previous_black,previous_white FROM active WHERE id=1").fetchone())
            keep.update(self._pins)
            pending = {row[0] for row in conn.execute(
                "SELECT job_id FROM jobs WHERE status IN ('queued','running','cancelling')")}
            stale = [path for path in self.versions.iterdir() if GENERATION.fullmatch(path.name) and path.name not in keep]
            stale += [path for path in self.jobs.iterdir() if JOB_ID.fullmatch(path.name) and path.name not in pending]
            if startup:
                stale += [path for path in self.jobs.iterdir() if SPOOL_ID.fullmatch(path.name)]
        for path in stale:
            try:
                self._remove_managed(path)
            except OSError:
                LOG.warning("Could not remove obsolete production signature artifacts", exc_info=True)

    def _remove_managed(self, path):
        if path.is_symlink() or path.resolve().parent not in (self.jobs, self.versions):
            raise OSError("unsafe production signature cleanup path")
        shutil.rmtree(path)

    @property
    def accepting(self):
        return (self.enabled and self._worker is not None
                and self._worker.is_alive() and not self._stop.is_set())

    def _work(self):
        while not self._stop.is_set():
            try:
                job_id = self._claim()
            except (OSError, sqlite3.Error, RuntimeError):
                LOG.exception("Could not claim production signature job")
                job_id = None
            if job_id is not None:
                try:
                    self._run_job(job_id)
                except BaseException:
                    # BaseException matters here: an injected safe-delete guard
                    # raises SystemExit, which is not an Exception and would
                    # otherwise kill this daemon thread with the job still
                    # marked "running" (no endpoint ever reaches a terminal state).
                    # Even recording the failure failed. Stop instead of
                    # applying later jobs out of order; startup resolves this one.
                    LOG.exception("Production signature updater halted; restart required for recovery")
                    return
            if job_id is not None or self._cleanup_requested.is_set():
                self._cleanup_requested.clear()
                try:
                    self._collect()
                except BaseException:
                    # Same SystemExit risk from shutil.rmtree() on stale artifacts.
                    LOG.exception("Production signature artifact cleanup deferred")
                continue
            self._wake.wait(1)
            self._wake.clear()

    def _run_job(self, job_id):
        try:
            self._stage_and_publish(job_id)
        except JobCancelled:
            with self._guard, write_db(self.catalog) as conn:
                conn.execute("UPDATE jobs SET status='cancelled',result=NULL WHERE job_id=? AND status='cancelling'",
                             (job_id,))
            LOG.info("Production signature job cancelled: job=%s", job_id)
        except BaseException as exc:
            # Catch SystemExit too: WorkBuddy's safe-delete shim aborts a bulk
            # unlink with SystemExit(1) inside this worker. Treating it as an
            # ordinary job failure gives the job a terminal state instead of
            # leaving it at "running" while the worker thread silently dies.
            if isinstance(exc, (BundleError, BadZipFile, UnicodeError, csv.Error, EOFError, zlib.error)):
                LOG.warning("Production signature batch rejected: job=%s (%s)", job_id, type(exc).__name__)
                error = str(exc) if isinstance(exc, BundleError) else "invalid ZIP or CSV encoding/format"
            elif isinstance(exc, (SystemExit, KeyboardInterrupt)):
                LOG.error("Production signature batch interrupted: job=%s (%s)", job_id, exc)
                error = "signature update interrupted by runtime guard: %s" % exc
            else:
                LOG.exception("Production signature batch failed: job=%s", job_id)
                error = "signature staging, validation or publication failed"
            with self._guard, write_db(self.catalog) as conn:
                # If cancellation won the race with this error, honor the request.
                conn.execute("""UPDATE jobs SET
                    result=CASE WHEN status='cancelling' THEN NULL ELSE ? END,
                    status=CASE WHEN status='cancelling' THEN 'cancelled' ELSE 'failed' END
                    WHERE job_id=? AND status IN ('running','cancelling')""",
                    (json.dumps({"error": error}), job_id))

    def _stage_and_publish(self, job_id):
        if not JOB_ID.fullmatch(job_id):
            raise ValueError("invalid stored job id")
        self._check_cancel()
        folder = self.jobs / job_id
        delta = folder / "operations.sqlite3"
        delta.unlink(missing_ok=True)
        delta.with_name(delta.name + "-journal").unlink(missing_ok=True)
        with open_bundle(folder / "upload.zip") as archive:
            entries = inspect_bundle(archive)
            rows = prepare_operations(archive, entries, delta, self.scanner, check_cancel=self._check_cancel)
        self._check_cancel()
        with closing(readonly(self.catalog)) as conn:
            black, white = self._active(conn)
        black_candidate = self.versions / ("b-" + job_id)
        white_candidate = self.versions / ("w-" + job_id)
        # The updater copies shards out of the active generation while the
        # compactor may be rewriting them, so the two never overlap.
        with self._shard_lock:
            counts = apply_black(self.versions / black, black_candidate, delta, self.scanner,
                                 check_cancel=self._check_cancel)
            self._check_cancel()
            counts.update(self._apply_white(self.versions / white / WHITE, white_candidate, delta,
                                            check_cancel=self._check_cancel))
        self._check_cancel()
        changed = any(counts.values())
        new_black = black_candidate.name if any(value for key, value in counts.items() if not key.startswith("white_")) else black
        new_white = white_candidate.name if counts["white_added"] or counts["white_deleted"] else white
        if changed:
            probe_black(self.versions / new_black, self.scanner, check_cancel=self._check_cancel)
            check_white(self.versions / new_white / WHITE)
            for chosen, candidate in ((new_black, black_candidate), (new_white, white_candidate)):
                if chosen == candidate.name:
                    seal(candidate, check_cancel=self._check_cancel)
            sync_dir(self.versions)
        result = json.dumps({"rows": rows, "counts": counts, "black_version": new_black, "white_version": new_white})
        with self._guard, write_db(self.catalog) as conn:
            current = conn.execute("SELECT status FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if current == ("cancelling",):
                raise JobCancelled
            if current != ("running",):
                raise RuntimeError("signature job is not running")
            # Pointer + status in one durable transaction; no job can be replayed
            # after its pair is visible, even across a crash at this boundary.
            if changed:
                conn.execute("UPDATE active SET black=?,white=?,previous_black=?,previous_white=? WHERE id=1",
                             (new_black, new_white, black, white))
            conn.execute("UPDATE jobs SET status=?,result=? WHERE job_id=?",
                         ("published" if changed else "no_changes", result, job_id))
        LOG.info("Production signature batch %s: job=%s counts=%s",
                 "published" if changed else "no_changes", job_id, counts)

    @staticmethod
    def _apply_white(old, folder, delta, *, check_cancel=None):
        with closing(readonly(delta)) as ops:
            touched = ops.execute("SELECT 1 FROM ops WHERE lane IN ('white_add','white_delete') LIMIT 1").fetchone()
        counts = dict(white_added=0, white_deleted=0)
        if touched:
            folder.mkdir()
            candidate = folder / WHITE
            copy_db(old, candidate)
            with write_db(candidate) as conn:
                attached(conn, delta, "delta")
                counts["white_deleted"] = conn.execute("DELETE FROM allowlist WHERE sha256 IN "
                    "(SELECT sha FROM delta.ops WHERE lane='white_delete')").rowcount
                counts["white_added"] = conn.execute("INSERT OR IGNORE INTO allowlist(sha256) "
                    "SELECT sha FROM delta.ops WHERE lane='white_add'").rowcount
            # The allowlist is a single database, so it is reclaimed here rather
            # than per shard. Without this the allowlist only ever grows.
            reclaim_shard(candidate, check_cancel=check_cancel)
        return counts
