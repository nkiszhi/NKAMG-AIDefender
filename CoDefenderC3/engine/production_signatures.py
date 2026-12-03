"""Read-only, generation-pinned production signature lookups (no Web globals)."""
from __future__ import annotations

import hashlib
import logging
import sqlite3
import struct
import zlib
from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path


LOG = logging.getLogger(__name__)
EXACT = "sha256.db.shards"
FUZZY = "fuzzy.db.shards"
WHITE = "sha256_allowlist.sqlite3"
OWNERS = "fuzzy_owners.sqlite3"
FUZZY_READ_BYTES = 64 * 1024 * 1024


def readonly(path: Path):
    # mode=ro deliberately does not assume immutable=1: an invalid/missing DB
    # must raise, not be mistaken for an empty table. Published files have no WAL.
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def shard(root, family, sid):
    return root / family / f"{sid:02x}.db"


@dataclass(frozen=True)
class Pair:
    black: Path
    white: Path | None


class ProductionLookup:
    def __init__(self, core, pair):
        self.core, self.pair = core, pair
        self.connections = OrderedDict()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        for conn in self.connections.values():
            conn.close()

    def connection(self, path):
        if path not in self.connections:
            if len(self.connections) >= 24:
                self.connections.popitem(last=False)[1].close()
            self.connections[path] = readonly(path)
        self.connections.move_to_end(path)
        return self.connections[path]

    def exact(self, sha, size):
        conn = self.connection(shard(self.pair.black, EXACT, sha[0]))
        cols = {row[1] for row in conn.execute("PRAGMA table_info(sigs)")}
        size_sql = "size" if "size" in cols else "NULL"
        row = conn.execute(f"SELECT {size_sql} FROM sigs WHERE sha256=?", (sha,)).fetchone()
        if row is not None and (row[0] is None or row[0] == size):
            return {"engine": "Hash DB", "type": "hash", "size": row[0],
                    "detail": f"SHA256 命中: {sha.hex()}"}
        return None

    def fuzzy_key(self, kind, key, size):
        if not key:
            return None
        scanner = self.core.nkrepo_scanner
        spec = scanner.FUZZY_TABLE_SPECS[kind]
        sid = scanner.FuzzySignatureDB._route(None, kind, key)
        conn = self.connection(shard(self.pair.black, FUZZY, sid))
        row = conn.execute(f"SELECT size,name,sha256 FROM {spec['table']} WHERE {spec['col']}=?",
                           (key,)).fetchone()
        if row is None or (row[0] is not None and row[0] != size):
            return None
        return {"engine": "Fuzzy Hash DB", "type": "fuzzy", "size": row[0], "name": row[1],
                "detail": f"{spec['label']} 命中", "fuzzy_type": kind,
                "sha256": row[2].hex() if row[2] else None}

    def fuzzy(self, data, size, tlsh_limit):
        info = self.core.nkrepo_staticinfo
        config = self.core.config
        checks = []
        if size <= config.FUZZY_DB_MAX_BYTES:
            checks.append(("ssdeep", lambda: info.normalize_ssdeep_db_key(info.compute_ssdeep(data, strict=True))))
        if info._is_pe(data):
            def decoded(value):
                return bytes.fromhex(value) if value else None
            checks.extend((("imphash", lambda: decoded(info.compute_imphash(data, strict=True))),
                           ("authentihash", lambda: decoded(info.compute_authentihash(data, strict=True)))))
        checks.append(("tlsh", lambda: info.compute_tlsh_db_key(data, max_bytes=tlsh_limit, strict=True)))
        complete = True
        for kind, compute in checks:
            try:
                hit = self.fuzzy_key(kind, compute(), size)
                if hit is not None:
                    return hit, complete
            except Exception:
                complete = False
                LOG.warning("Production blacklist check failed (%s)", kind, exc_info=True)
        return None, complete

    def precheck(self, sha, md5, crc, filename, size, data, tlsh_limit):
        try:
            hit, complete = self.exact(sha, size), True
        except (OSError, sqlite3.Error):
            LOG.warning("Production SHA-256 blacklist check failed", exc_info=True)
            hit, complete = None, False
        source = "sha256_db"
        if hit is None and self.core.config.FUZZY_DB_ENABLED:
            if data is not None:
                hit, fuzzy_complete = self.fuzzy(data, size, tlsh_limit)
                source = "fuzzy_db"
                complete = complete and fuzzy_complete
            else:
                complete = False
        if hit is not None:
            return self.core._build_hash_hit_result(md5, sha.hex(), crc, filename, size, hit, source)
        if not complete or self.pair.white is None or data is None or not valid_pe_bytes(data):
            return None
        try:
            found = self.connection(self.pair.white).execute(
                "SELECT 1 FROM allowlist WHERE sha256=?", (sha,)).fetchone()
        except (OSError, sqlite3.Error):
            LOG.warning("Production allowlist check failed; continuing to model", exc_info=True)
            return None
        if found is None:
            return None
        return {"MD5": md5, "SHA256": sha.hex(), "CRC32": crc, "FileName": filename,
                "FileSize": size, "IsMalicious": False, "Status": 0, "Source": "allowlist_db",
                "ScanResult": {"VirusName": "Benign", "Packed": {}}}

    def upload(self, data, filename):
        return self.precheck(hashlib.sha256(data).digest(), hashlib.md5(data).hexdigest(),
                             f"{zlib.crc32(data):08x}", filename, len(data), data,
                             self.core.config.FUZZY_DB_TLSH_MAX_BYTES)

    def file(self, path):
        # One read: the SHA, PE validation and fuzzy checks use the same bytes.
        sha, md5, crc, size = hashlib.sha256(), hashlib.md5(), 0, 0
        data = bytearray()
        with open(path, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                sha.update(chunk)
                md5.update(chunk)
                crc = zlib.crc32(chunk, crc)
                size += len(chunk)
                if size <= FUZZY_READ_BYTES:
                    data.extend(chunk)
                elif data is not None:
                    data = None
        return self.precheck(sha.digest(), md5.hexdigest(), f"{crc:08x}", Path(path).name, size,
                             bytes(data) if data is not None else None,
                             self.core.config.FUZZY_DB_TLSH_MAX_BYTES_OFFLINE)


def valid_pe_bytes(data):
    # A header-only magic match is not sufficient to bypass feature extraction.
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if not 64 <= offset <= min(len(data) - 24, 0x10000) or data[offset:offset + 4] != b"PE\0\0":
        return False
    machine, sections, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, offset + 4)
    header = offset + 24
    section_table = header + optional_size
    if not machine or not 1 <= sections <= 96 or optional_size < 2 or section_table + 40 * sections > len(data):
        return False
    magic = struct.unpack_from("<H", data, header)[0]
    minimum = {0x10b: 96, 0x20b: 112}.get(magic)
    if minimum is None or optional_size < minimum:
        return False
    for index in range(sections):
        raw_size, raw_offset = struct.unpack_from("<II", data, section_table + index * 40 + 16)
        if raw_size and (not raw_offset or raw_offset + raw_size > len(data)):
            return False
    return True


def check_white(path):
    with closing(readonly(path)) as conn:
        if conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("allowlist SQLite integrity check failed")
        columns = conn.execute("PRAGMA table_info(allowlist)").fetchall()
        if not any(row[1] == "sha256" and row[2].upper() == "BLOB" and row[5] == 1 for row in columns):
            raise ValueError("invalid allowlist schema")
        if conn.execute("SELECT 1 FROM allowlist WHERE typeof(sha256)!='blob' OR length(sha256)!=32 LIMIT 1").fetchone():
            raise ValueError("invalid allowlist entry")
