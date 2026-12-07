"""Build and validate private production signature generations."""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from engine.production_signatures import EXACT, FUZZY, OWNERS, WHITE, readonly, shard


# SQLite 回收策略：分片以 auto_vacuum=INCREMENTAL 建库（见 build_seed_shard），
# 删除产生的空闲页落在文件尾，PRAGMA incremental_vacuum 可以在不重写整库的前提下
# 把它们还给文件系统。没有这一层时，DELETE 只把页标记为空闲并留在文件里，
# 分片体积只增不减（实测：删除 75% 行后文件字节数不变）。
INCREMENTAL_VACUUM = 2


def auto_vacuum_mode(path):
    """Return the auto_vacuum mode of a SQLite file (0=NONE, 1=FULL, 2=INCREMENTAL)."""
    path = Path(path)
    if not path.is_file():
        return 0
    try:
        with closing(readonly(path)) as conn:
            return int(conn.execute("PRAGMA auto_vacuum").fetchone()[0])
    except (OSError, sqlite3.Error):
        return 0


def reclaim_shard(path, *, check_cancel=None):
    """Drain the freelist of an incremental shard and return bytes freed.

    Legacy shards are left unchanged until they are converted, and a failed
    reclamation must not prevent the signature update from being published.
    """
    path = Path(path)
    try:
        before = path.stat().st_size
        with write_db(path.resolve().as_uri() + "?mode=rw") as conn:
            if conn.execute("PRAGMA auto_vacuum").fetchone()[0] != INCREMENTAL_VACUUM:
                return 0
            # Python's sqlite3 does not drain the result of incremental_vacuum:
            # one execute can remove only one freelist page. Explicitly step
            # one page at a time in one transaction to avoid a commit per page.
            conn.execute("BEGIN IMMEDIATE")
            free_pages, = conn.execute("PRAGMA freelist_count").fetchone()
            for page in range(free_pages):
                if check_cancel is not None and page % 256 == 0:
                    check_cancel()
                conn.execute("PRAGMA incremental_vacuum(1)")
        return max(0, before - path.stat().st_size)
    except (OSError, sqlite3.Error):
        return 0


def convert_to_incremental(path):
    """Rewrite one database so its free pages can be reclaimed later.

    auto_vacuum can only be chosen while a database is empty, so an existing
    seed database has to be converted with a VACUUM. That costs temporary space
    roughly equal to the database size, which is why this runs once, while the
    production volume is being initialized, rather than on every update.
    """
    path = Path(path)
    if not path.is_file():
        return False
    if auto_vacuum_mode(path) == INCREMENTAL_VACUUM:
        return False
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        conn.execute("VACUUM")
    finally:
        conn.close()
    if auto_vacuum_mode(path) != INCREMENTAL_VACUUM:
        raise ValueError("could not enable auto_vacuum=INCREMENTAL on %s" % path)
    return True


def plan_conversion(root, active=()):
    """List the databases under a volume that still need the reclaimable layout.

    Generations that are no longer active are listed first. They are the ones
    that are not being read, so converting them is uncontended; the active
    generation is converted last, once the traffic that holds it has moved on.

    Every generation matters: a new generation copies its shards out of the
    active one, and the copy inherits the reclaimable setting, so a generation
    that is never converted would keep producing generations that cannot shrink.
    """
    root = Path(root)
    versions = root / "versions"
    if not versions.is_dir():
        return []
    active = {value for value in active if value}
    groups = []
    for generation in sorted(versions.iterdir()):
        if not generation.is_dir():
            continue
        files = []
        for family in (EXACT, FUZZY):
            family_dir = generation / family
            if not family_dir.is_dir():
                continue
            files.extend(sorted(family_dir.glob("*.db")))
        owners = generation / OWNERS
        if owners.is_file():
            files.append(owners)
        allowlist = generation / WHITE
        if allowlist.is_file():
            files.append(allowlist)
        if files:
            groups.append((generation.name in active, files))
    # Retired generations first, the active ones last.
    groups.sort(key=lambda item: item[0])
    return [path for _, files in groups for path in files]


def needs_conversion(path):
    """True when a database still uses the default (non-reclaimable) layout."""
    return auto_vacuum_mode(path) != INCREMENTAL_VACUUM


def build_seed_shard(path):
    """Create a shard with auto_vacuum=INCREMENTAL so deletions stay reclaimable.

    auto_vacuum can only be chosen while the database is still empty, so the
    setting has to be applied here rather than at update time. The pragma must
    also be set outside a transaction, otherwise SQLite silently ignores it.
    """
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        if int(conn.execute("PRAGMA auto_vacuum").fetchone()[0]) != INCREMENTAL_VACUUM:
            raise ValueError("auto_vacuum=INCREMENTAL is not available on this SQLite build")
    finally:
        conn.close()


OWNER_SCHEMA = """
CREATE TABLE owners(kind TEXT NOT NULL, key NOT NULL, sha BLOB NOT NULL,
                    size INTEGER, name TEXT NOT NULL, sid INTEGER NOT NULL,
                    PRIMARY KEY(kind,key,sha)) WITHOUT ROWID;
"""
OWNER_INDEXES = """
CREATE INDEX owners_by_sha ON owners(sha);
CREATE INDEX owners_by_shard ON owners(sid,kind,key);
"""


@contextmanager
def write_db(path):
    with closing(sqlite3.connect(path, uri=True)) as conn, conn:
        yield conn


def quick_check(conn):
    # A shard connection can have a multi-GB owners database attached. It is
    # checked separately once per batch, not again for each changed shard.
    if conn.execute("PRAGMA main.quick_check").fetchall() != [("ok",)]:
        raise ValueError("signature SQLite integrity check failed")


def attached(conn, path, name):
    conn.execute(f"ATTACH DATABASE ? AS {name}", (path.resolve().as_uri() + "?mode=ro",))


def exact_has_size(conn):
    cols = {row[1]: row for row in conn.execute("PRAGMA table_info(sigs)")}
    sha = cols.get("sha256")
    if sha is None or sha[2].upper() != "BLOB" or sha[5] != 1:
        raise ValueError("invalid exact blacklist schema")
    return "size" in cols


def copy_db(source, dest):
    # Do not stage live journal files. Only the offline seed/owned generations
    # can be used here; SQLite backup safely snapshots a journaled seed too.
    if any(source.with_name(source.name + suffix).exists() for suffix in ("-wal", "-journal")):
        with closing(readonly(source)) as src, write_db(dest) as dst:
            src.backup(dst)
    else:
        shutil.copyfile(source, dest)


def sync_dir(path):
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def seal(path, *, check_cancel=None):
    if check_cancel is not None:
        check_cancel()
    if path.is_dir():
        for member in path.iterdir():
            seal(member, check_cancel=check_cancel)
        sync_dir(path)
    else:
        with path.open("r+b") as handle:
            os.fsync(handle.fileno())


def normalized_refs(scanner, row, *, strict=False):
    # Same normalization and routing as the original CSV seed importer.
    pending = {}
    scanner.FuzzySignatureDB.stage_csv_row(object.__new__(scanner.FuzzySignatureDB), row, pending)
    if strict:
        by_kind = {kind: value[0][0] for (kind, _), value in pending.items()}
        for kind, pattern in {
            "ssdeep": r"[0-9]+-[A-Za-z0-9+/]{0,64}-[A-Za-z0-9+/]{0,64}",
            "tlsh": r"t1[0-9a-f]{70}",
            "authentihash": r"[0-9a-f]{64}",
            "imphash": r"[0-9a-f]{32}",
            "rich_header_hash": r"[0-9a-f]{32}",
        }.items():
            if not row.get(kind):
                continue
            key = by_kind.get(kind)
            text = key.hex() if isinstance(key, bytes) else key
            if text is None or re.fullmatch(pattern, text) is None:
                raise ValueError(f"bad {kind} value")
    for (kind, sid), values in pending.items():
        for key, size, name, sha in values:
            yield kind, key, sha, size, name, sid


def copy_seed_black(source, dest, csv_path, scanner):
    if not (source / "MD5_DISABLED").is_file():
        raise ValueError("blacklist seed must explicitly disable MD5")
    dest.mkdir()
    (dest / "MD5_DISABLED").touch()
    for family in (EXACT, FUZZY):
        (dest / family).mkdir()
        for sid in range(256):
            # Copy the seed shard as-is. Converting it to the reclaimable layout
            # needs a VACUUM, which rewrites the whole file; doing that for all
            # 512 shards here would make initialization slow and would need room
            # for the largest shard. The background compactor converts them
            # afterwards, one at a time, while the volume already serves.
            copy_db(shard(source, family, sid), shard(dest, family, sid))
    # A representative SHA alone cannot recover shared fuzzy ownership. Load
    # the original seed CSV and verify its exact keys, fuzzy keys and stored
    # representatives against the seed shards before activation.
    owner_path = dest / OWNERS
    exact_path = dest.parent / "seed-sha.sqlite3"
    # auto_vacuum must be chosen before the first table is created.
    build_seed_shard(owner_path)
    with write_db(owner_path) as owners, write_db(exact_path) as exact:
        owners.executescript(OWNER_SCHEMA)
        exact.execute("CREATE TABLE hashes(sid INTEGER, sha BLOB, PRIMARY KEY(sid,sha)) WITHOUT ROWID")
        refs, hashes = [], []
        for row in scanner.iter_csv_signatures(csv_path, malicious_only=False):
            sha = bytes.fromhex(row["sha256"])
            hashes.append((sha[0], sha))
            refs.extend(normalized_refs(scanner, row))
            if len(hashes) >= 10_000:
                owners.executemany("INSERT OR IGNORE INTO owners VALUES(?,?,?,?,?,?)", refs)
                exact.executemany("INSERT OR IGNORE INTO hashes VALUES(?,?)", hashes)
                refs.clear()
                hashes.clear()
        owners.executemany("INSERT OR IGNORE INTO owners VALUES(?,?,?,?,?,?)", refs)
        exact.executemany("INSERT OR IGNORE INTO hashes VALUES(?,?)", hashes)
        owners.executescript(OWNER_INDEXES)
        quick_check(owners)
    for sid in range(256):
        with closing(readonly(shard(dest, EXACT, sid))) as conn:
            exact_has_size(conn)
            quick_check(conn)
            attached(conn, exact_path, "source")
            same_count = conn.execute("SELECT (SELECT count(*) FROM sigs) = "
                                      "(SELECT count(*) FROM source.hashes WHERE sid=?)", (sid,)).fetchone()[0]
            if not same_count or conn.execute("SELECT 1 FROM source.hashes h WHERE sid=? AND NOT EXISTS "
                                               "(SELECT 1 FROM sigs WHERE sha256=h.sha) LIMIT 1", (sid,)).fetchone():
                raise ValueError("original CSV does not match seed SHA-256 shards")
        with closing(readonly(shard(dest, FUZZY, sid))) as conn:
            quick_check(conn)
            attached(conn, owner_path, "refs")
            for kind, spec in scanner.FUZZY_TABLE_SPECS.items():
                table, col = spec["table"], spec["col"]
                unowned = conn.execute(f"""SELECT 1 FROM {table} f WHERE NOT EXISTS
                    (SELECT 1 FROM refs.owners o WHERE kind=? AND o.key=f.{col} AND o.sha=f.sha256
                     AND o.size IS f.size AND o.name IS f.name) LIMIT 1""", (kind,)).fetchone()
                absent = conn.execute(f"""SELECT 1 FROM refs.owners o WHERE sid=? AND kind=? AND NOT EXISTS
                    (SELECT 1 FROM {table} f WHERE f.{col}=o.key) LIMIT 1""", (sid, kind)).fetchone()
                if unowned or absent:
                    raise ValueError("original CSV does not match seed fuzzy shards/representatives")
    exact_path.unlink()


def clone_black(source, dest, write_owners):
    # All source files are sealed. Copy each touched shard before editing, and
    # hardlink untouched files into the next generation without copying bytes.
    dest.mkdir()
    (dest / "MD5_DISABLED").touch()
    for family in (EXACT, FUZZY):
        (dest / family).mkdir()
    if write_owners:
        copy_db(source / OWNERS, dest / OWNERS)
    else:
        link_db(source / OWNERS, dest / OWNERS)


def link_db(source, dest):
    try:
        os.link(source, dest)
    except OSError:
        copy_db(source, dest)


def link_untouched(source, dest, changed, *, check_cancel=None):
    for family in (EXACT, FUZZY):
        for sid in range(256):
            if check_cancel is not None:
                check_cancel()
            src, dst = shard(source, family, sid), shard(dest, family, sid)
            if (family, sid) not in changed:
                link_db(src, dst)


def apply_black(source, dest, batch, scanner, *, check_cancel=None):
    with closing(readonly(batch)) as ops:
        if not ops.execute("""SELECT 1 FROM ops WHERE lane IN ('black_add','black_delete') LIMIT 1""").fetchone():
            return {}
    with closing(readonly(batch)) as ops:
        attached(ops, source / OWNERS, "refs")
        has_fuzzy_deletes = ops.execute("""SELECT 1 FROM ops d CROSS JOIN refs.owners o ON o.sha=d.sha
            WHERE d.lane='black_delete' LIMIT 1""").fetchone()
        has_fuzzy_adds = ops.execute("""SELECT 1 FROM new_owners n WHERE NOT EXISTS
            (SELECT 1 FROM refs.owners o WHERE o.kind=n.kind AND o.key=n.key AND o.sha=n.sha) LIMIT 1""").fetchone()
    write_owners = bool(has_fuzzy_deletes or has_fuzzy_adds)
    if check_cancel is not None:
        check_cancel()
    clone_black(source, dest, write_owners)
    if check_cancel is not None:
        check_cancel()
    counts = dict(exact_added=0, exact_deleted=0, owners_added=0, owners_deleted=0,
                  fuzzy_added=0, fuzzy_deleted=0, fuzzy_reassigned=0)
    # Track affected keys on disk, routed by fuzzy shard. Delete by the SHA
    # index regardless of whether the exact record exists.
    with write_db(batch) as ops:
        ops.execute("CREATE TABLE affected(sid INTEGER, kind TEXT, key, PRIMARY KEY(sid,kind,key)) WITHOUT ROWID")
        if write_owners:
            ops.execute("ATTACH DATABASE ? AS refs", (str(dest / OWNERS),))
            ops.execute("""INSERT OR IGNORE INTO affected
            SELECT o.sid,o.kind,o.key FROM ops d CROSS JOIN refs.owners o ON o.sha=d.sha
            WHERE d.lane='black_delete'""")
            counts["owners_deleted"] = ops.execute("""DELETE FROM refs.owners WHERE sha IN
            (SELECT sha FROM ops WHERE lane='black_delete')""").rowcount
            ops.execute("""INSERT OR IGNORE INTO affected SELECT n.sid,n.kind,n.key FROM new_owners n
            WHERE NOT EXISTS (SELECT 1 FROM refs.owners o WHERE o.kind=n.kind AND o.key=n.key AND o.sha=n.sha)""")
            counts["owners_added"] = ops.execute("INSERT OR IGNORE INTO refs.owners SELECT * FROM new_owners").rowcount
        exact_sids = [row[0] for row in ops.execute("SELECT DISTINCT sid FROM ops WHERE lane IN ('black_add','black_delete')")]
        fuzzy_sids = [row[0] for row in ops.execute("SELECT DISTINCT sid FROM affected")]
        if write_owners:
            if ops.execute("PRAGMA refs.quick_check").fetchall() != [("ok",)]:
                raise ValueError("fuzzy ownership integrity check failed")
    changed = set()
    for sid in exact_sids:
        if check_cancel is not None:
            check_cancel()
        original, staged = shard(source, EXACT, sid), shard(dest, EXACT, sid)
        copy_db(original, staged)
        with write_db(staged) as conn:
            attached(conn, batch, "delta")
            has_size = exact_has_size(conn)
            deleted = conn.execute("DELETE FROM sigs WHERE sha256 IN "
                                   "(SELECT sha FROM delta.ops WHERE lane='black_delete' AND sid=?)", (sid,)).rowcount
            cols, vals = ("sha256,size", "sha,size") if has_size else ("sha256", "sha")
            added = conn.execute(f"INSERT OR IGNORE INTO sigs({cols}) SELECT {vals} FROM delta.ops "
                                 "WHERE lane='black_add' AND sid=?", (sid,)).rowcount
            if deleted or added:
                quick_check(conn)
        counts["exact_added"] += added
        counts["exact_deleted"] += deleted
        if deleted or added:
            changed.add((EXACT, sid))
        else:
            staged.unlink()
    for sid in fuzzy_sids:
        if check_cancel is not None:
            check_cancel()
        original, staged = shard(source, FUZZY, sid), shard(dest, FUZZY, sid)
        copy_db(original, staged)
        total = 0
        with write_db(staged) as conn:
            attached(conn, batch, "delta")
            attached(conn, dest / OWNERS, "refs")
            for kind, spec in scanner.FUZZY_TABLE_SPECS.items():
                table, col = spec["table"], spec["col"]
                keys = "SELECT key FROM delta.affected WHERE sid=? AND kind=?"
                deleted = conn.execute(f"""DELETE FROM {table} WHERE {col} IN ({keys}) AND NOT EXISTS
                    (SELECT 1 FROM refs.owners o WHERE o.kind=? AND o.key={table}.{col})""",
                                       (sid, kind, kind)).rowcount
                new_rep = f"""SELECT a.key,o.size,o.name,o.sha FROM ({keys}) a
                    JOIN refs.owners o ON o.kind=? AND o.key=a.key AND o.sha=(
                      SELECT min(r.sha) FROM refs.owners r WHERE r.kind=o.kind AND r.key=a.key)
                    WHERE NOT EXISTS (SELECT 1 FROM {table} f JOIN refs.owners r
                        ON r.kind=? AND r.key=f.{col} AND r.sha=f.sha256 WHERE f.{col}=a.key)"""
                added = conn.execute(f"INSERT OR IGNORE INTO {table}({spec['cols']}) {new_rep}",
                                     (sid, kind, kind, kind)).rowcount
                # A physical row whose representative is still an owner is
                # deliberately left as-is (including its old name and size).
                reassigned = conn.execute(f"""INSERT INTO {table}({spec['cols']}) {new_rep}
                    ON CONFLICT({col}) DO UPDATE SET size=excluded.size,name=excluded.name,sha256=excluded.sha256""",
                                          (sid, kind, kind, kind)).rowcount
                counts["fuzzy_added"] += added
                counts["fuzzy_deleted"] += deleted
                counts["fuzzy_reassigned"] += reassigned
                total += deleted + added + reassigned
            if total:
                quick_check(conn)
        if total:
            changed.add((FUZZY, sid))
        else:
            staged.unlink()
    if any(counts.values()):
        link_untouched(source, dest, changed, check_cancel=check_cancel)
        # Reclaim the pages freed by this batch. Only the shards this batch
        # actually rewrote can have grown, so untouched shards (hardlinked from
        # the previous generation) are left alone. This keeps the volume from
        # growing without ever needing an out-of-band VACUUM pass.
        for family, sid in sorted(changed):
            reclaim_shard(shard(dest, family, sid), check_cancel=check_cancel)
        # The owners database is rewritten whenever fuzzy ownership changes, so
        # it needs the same treatment as the shards.
        if write_owners:
            reclaim_shard(dest / OWNERS, check_cancel=check_cancel)
    return counts


def probe_black(path, scanner, *, check_cancel=None):
    if not (path / "MD5_DISABLED").is_file():
        raise ValueError("production blacklist MD5 marker missing")
    with closing(readonly(path / OWNERS)) as conn:
        conn.execute("SELECT kind,key,sha,size,name,sid FROM owners LIMIT 0")
    for sid in range(256):
        if check_cancel is not None:
            check_cancel()
        with closing(readonly(shard(path, EXACT, sid))) as conn:
            exact_has_size(conn)
        with closing(readonly(shard(path, FUZZY, sid))) as conn:
            for spec in scanner.FUZZY_TABLE_SPECS.values():
                conn.execute(f"SELECT {spec['cols']} FROM {spec['table']} LIMIT 0")
