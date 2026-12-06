"""Validation and disk-backed parsing for the production daily ZIP format.

A bundle carries no manifest. The operation is decided by the directory each
CSV sits in, so the package can be produced without any sidecar metadata.
"""
import csv
import io
import re
import stat
import struct
from contextlib import contextmanager
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from engine.signature_storage import normalized_refs, write_db


MIB = 1024 * 1024
MAX_ZIP = 128 * MIB
MAX_EXPANDED = 512 * MIB
MAX_CSV = 256 * MIB
MAX_CSV_FILES = 64
MAX_ROWS = 1_000_000
LANES = {"blacklist/add": "black_add", "blacklist/delete": "black_delete",
         "allowlist/add": "white_add", "allowlist/delete": "white_delete"}
SHA = re.compile(r"[0-9a-fA-F]{64}")


class BundleError(ValueError):
    pass


class BundleTooLarge(BundleError):
    pass


@contextmanager
def open_bundle(path):
    # Check the central directory before ZipFile allocates one object per member.
    # The permitted bundle sizes do not require a multi-disk / ZIP64 directory.
    eocd = struct.Struct("<4s4H2IH")
    with path.open("rb") as handle:
        size = handle.seek(0, 2)
        handle.seek(max(0, size - (65535 + eocd.size)))
        tail = handle.read()
        index = tail.rfind(b"PK\x05\x06")
        if index < 0 or len(tail) - index < eocd.size:
            raise BundleError("invalid ZIP end record")
        _, disk, start_disk, disk_count, count, central_size, central_offset, comment = eocd.unpack_from(tail, index)
        if disk or start_disk or count != disk_count or count == 65535 or comment != len(tail) - index - eocd.size:
            raise BundleError("unsupported ZIP layout")
        if count > MAX_CSV_FILES + 7 or central_size > MIB:
            raise BundleTooLarge("ZIP central directory limit exceeded")
        if central_offset + central_size != size - len(tail) + index:
            raise BundleError("invalid ZIP central directory")
        handle.seek(0)
        with ZipFile(handle) as archive:
            yield archive


def inspect_bundle(archive):
    """Validate the archive layout and return its CSV members.

    Only the four operation directories are accepted. Missing or empty
    directories contribute no changes, so a package without any CSV is valid.
    """
    seen, entries = set(), []
    total = 0
    directories = {"blacklist/", "allowlist/", *(name + "/" for name in LANES)}
    for info in archive.infolist():
        name = info.orig_filename
        if (len(name) > 512 or any(ord(c) < 32 or c in '\\:' for c in name)
                or name.casefold() in seen or stat.S_ISLNK(info.external_attr >> 16)
                or info.flag_bits & 1 or info.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
            raise BundleError("invalid or duplicate ZIP member, compression or encryption")
        seen.add(name.casefold())
        total += info.file_size
        if total > MAX_EXPANDED:
            raise BundleTooLarge("expanded ZIP limit exceeded")
        if name in directories and info.is_dir() and info.file_size == 0:
            continue
        directory, _, filename = name.rpartition("/")
        if directory not in LANES or not filename.lower().endswith(".csv") or len(filename) <= 4:
            raise BundleError("unknown ZIP member; expected a flat CSV under an operation directory")
        if info.file_size > MAX_CSV or len(entries) >= MAX_CSV_FILES:
            raise BundleTooLarge("CSV size or file count limit exceeded")
        entries.append((LANES[directory], info))
    return sorted(entries, key=lambda item: (not item[0].endswith("delete"), item[1].filename))


def prepare_operations(archive, entries, dest, scanner, *, check_cancel=None):
    rows = 0
    with write_db(dest) as conn:
        conn.executescript("""
            CREATE TABLE ops(lane TEXT, sid INTEGER, sha BLOB, size INTEGER,
                             PRIMARY KEY(lane,sid,sha)) WITHOUT ROWID;
            CREATE TABLE new_owners(kind TEXT, key, sha BLOB, size INTEGER, name TEXT, sid INTEGER,
                                    PRIMARY KEY(kind,key,sha)) WITHOUT ROWID;
        """)
        for lane, info in entries:
            if check_cancel is not None:
                check_cancel()
            with archive.open(info) as member, io.TextIOWrapper(member, encoding="utf-8-sig", newline="") as text:
                reader = csv.reader(text, strict=True)
                header = [cell.strip().lower() for cell in next(reader, [])]
                if "sha256" not in header or len(set(header)) != len(header) or "" in header:
                    raise BundleError("CSV must have an unambiguous sha256 header")
                for index, values in enumerate(reader):
                    if check_cancel is not None and index % 1024 == 0:
                        check_cancel()
                    if not values:
                        continue
                    rows += 1
                    if rows > MAX_ROWS:
                        raise BundleTooLarge("batch CSV row limit exceeded")
                    if len(values) != len(header):
                        raise BundleError("CSV row does not match its header")
                    row = dict(zip(header, (value.strip() for value in values)))
                    if SHA.fullmatch(row["sha256"]) is None:
                        raise BundleError("invalid SHA-256 in batch CSV")
                    row["sha256"] = row["sha256"].lower()
                    sha = bytes.fromhex(row["sha256"])
                    if lane.endswith("add") and conn.execute(
                        "SELECT 1 FROM ops WHERE lane=? AND sid=? AND sha=?",
                        (lane.replace("add", "delete"), sha[0], sha),
                    ).fetchone():
                        continue  # Delete wins, including the entire incoming fuzzy row.
                    size = None
                    if lane == "black_add":
                        raw = row.get("length", "")
                        if raw not in ("", "0", "*"):
                            if not re.fullmatch(r"[0-9]{1,19}", raw) or int(raw) > 2**63 - 1:
                                raise BundleError("invalid blacklist length")
                            size = int(raw) or None
                        row["size"] = size
                        try:
                            refs = list(normalized_refs(scanner, row, strict=True))
                        except ValueError as exc:
                            raise BundleError(str(exc)) from exc
                        conn.executemany("INSERT OR IGNORE INTO new_owners VALUES(?,?,?,?,?,?)", refs)
                    conn.execute("INSERT OR IGNORE INTO ops VALUES(?,?,?,?)", (lane, sha[0], sha, size))
    return rows
