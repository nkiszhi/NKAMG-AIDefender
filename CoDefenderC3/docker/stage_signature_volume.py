#!/usr/bin/env python3
"""Validate and package the project’s offline signatures/ volume in the CPU Docker image."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from engine.production_signatures import EXACT, FUZZY, OWNERS, WHITE, check_white, shard
from engine.signature_storage import probe_black, quick_check
from engine.signature_update import CATALOG, GENERATION


def entry_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0)
                                      & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"links and reparse points are not allowed in the snapshot: {path}")
    return info


def require_layout(root):
    if not ((root / CATALOG).is_file() and (root / "versions").is_dir() and (root / "jobs").is_dir()):
        raise ValueError(f"expected an initialized signature volume (catalog.sqlite3, versions/, jobs/): {root}")


@contextmanager
def offline_lock(root):
    """Guard against a running local service without creating files in the source."""
    lock = root / ".writer.lock"
    try:
        if not stat.S_ISREG(entry_stat(lock).st_mode):
            raise ValueError(f"expected a regular writer lock file: {lock}")
        handle = lock.open("rb")
    except FileNotFoundError:
        # Some exported offline snapshots omit the ephemeral lock file.
        yield
        return
    with handle:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBRLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError(f"cannot lock signature snapshot; stop its writer first: {root}") from exc
        yield


def check_snapshot_files(directory):
    for entry in directory.iterdir():
        info = entry_stat(entry)
        if stat.S_ISDIR(info.st_mode):
            check_snapshot_files(entry)
        elif stat.S_ISREG(info.st_mode):
            if info.st_size and entry.name.endswith(("-wal", "-journal")):
                raise ValueError(f"nonempty SQLite sidecar; provide a checkpointed offline snapshot: {entry}")
        else:
            raise ValueError(f"expected a regular file or directory: {entry}")


def validate_volume(root, scanner=None):
    """Check catalog references and layout, and optionally probe DB schemas."""
    catalog = (root / CATALOG).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(catalog, uri=True)) as conn:
        quick_check(conn)
        row = conn.execute("SELECT black,white,previous_black,previous_white FROM active WHERE id=1").fetchone()
        if row is None:
            raise ValueError("signature catalog has no active versions")
        conn.execute("SELECT job_id,digest,status,result FROM jobs LIMIT 0")
        if conn.execute("SELECT 1 FROM jobs WHERE status IN ('queued','running','cancelling') LIMIT 1").fetchone():
            raise ValueError("snapshot contains pending signature jobs; let them finish before stopping the writer")
    for index, (kind, generation) in enumerate(zip("bwbw", row)):
        if generation is None and index >= 2:
            continue
        if not isinstance(generation, str) or not GENERATION.fullmatch(generation) or generation[0] != kind:
            raise ValueError(f"invalid signature version in catalog: {generation!r}")
        if index >= 2 and generation == row[index - 2]:
            continue
        version = root / "versions" / generation
        if kind == "b":
            for required in (version / "MD5_DISABLED", version / OWNERS,
                             *(shard(version, family, sid) for family in (EXACT, FUZZY) for sid in range(256))):
                if not required.is_file():
                    raise ValueError(f"missing required blacklist file: {required}")
            if scanner is not None:
                probe_black(version, scanner)
        else:
            if not (version / WHITE).is_file():
                raise ValueError(f"missing required allowlist file: {version / WHITE}")
            if scanner is not None:
                check_white(version / WHITE)
    return row[:2]


def check_volume(path, scanner=None):
    if not stat.S_ISDIR(entry_stat(path).st_mode):
        raise ValueError(f"not a signature volume directory: {path}")
    root = path.resolve()
    require_layout(root)
    check_snapshot_files(root)
    return validate_volume(root, scanner)


def build(tag, docker_options):
    source = ROOT / "signatures"
    if not stat.S_ISDIR(entry_stat(source).st_mode):
        raise ValueError(f"not a project signature volume directory: {source}")
    dockerfile = "Dockerfile.smda.cpu-serve"
    print("[1/3] Check initialized project signatures/ volume", flush=True)
    # Hold the volume lock (if present) until Docker has finished reading it.
    with offline_lock(source):
        black, white = check_volume(source)
        print(f"[signature volume] active blacklist={black}, allowlist={white}", flush=True)
        print("[2/3] Check CPU Docker build context", flush=True)
        subprocess.run([sys.executable, "docker/check_context.py", "--dockerfile", dockerfile,
                        "--context", "."], cwd=ROOT, check=True)
        print(f"[3/3] Build {tag}", flush=True)
        subprocess.run(["docker", "build", *docker_options, "-f", dockerfile, "-t", tag, "."],
                       cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check_parser = commands.add_parser("check", help="inspect the copied volume inside the image")
    check_parser.add_argument("volume", type=Path)
    build_parser = commands.add_parser("build", help="check and package the project signatures/ volume")
    build_parser.add_argument("tag")
    build_parser.add_argument("docker_options", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if args.command == "check":
            sys.path.insert(0, str(ROOT / "scaner"))
            import scanner

            black, white = check_volume(args.volume, scanner)
            print(f"[signature volume] verified active blacklist={black}, allowlist={white} and retained versions")
        else:
            build(args.tag, args.docker_options)
    except subprocess.CalledProcessError as exc:
        return exc.returncode
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"[signature volume] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
