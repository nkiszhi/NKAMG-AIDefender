"""One-time, offline production volume initialization; never changes seed data."""
import argparse
import sys
from pathlib import Path

from engine.signature_update import initialize_volume


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--volume", type=Path, required=True)
    parser.add_argument("--blacklist", type=Path, required=True, help="resolved active MD5-disabled release directory")
    parser.add_argument("--allowlist", type=Path, required=True, help="seed sha256_allowlist.sqlite3")
    parser.add_argument("--ownership-csv", type=Path, required=True, help="complete original blacklist CSV used to build the release")
    args = parser.parse_args()
    # The scanner is also shipped as a standalone script using top-level local imports.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scaner"))
    import scanner

    initialize_volume(args.volume, args.blacklist, args.allowlist, args.ownership_csv, scanner)
    print(f"Production signature volume initialized: {args.volume.resolve()}")


if __name__ == "__main__":
    main()
