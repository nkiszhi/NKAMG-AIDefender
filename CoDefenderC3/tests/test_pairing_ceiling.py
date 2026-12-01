# -*- coding: utf-8 -*-
"""Regression test for plan_pairing_ceiling.py.

The tool computes the hard upper bound of a 1:1 benign/malicious pairing.
A wrong bound is worse than no bound: the plan would promise a split size the
data cannot support.  The synthetic ledgers below pin down the arithmetic and
the exclusion rules.

Covered:

* the per-cell ceiling really is min(malicious, benign) **inside every**
  ``filetype x size_bucket`` cell, not per filetype
* benign rows whose sha256 also appears in a malicious ledger are dropped
  (cross-class contamination), and the count is reported
* non-x86 rows are excluded
* rows above ``--max-bytes`` are excluded
* a sha256 missing from the availability listing is excluded from the
  malicious supply but still counted as a ledger row
* the target gap is reported instead of silently truncating

Run (no pytest needed):
    python tests/test_pairing_ceiling.py
"""
import csv
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _load_tool():
    spec = importlib.util.spec_from_file_location(
        "plan_pairing_ceiling", os.path.join(ROOT, "train", "plan_pairing_ceiling.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha(tag):
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _write_malicious(path, rows):
    header = ["name", "length", "sha256", "source", "date", "filetype"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=header)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _write_legacy_benign(path, rows):
    header = ["sha256", "length", "filetype", "ssdeep"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=header)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _write_be_benign(path, rows):
    header = ["SHA256", "Size in bytes", "File extension", "Arch", "Packed", "Year"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=header)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def build_store(root):
    """Ledgers designed so the per-cell ceiling differs from the per-filetype one."""
    manifest_dir = os.path.join(root, "retrain")
    listing_dir = os.path.join(root, "listings")
    os.makedirs(manifest_dir)
    os.makedirs(listing_dir)

    # Malicious side, 2026-01: three exe32 in one 0-64KB cell, two dll32.
    mal = []
    for index in range(3):
        mal.append({"name": "m%d" % index, "length": 1024 * (index + 1),
                    "sha256": _sha("mal-exe32-%d" % index), "source": "InTheWild",
                    "date": "2026-01-05", "filetype": "exe32"})
    for index in range(2):
        mal.append({"name": "d%d" % index, "length": 1024 * (index + 1),
                    "sha256": _sha("mal-dll32-%d" % index), "source": "InTheWild",
                    "date": "2026-01-06", "filetype": "dll32"})
    # One OOD row, one oversized row, one row absent from the store.
    mal.append({"name": "ood", "length": 2048, "sha256": _sha("mal-ood"),
                "source": "Sophos-ReversingLabs", "date": "2026-01-07", "filetype": "exe32"})
    mal.append({"name": "big", "length": 200 * 1024 * 1024, "sha256": _sha("mal-big"),
                "source": "InTheWild", "date": "2026-01-08", "filetype": "exe32"})
    mal.append({"name": "gone", "length": 3072, "sha256": _sha("mal-gone"),
                "source": "InTheWild", "date": "2026-01-09", "filetype": "exe32"})
    _write_malicious(os.path.join(manifest_dir, "malicious_pe_2026_01.csv"), mal)

    # Availability listing: everything except the "gone" row.
    present = [_sha("mal-exe32-%d" % i) for i in range(3)]
    present += [_sha("mal-dll32-%d" % i) for i in range(2)]
    present += [_sha("mal-ood"), _sha("mal-big")]
    with open(os.path.join(listing_dir, "malware_2026_01.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(present) + "\n")

    # Benign side: two exe32 in the same filetype but a *different* size bucket
    # (1-4MB), so per-filetype pairing would allow 2 while per-cell allows 0.
    benign = [
        {"sha256": _sha("ben-exe32-large-0"), "length": 2 * 1024 * 1024, "filetype": "exe32"},
        {"sha256": _sha("ben-exe32-large-1"), "length": 3 * 1024 * 1024, "filetype": "exe32"},
        # Cross-class contamination: same sha256 as a malicious row.
        {"sha256": _sha("mal-exe32-0"), "length": 1024, "filetype": "exe32"},
    ]
    _write_legacy_benign(os.path.join(manifest_dir, "benign.csv"), benign)

    # BE schema rows: one dll32 small, one ARM64 (must be dropped).
    be = [
        {"SHA256": _sha("be-dll32-small"), "Size in bytes": 4096,
         "File extension": "DLL", "Arch": "I386", "Packed": 0, "Year": 2015},
        {"SHA256": _sha("be-arm"), "Size in bytes": 4096,
         "File extension": "DLL", "Arch": "ARM64", "Packed": 0, "Year": 2015},
    ]
    be_path = os.path.join(root, "benign_be.csv")
    _write_be_benign(be_path, be)
    return manifest_dir, listing_dir, be_path


def run_tool(manifest_dir, listing_dir, be_path, target=100):
    tool = _load_tool()
    out = os.path.join(os.path.dirname(manifest_dir), "ceiling.json")
    argv = ["plan_pairing_ceiling",
            "--manifest-dir", manifest_dir,
            "--available-dir", listing_dir,
            "--benign-extra", be_path,
            "--target-pairs", str(target),
            "--out", out]
    saved = sys.argv
    sys.argv = argv
    try:
        tool.main()
    finally:
        sys.argv = saved
    with open(out, "r", encoding="utf-8") as handle:
        return json.load(handle)


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def main():
    root = tempfile.mkdtemp(prefix="pairing-ceiling-")
    try:
        manifest_dir, listing_dir, be_path = build_store(root)
        report = run_tool(manifest_dir, listing_dir, be_path)

        check(report["schema"] == "retrain-pairing-ceiling-v1", "schema is versioned")
        mal = report["malicious"]
        ben = report["benign"]

        # exe32: 3 malicious in the 0-64KB cell, 2 benign in the 1-4MB cell.
        # The per-cell ceiling must be 0 even though per-filetype would allow 2.
        exe32 = report["ceiling"]["by_filetype"]["exe32"]
        check(exe32["malicious_supply"] == 3, "malicious exe32 supply counts only on-disk rows")
        check(exe32["benign_supply"] == 2, "benign exe32 supply excludes the contaminated row")
        check(exe32["cell_ceiling"] == 0, "per-cell ceiling does not pair across size buckets")
        check(exe32["binding_side"] == "benign", "exe32 is bound by the benign side")

        # dll32: 2 malicious small rows vs 1 benign small row -> ceiling 1.
        dll32 = report["ceiling"]["by_filetype"]["dll32"]
        check(dll32["malicious_supply"] == 2, "malicious dll32 supply")
        check(dll32["benign_supply"] == 1, "benign dll32 supply drops the ARM64 row")
        check(dll32["cell_ceiling"] == 1, "dll32 per-cell ceiling is the smaller side")

        check(report["ceiling"]["per_cell"] == 1, "per-cell ceiling totals the cells")
        check(report["ceiling"]["per_filetype"] == 3,
              "per-filetype ceiling is looser than the per-cell ceiling")

        check(ben["excluded"].get("cross_class_contamination") == 1,
              "cross-class contamination is dropped and counted")
        check(ben["excluded"].get("non_x86_arch") == 1, "non-x86 rows are excluded")
        check(mal["excluded"].get("ood_source") == 1, "OOD source rows are excluded")
        check(mal["excluded"].get("too_big") == 1, "oversized rows are excluded")
        check(mal["excluded"].get("not_in_store") == 1, "rows missing from the store are excluded")
        check(mal["ledger_rows"] == 8, "every ledger row is still counted in ledger_rows")

        check(report["target"]["reachable"] is False, "an unreachable target is reported")
        check(report["target"]["shortfall"] == 99, "the shortfall is reported, not truncated")
        print("\nAll plan_pairing_ceiling checks passed.")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_plan_pairing_ceiling():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
