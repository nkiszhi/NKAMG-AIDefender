# -*- coding: utf-8 -*-
"""Regression test for build_training_manifest.py.

The tool is the last gate before a training manifest reaches the trainer.  A
row that survives it must be provably usable: the file exists, opens, has the
ledger size, and carries an unambiguous label.  Everything else has to be
dropped *and recorded*, because a dataset that silently shrinks is worse than
one that fails loudly.

Covered:

* a clean row is kept
* missing / unreadable / length-mismatch rows are dropped with the right reason
* ``label = 2`` (cross-class conflict flagged by plan_retrain_split.py) is
  dropped, because the loader only skips ``label < 0``
* the per-split and per-label counts are reported
* every dropped row lands in the exclusion ledger

Run (no pytest needed):
    python tests/test_build_training_manifest.py
"""
import csv
import importlib.util
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

COLUMNS = ["sha256", "label", "split", "filetype", "size", "resolved_path",
           "exists", "readable", "length_match"]


def _load_tool():
    spec = importlib.util.spec_from_file_location(
        "build_training_manifest", os.path.join(ROOT, "train", "build_training_manifest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _row(sha, label, split, exists="1", readable="1", length="1"):
    return {"sha256": sha, "label": label, "split": split, "filetype": "exe32",
            "size": "1024", "resolved_path": "/store/" + sha,
            "exists": exists, "readable": readable, "length_match": length}


def build_manifest(path):
    rows = [
        _row("a" * 64, "0", "train"),
        _row("b" * 64, "1", "train"),
        _row("c" * 64, "0", "test"),
        _row("d" * 64, "1", "test"),
        _row("e" * 64, "1", "val", exists="0"),
        _row("f" * 64, "1", "val", readable="0"),
        _row("0" * 64, "1", "train", length="0"),
        _row("1" * 64, "2", "train"),
    ]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return rows


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def main():
    root = tempfile.mkdtemp(prefix="training-manifest-")
    try:
        resolved = os.path.join(root, "resolved.csv")
        build_manifest(resolved)
        out = os.path.join(root, "training.csv")
        excluded = os.path.join(root, "excluded.csv")
        gate = os.path.join(root, "gate.json")
        tool = _load_tool()
        argv = ["--resolved", resolved, "--out", out,
                "--excluded-out", excluded, "--gate-report", gate]
        tool.main(argv)

        with open(out, "r", encoding="utf-8", newline="") as handle:
            kept = list(csv.DictReader(handle))
        with open(excluded, "r", encoding="utf-8", newline="") as handle:
            dropped = list(csv.DictReader(handle))
        with open(gate, "r", encoding="utf-8") as handle:
            report = json.load(handle)

        check(len(kept) == 4, "four clean rows survive the gate")
        check(len(dropped) == 4, "every dropped row reaches the exclusion ledger")
        check(report["rows_in"] == 8, "all input rows are accounted for")
        check(report["rows_kept"] + report["rows_excluded"] == report["rows_in"],
              "kept + excluded == input")

        reasons = {row["sha256"][0]: row["reason"] for row in dropped}
        check(reasons["e"] == "missing", "a missing file is dropped as missing")
        check(reasons["f"] == "unreadable", "an unreadable file is dropped as unreadable")
        check(reasons["0"] == "length_mismatch", "a short file is dropped as length_mismatch")
        check(reasons["1"] == "label_not_allowed", "a label=2 conflict is dropped")
        check(all(row["label"] in ("0", "1") for row in kept),
              "no ambiguous label survives")
        check(all(row["exists"] == "1" and row["readable"] == "1"
                  and row["length_match"] == "1" for row in kept),
              "every kept row passed all three integrity checks")

        check(report["per_split_kept"]["train"]["rows"] == 2, "train keeps two rows")
        check(report["per_split_kept"]["test"]["rows"] == 2, "test keeps two rows")
        check(report["per_split_kept"]["val"]["rows"] == 0, "val keeps nothing")
        check(report["excluded_by_reason"] == {"label_not_allowed": 1, "unreadable": 1,
                                               "missing": 1, "length_mismatch": 1},
              "the exclusion reasons are counted by category")
        print("\nAll build_training_manifest checks passed.")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_build_training_manifest():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
