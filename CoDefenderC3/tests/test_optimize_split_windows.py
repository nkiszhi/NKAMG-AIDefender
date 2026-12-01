# -*- coding: utf-8 -*-
"""Regression test for optimize_split_windows.py.

The tool exists because the 2026-11-17 plan left ~10k pairs on the table: its
benign validation year held 3,028 samples while the matching malicious months
offered 209,893.  The search therefore has to be trustworthy about *where* the
pairing ceiling sits.

Covered:

* the per-cell pairing rule is min(malicious, benign) inside every
  ``filetype x size_bucket`` cell
* the month window and the benign year cut are searched independently
* a layout that aligns a scarce side with a scarce side wins over one that
  strands samples in the opposite split
* rows without a production year always land in train, as in the sampler

Run (no pytest needed):
    python tests/test_optimize_split_windows.py
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _load_tool():
    spec = importlib.util.spec_from_file_location(
        "optimize_split_windows", os.path.join(ROOT, "train", "optimize_split_windows.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def main():
    tool = _load_tool()

    # Same filetype, two size buckets: the malware side is only usable in the
    # small bucket, so the pairs cannot exceed what the small bucket holds.
    mal = {"2026-01": {("exe32", "0-64KB"): 10, ("exe32", "1024-4096KB"): 2},
           "2026-02": {("exe32", "0-64KB"): 5}}
    ben = {"2019": {("exe32", "0-64KB"): 4, ("exe32", "1024-4096KB"): 50},
           "2020": {("exe32", "0-64KB"): 30},
           "": {("exe32", "0-64KB"): 6}}

    total, detail = tool.evaluate(
        mal, ben,
        tool.month_plan(["2026-01", "2026-02"], "2026-01", "2026-02"),
        tool.year_plan(["", "2019", "2020"], "2019", "2020"))
    # train: months 01 -> malicious 10 small + 2 big; benign from 2019
    # (4 small + 50 big) and NA (6 small) -> 10 small + 2 big pairs.
    # val: month 02 -> malicious 5 small; benign 2020 -> 30 small -> 5 pairs.
    # test: nothing.
    check(detail["train"]["pairs"] == 12, "train pairs are the per-cell minimum")
    check(detail["val"]["pairs"] == 5, "val pairs are limited by the malicious side")
    check(detail["test"]["pairs"] == 0, "an empty window contributes nothing")
    check(total == 17, "the total is the sum over splits")
    check(detail["train"]["benign_idle"] == 48,
          "the surplus benign samples in train are reported as idle")
    check(detail["train"]["binding"] == "malicious",
          "the binding side is reported")

    # The yearless rows must stay in train: they have no time axis, so they
    # cannot be placed in a later split without breaking the extrapolation.
    year_map = tool.year_plan(["", "2019", "2020"], "2019", "2020")
    check(year_map[""] == "train", "rows without a production year go to train")
    check(year_map["2019"] == "train", "years <= train_max_year go to train")
    check(year_map["2020"] == "val", "the validation year is its own split")

    # A layout that strands the scarce malware months next to a scarce benign
    # year must lose against one that lines them up.
    mal2 = {"2026-01": {("dll32", "0-64KB"): 100},
            "2026-09": {("dll32", "0-64KB"): 1000}}
    ben2 = {"2019": {("dll32", "0-64KB"): 90}, "2020": {("dll32", "0-64KB"): 900}}
    aligned, _ = tool.evaluate(
        mal2, ben2,
        tool.month_plan(["2026-01", "2026-09"], "2026-01", "2026-09"),
        tool.year_plan(["2019", "2020"], "2019", "2020"))
    stranded, _ = tool.evaluate(
        mal2, ben2,
        tool.month_plan(["2026-01", "2026-09"], "2026-09", "2026-09"),
        tool.year_plan(["2019", "2020"], "2019", "2020"))
    check(aligned == 990, "aligning the scarce sides yields 90 + 900 pairs")
    check(stranded == 90, "stranding the scarce malware year yields only 90 pairs")
    check(aligned > stranded, "the aligned layout wins")

    check(tool.size_bucket(1024) == "0-64KB", "size buckets match the sampler")
    check(tool.size_bucket(2 * 1024 * 1024) == "1024-4096KB", "size buckets round to KiB")
    print("\nAll optimize_split_windows checks passed.")
    return 0


def test_optimize_split_windows():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
