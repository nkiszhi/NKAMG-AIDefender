# -*- coding: utf-8 -*-
"""Regression test for build_four_split_dataset.py.

The optimized 2026 split produces train/val/test, but the upstream loader
speaks train/model_val/calibration/test.  This tool is the adapter, so its
contract has to hold exactly:

* ``val`` is split into ``model_val`` and ``calibration`` deterministically
* every role ends up with both labels
* a near-duplicate group may not span two roles
* the benign side keeps its collection time empty (it is not an appearance
  date)
* the malicious side keeps a timestamp inside the role's month window
* an un-materialized dataset does not claim its bytes were verified

Run (no pytest needed):
    python tests/test_build_four_split_dataset.py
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

COLUMNS = ["sha256", "label", "split", "filetype", "size", "size_bucket",
           "month", "source", "family", "ssdeep", "resolved_path"]


def _load_tool():
    # The tool imports its siblings from the train/ package directory.
    train_dir = os.path.join(ROOT, "train")
    if train_dir not in sys.path:
        sys.path.insert(0, train_dir)
    spec = importlib.util.spec_from_file_location(
        "build_four_split_dataset",
        os.path.join(ROOT, "train", "build_four_split_dataset.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _row(sha, label, split, month, ssdeep=""):
    return {"sha256": sha, "label": label, "split": split, "filetype": "exe32",
            "size": "1024", "size_bucket": "0-64KB", "month": month,
            "source": "test", "family": "", "ssdeep": ssdeep,
            "resolved_path": "/store/" + sha}


def write_inputs(root):
    manifest = os.path.join(root, "selection.csv")
    rows = []
    for index in range(4):
        rows.append(_row("%064d" % index, "0", "train", "2026-01"))
        rows.append(_row("%064d" % (100 + index), "1", "train", "2026-02"))
        rows.append(_row("%064d" % (200 + index), "0", "val", ""))
        rows.append(_row("%064d" % (300 + index), "1", "val", "2026-07"))
        rows.append(_row("%064d" % (400 + index), "0", "test", ""))
        rows.append(_row("%064d" % (500 + index), "1", "test", "2026-08"))
    # Two members of one near-duplicate group, both in the val role: they must
    # end up in the same sub-role, otherwise the group spans two roles.
    group_ssdeep = "384:b/nWr0FW+1oMfDYEXWPOeWb/wnHRN79xtp9R9z+7sv:bP/1FUWsX9N/9z0e"
    rows.append(_row("%064d" % 600, "0", "val", "", ssdeep=group_ssdeep))
    rows.append(_row("%064d" % 601, "0", "val", "", ssdeep=group_ssdeep))
    with open(manifest, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    plan = {"schema_version": "retrain-split-plan-v1",
            "train_months": ["2026-01", "2026-02"],
            "development_months": ["2026-07"],
            "test_months": ["2026-08", "2026-09"]}
    plan_path = os.path.join(root, "split_plan.json")
    with open(plan_path, "w", encoding="utf-8") as handle:
        json.dump(plan, handle)
    return manifest, plan_path


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def write_statuses(directory, statuses):
    os.makedirs(directory, exist_ok=True)
    for sha, status in statuses.items():
        with open(os.path.join(directory, sha + ".json"), "w", encoding="utf-8") as handle:
            json.dump({"sample_id": sha, "status": status}, handle)


def main():
    root = tempfile.mkdtemp(prefix="four-split-")
    try:
        manifest, plan_path = write_inputs(root)
        out = os.path.join(root, "dataset")
        tool = _load_tool()
        argv = ["--manifest", manifest, "--plan", plan_path, "--out", out,
                "--no-materialize", "--calibration-ratio", "0.5"]
        tool.main(argv)

        for name in ("metadata.json", "metadata.jsonl", "verified_selection_manifest.csv",
                     "split_plan.json", "path_audit.json"):
            check(os.path.exists(os.path.join(out, name)), name + " is written")

        with open(os.path.join(out, "metadata.json"), "r", encoding="utf-8") as handle:
            meta = json.load(handle)
        check(meta["split_contract"] == "retrain-four-split-v1", "the loader contract is declared")
        check(meta["training_ready"] is False, "the dataset is not marked training-ready")
        check(meta["feature_extraction_performed"] is False, "no extraction is claimed")

        roles = {}
        with open(os.path.join(out, "metadata.jsonl"), "r", encoding="utf-8") as handle:
            records = [json.loads(line) for line in handle if line.strip()]
        for record in records:
            roles.setdefault(record["split"], set()).add(record["label"])
            if record["label"] == 0:
                if record["month"] or record["timestamp"]:
                    raise AssertionError("benign row carries a collection time")
                if record["timestamp_kind"] != "unavailable":
                    raise AssertionError("benign row has the wrong timestamp kind")
            else:
                if not record["timestamp"].startswith(record["month"]):
                    raise AssertionError("malicious timestamp is outside its month")
        check(set(roles) == {"train", "model_val", "calibration", "test"},
              "val became model_val + calibration")
        for role, labels in roles.items():
            check(labels == {0, 1}, role + " carries both labels")

        by_group = {}
        for record in records:
            if record["group_id"].startswith("ssdeep:"):
                by_group.setdefault(record["group_id"], set()).add(record["split"])
        for group, found in by_group.items():
            check(len(found) == 1, "a near-duplicate group stays inside one role")

        with open(os.path.join(out, "path_audit.json"), "r", encoding="utf-8") as handle:
            audit = json.load(handle)
        with open(os.path.join(out, "split_plan.json"), "r", encoding="utf-8") as handle:
            plan = json.load(handle)
        check(audit["all_bytes_verified"] is False,
              "an un-materialized dataset does not claim its bytes were verified")
        check(audit["total"] == len(records), "the audit counts every row")
        check(audit["input"]["sha256"] == audit["output"]["sha256"],
              "the audit input is the selection it audited")
        check(plan["outputs"]["selection"]["sha256"] == audit["input"]["sha256"],
              "the plan, audit and selection form one chain")

        check(plan["test_months"] == ["2026-08", "2026-09"], "the plan keeps the month lists")
        check(plan["matched_counts"]["test:1"] == 4, "the plan carries the matched counts")

        # The SMDA profile cannot extract every sample, so the dataset can be
        # built from the feature-extractable subset only.
        status_dir = os.path.join(root, "status")
        wanted = {}
        for index in range(4):
            wanted[("%064d" % index)] = "ok"
            wanted[("%064d" % (100 + index))] = "ok"
            wanted[("%064d" % (200 + index))] = "ok"
            wanted[("%064d" % (300 + index))] = "ok"
            wanted[("%064d" % (400 + index))] = "ok"
            wanted[("%064d" % (500 + index))] = "ok"
        wanted[("%064d" % 600)] = "ok"
        wanted[("%064d" % 601)] = "ok"
        wanted[("%064d" % 200)] = "timeout"
        wanted[("%064d" % 400)] = "timeout"
        wanted[("%064d" % 500)] = "error"
        write_statuses(status_dir, wanted)
        subset_out = os.path.join(root, "dataset_subset")
        argv = ["--manifest", manifest, "--plan", plan_path, "--out", subset_out,
                "--no-materialize", "--keep-successful", status_dir]
        tool.main(argv)
        with open(os.path.join(subset_out, "metadata.jsonl"), "r", encoding="utf-8") as handle:
            subset = [json.loads(line) for line in handle if line.strip()]
        kept_ids = {record["sample_id"] for record in subset}
        check("%064d" % 400 not in kept_ids, "a timed-out sample is not in the subset")
        check("%064d" % 500 not in kept_ids, "a failed sample is not in the subset")
        check(len(subset) < len(records), "the subset is smaller than the full selection")

        # The test role may still be extracting while the training roles are
        # already being trained.  Its samples are then kept without features.
        overlap_out = os.path.join(root, "dataset_overlap")
        argv = ["--manifest", manifest, "--plan", plan_path, "--out", overlap_out,
                "--no-materialize", "--keep-successful", status_dir,
                "--keep-unextracted-splits", "test"]
        tool.main(argv)
        with open(os.path.join(overlap_out, "metadata.jsonl"), "r", encoding="utf-8") as handle:
            overlap = [json.loads(line) for line in handle if line.strip()]
        overlap_ids = {record["sample_id"] for record in overlap}
        check("%064d" % 400 in overlap_ids, "the unextracted test sample is kept")
        check("%064d" % 500 in overlap_ids, "the failed test sample is kept")
        check("%064d" % 200 not in overlap_ids,
              "a training-role sample without features is still dropped")
        print("\nAll build_four_split_dataset checks passed.")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_build_four_split_dataset():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
