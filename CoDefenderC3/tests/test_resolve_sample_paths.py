# -*- coding: utf-8 -*-
"""Regression test for resolve_sample_paths.py (plan gap G13).

Builds a synthetic sample store with four situations the tool must distinguish:

* a file that exists and matches the ledger size
* a file that is missing from the store
* a file whose size differs from the ledger
* a file whose content does not hash to its name

Run (no pytest needed):
    python tests/test_resolve_sample_paths.py
"""
import csv
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

HERE = os.path.dirname(os.path.abspath(__file__))


def _load_tool():
    spec = importlib.util.spec_from_file_location(
        "resolve_sample_paths", os.path.join(ROOT, "train", "resolve_sample_paths.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_store(root):
    os.makedirs(os.path.join(root, "malware_2026_01"))
    os.makedirs(os.path.join(root, "malware_2026_02"))
    os.makedirs(os.path.join(root, "benign", "samples"))
    rows = []
    payloads = {}

    def put(scope, label, split, blob, ledger_size=None):
        sha = hashlib.sha256(blob).hexdigest()
        payloads[sha] = blob
        directory = (os.path.join(root, "benign", "samples") if scope == "benign"
                     else os.path.join(root, scope.replace("-", "_").join(("malware_", ""))))
        with open(os.path.join(directory, sha), "wb") as handle:
            handle.write(blob)
        rows.append({"sha256": sha, "label": label, "split": split,
                     "month": "" if scope == "benign" else scope,
                     "size": len(blob) if ledger_size is None else ledger_size})
        return sha

    put("2026-01", "1", "train", b"good-a" * 100)
    put("2026-01", "1", "train", b"good-b" * 100)
    put("2026-02", "1", "test", b"good-c" * 100)
    put("benign", "0", "test", b"good-d" * 100)
    # length mismatch: ledger says 99999, file is short
    put("2026-01", "1", "train", b"short", ledger_size=99999)
    # content mismatch: name is the sha of b"x" but the content is b"tampered"
    bad = hashlib.sha256(b"x").hexdigest()
    with open(os.path.join(root, "malware_2026_01", bad), "wb") as handle:
        handle.write(b"tampered")
    rows.append({"sha256": bad, "label": "1", "split": "train",
                 "month": "2026-01", "size": 8})
    # missing file
    rows.append({"sha256": "0" * 64, "label": "1", "split": "test",
                 "month": "2026-02", "size": 10})
    return rows


def main():
    tool = _load_tool()
    root = tempfile.mkdtemp(prefix="resolve_store_")
    try:
        rows = build_store(root)
        manifest = os.path.join(root, "sel.csv")
        with io.open(manifest, "w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            for row in rows:
                writer.writerow(row)

        out_dir = os.path.join(root, "out")
        rc = tool.main([
            "--manifest", manifest, "--root", root,
            "--month-dir", "2026-01=malware_2026_01",
            "--month-dir", "2026-02=malware_2026_02",
            "--benign-dir", "benign/samples",
            "--out-dir", out_dir, "--hash-sample", "4",
        ])
        report = json.load(open(os.path.join(out_dir, "resolution_report.json"),
                                encoding="utf-8"))
        failures = []

        def check(name, condition, detail=""):
            if condition:
                print("  OK   %s" % name)
            else:
                print("  FAIL %s  %s" % (name, detail))
                failures.append(name)

        check("exit code 0", rc == 0, rc)
        train = report["per_split"]["train"]
        test = report["per_split"]["test"]
        check("train 全部命中", train["found"] == 4, train)
        check("train 长度一致 3/4", train["length_ok"] == 3, train)
        check("test 命中 2/3", test["found"] == 2, test)
        check("test 长度一致 2/2", test["length_ok"] == 2, test)
        check("未找到 1 条", len(report["not_found"]) == 1, report["not_found"])
        check("长度不一致 1 条", len(report["length_mismatch"]) == 1,
              report["length_mismatch"])
        check("抽样重算了 6 处（train 4 + test 2）",
              report["hash_checked"] == 6, report["hash_checked"])
        check("内容篡改被检出 1 处", len(report["hash_mismatch"]) == 1,
              report["hash_mismatch"])

        # 解析后的清单必须带 resolved_path / exists / length_match
        resolved = list(csv.DictReader(io.open(
            os.path.join(out_dir, "resolved_manifest.csv"), encoding="utf-8")))
        check("resolved_manifest 行数不变", len(resolved) == len(rows), len(resolved))
        check("resolved_manifest 带 resolved_path 字段",
              "resolved_path" in resolved[0], list(resolved[0]))
        check("resolved_manifest 带 readable 字段",
              "readable" in resolved[0], list(resolved[0]))
        check("可读样本 readable=1",
              [r for r in resolved if r["exists"] == "1"][0]["readable"] == "1",
              [r for r in resolved if r["exists"] == "1"][0])
        check("长度不符的样本被标出",
              any(r["length_match"] == "0" and r["exists"] == "1" for r in resolved),
              [r for r in resolved if r["length_match"] == "0"])
        missing_row = [r for r in resolved if r["sha256"] == "0" * 64][0]
        check("缺失样本 resolved_path 为空", not missing_row["resolved_path"],
              missing_row)
        check("缺失样本 exists=0", missing_row["exists"] == "0", missing_row)

        print("\n%s" % ("全部通过" if not failures else "失败 %d 项: %s" % (len(failures), failures)))
        return 1 if failures else 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
