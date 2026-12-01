"""Build the human readable retraining report from the published artefacts.

Everything the report states comes from the artefacts themselves: the run
manifest, the per-model progress, the decision candidate and the held-out
evaluation.  Nothing is recomputed, so the report cannot drift from the run.

Usage:
    python -B -X utf8 train/build_retrain_report.py \
        --run-dir /runs/2026-full-gpu \
        --extraction-train-roles /cache/v9_full/extraction_train_roles.json \
        --extraction-test /cache/v9_full/extraction_test.json \
        --out /runs/2026-full-gpu/report.md
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROLE_ORDER = ("train", "model_val", "calibration", "test")


def load(path):
    path = Path(path)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def extraction_table(reports):
    rows = []
    for role in ROLE_ORDER:
        for name, report in reports.items():
            entry = (report or {}).get("roles", {}).get(role)
            if not entry:
                continue
            rows.append((name, role, entry.get("requested"), entry.get("successful"),
                         entry.get("role_total"), entry.get("seconds")))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--extraction-train-roles", default="")
    parser.add_argument("--extraction-test", default="")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    run_dir = args.run_dir
    manifest = load(run_dir / "manifest.json") or {}
    progress = load(run_dir / "progress.json") or {}
    decision = load(run_dir / "decision_candidate.json") or {}
    evaluation = load(run_dir / "evaluation_test.json")
    if evaluation is None:
        evaluation = load(run_dir / "evaluation_test_fast.json")
    reports = {}
    if args.extraction_train_roles:
        reports["训练角色"] = load(args.extraction_train_roles)
    if args.extraction_test:
        reports["test"] = load(args.extraction_test)

    lines = []
    add = lines.append
    add("# 2026 全模型重训报告")
    add("")
    add("- run id：`%s`" % manifest.get("run_id", run_dir.name))
    add("- 状态：`%s`（deployable=%s）" % (manifest.get("status", "?"),
                                         manifest.get("deployable")))
    add("- 特征指纹：`%s`" % decision.get("feature_fingerprint", "")[:16])
    add("- 集成权重：%s，阈值：%s" % (decision.get("weights", {}).get("method", "?"),
                                    decision.get("threshold", {}).get("selected", {}).get("threshold")))
    add("")

    add("## 1. 数据覆盖")
    add("")
    add("| 阶段 | 角色 | 请求 | 成功 | 耗时(s) |")
    add("|---|---|---:|---:|---:|")
    for name, role, requested, successful, total, seconds in extraction_table(reports):
        add("| %s | %s | %s | %s | %s |" % (name, role, requested, successful, seconds))
    add("")

    add("## 2. 模型")
    add("")
    add("| 模型 | 状态 | epoch | 验证损失 |")
    add("|---|---|---:|---:|")
    models = progress.get("models", {})
    for name in sorted(models):
        info = models[name].get("info", {})
        add("| %s | %s | %s | %.4f |" % (name, models[name].get("status"),
                                          info.get("epochs_run"), info.get("best_val") or 0.0))
    add("")
    add("共 **%d** 个模型，失败 %d 个。"
        % (len(models), sum(1 for v in models.values() if v.get("status") != "ok")))
    add("")

    if evaluation:
        add("## 3. 留出角色（%s）评估" % evaluation.get("role"))
        add("")
        overall = evaluation.get("overall", {})
        add("| 指标 | 值 |")
        add("|---|---:|")
        for key in ("auc", "accuracy", "f1", "recall", "fpr", "tp", "fp", "fn", "tn"):
            if key in overall:
                add("| %s | %s |" % (key, overall[key]))
        add("| 样本数 | %s |" % evaluation.get("samples"))
        add("")
        add("### 分文件类型")
        add("")
        add("| filetype | 样本 | AUC | F1 | FPR |")
        add("|---|---:|---:|---:|---:|")
        for name, value in sorted(evaluation.get("per_filetype", {}).items()):
            add("| %s | %s | %s | %s | %s |" % (name, value.get("samples", "-"),
                                               value.get("auc", "-"), value.get("f1", "-"),
                                               value.get("fpr", "-")))
        add("")
        add("### 分模型")
        add("")
        add("| 模型 | AUC | F1 | FPR |")
        add("|---|---:|---:|---:|")
        for name, value in sorted(evaluation.get("per_model", {}).items(),
                                  key=lambda kv: -(kv[1].get("auc") or 0)):
            add("| %s | %.4f | %s | %s |" % (name, value.get("auc", 0.0),
                                            value.get("f1"), value.get("fpr")))
        add("")
    else:
        add("## 3. 留出角色评估")
        add("")
        add("（尚未生成 `evaluation_test.json`）")
        add("")

    add("## 4. 产物")
    add("")
    for name in ("trained_models.pkl", "decision_candidate.json", "locked_weights.json",
                 "manifest.json", "progress.json", "complete.json", "evaluation_test.json"):
        path = run_dir / name
        add("- `%s`%s" % (name, "（%d 字节）" % path.stat().st_size if path.exists() else "（缺失）"))
    add("")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("报告: %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
