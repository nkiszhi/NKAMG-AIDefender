#!/usr/bin/env python3
"""Analyze three-state score cutoffs using calibration data only."""
import argparse
import json
from pathlib import Path

import numpy as np


def load_npz(path, score_key="scores"):
    z = np.load(path)
    if "y" not in z.files:
        raise ValueError(f"{path}: missing y")
    if score_key not in z.files:
        raise ValueError(f"{path}: missing {score_key}; found {z.files}")
    return z["y"].astype(int), z[score_key].astype(float), z


def metrics(y, s, low, high):
    verdict = np.where(s < low, 0, np.where(s >= high, 1, 2))
    benign = y == 0
    dga = y == 1
    return {
        "n": int(len(y)),
        "explicit_dga_recall": float(np.mean(verdict[dga] == 1)),
        "explicit_benign_fpr": float(np.mean(verdict[benign] == 1)),
        "dga_risk_coverage_including_review": float(np.mean(verdict[dga] != 0)),
        "benign_risk_alert_including_review": float(np.mean(verdict[benign] != 0)),
        "review_rate_all": float(np.mean(verdict == 2)),
        "benign_review_rate": float(np.mean(verdict[benign] == 2)),
        "dga_review_rate": float(np.mean(verdict[dga] == 2)),
        "verdict_counts": {str(int(k)): int(np.sum(verdict == k)) for k in (0, 1, 2)},
    }


def best_high(y, s, fpr_cap):
    candidates = []
    for threshold in np.unique(s):
        positive = s >= threshold
        fpr = float(np.mean(positive[y == 0]))
        recall = float(np.mean(positive[y == 1]))
        if fpr <= fpr_cap:
            candidates.append((recall, -fpr, float(threshold), fpr))
    if not candidates:
        raise ValueError(f"No threshold meets calibration FPR <= {fpr_cap}")
    return max(candidates)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--calibration", required=True)
    ap.add_argument("--retrospective", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    cy, cs, _ = load_npz(args.calibration)
    ty, ts, tz = load_npz(args.retrospective, "meta_score")
    if len(cy) != 3117:
        raise ValueError(f"Unexpected calibration rows: {len(cy)}")
    if len(ty) != len(ts):
        raise ValueError("Retrospective score/label length mismatch")

    benign_scores = cs[cy == 0]
    fpr_caps = [0.03, 0.05, 0.075, 0.10]
    benign_risk_caps = [0.10, 0.20, 0.30, 0.40, 0.50]
    rows = []
    for fpr_cap in fpr_caps:
        high_info = best_high(cy, cs, fpr_cap)
        high = high_info[2]
        for risk_cap in benign_risk_caps:
            # The low threshold is a benign calibration quantile. Include all tied scores
            # at/above the cutoff, so realized rate can exceed the nominal cap slightly.
            low = float(np.quantile(benign_scores, 1.0 - risk_cap, method="higher"))
            if low >= high:
                continue
            rows.append({
                "calibration_fpr_cap": fpr_cap,
                "benign_risk_alert_target": risk_cap,
                "low_threshold": low,
                "high_threshold": high,
                "high_threshold_cal_fpr": high_info[3],
                "high_threshold_cal_recall": high_info[0],
                "calibration": metrics(cy, cs, low, high),
                "previously_viewed_expanded_set": metrics(ty, ts, low, high),
            })

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {
        "purpose": "offline threshold frontier; high/low cutoffs derived only from the previously used 2025 calibration score file",
        "calibration_path": str(Path(args.calibration)),
        "retrospective_path": str(Path(args.retrospective)),
        "calibration_rows": int(len(cy)),
        "retrospective_rows": int(len(ty)),
        "retrospective_status": "previously viewed; descriptive replay only, not blind-test evidence",
        "state_meanings": {"0": "normal / not flagged as DGA", "1": "explicit DGA", "2": "suspicious / review"},
        "rows": rows,
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# 三状态融合阈值前沿分析",
        "",
        "阈值仅由已使用的2025校准分数生成；扩大测试集此前已查看，本表对应列只是冻结回放，不能当作盲测或验收指标。",
        "明确DGA检出率仅把状态1计为检出；状态2单独计入复核/风险提示。",
        "",
        "| 校准误报上限 | 良性风险提示目标 | 低阈值 | 高阈值 | 校准明确检出 | 校准明确误报 | 校准良性风险提示 | 校准复核比例 | 扩大集明确检出* | 扩大集明确误报* | 扩大集良性风险提示* | 扩大集复核比例* |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        c = r["calibration"]
        t = r["previously_viewed_expanded_set"]
        vals = [r["calibration_fpr_cap"], r["benign_risk_alert_target"], r["low_threshold"], r["high_threshold"], c["explicit_dga_recall"], c["explicit_benign_fpr"], c["benign_risk_alert_including_review"], c["review_rate_all"], t["explicit_dga_recall"], t["explicit_benign_fpr"], t["benign_risk_alert_including_review"], t["review_rate_all"]]
        lines.append("| " + " | ".join([f"{v:.1%}" if i in (0,1,4,5,6,7,8,9,10,11) else f"{v:.5f}" for i,v in enumerate(vals)]) + " |")
    lines += ["", "\\* 扩大测试集已参与前一轮探索，数值只用于描述阈值迁移，不可用于选择阈值或宣称无偏性能。状态定义：0正常/未检出、1明确DGA、2可疑/人工复核。"]
    out.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(out), "rows": len(rows)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
