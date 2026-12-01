# -*- coding: utf-8 -*-
"""Regression test: explicit split roles must keep model_val and test apart.

Covers the review finding (RETRAIN_2026_REVIEW_2026-11-12.md §4.1):
the legacy loader put every month above max_train into eval_months, so a
model_val month and a test month merged into one eval set.

Run:
    python -B -X utf8 train/test_split_roles.py
"""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for p in (ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print("  OK   %s" % name)
    else:
        print("  FAIL %s  %s" % (name, detail))
        FAILURES.append(name)


def make_dataset(root, roles=None, train_months=None):
    """A metadata-only dataset: enough for PELoader.load() to resolve roles."""
    os.makedirs(root, exist_ok=True)
    meta = {"feature_type": "PE_RAW", "n_samples": 6, "n_malicious": 3, "n_benign": 3}
    if train_months is not None:
        meta["train_months"] = train_months
    if roles is not None:
        meta["split_roles"] = roles
    with open(os.path.join(root, "metadata.json"), "w", encoding="utf-8") as h:
        json.dump(meta, h, ensure_ascii=False, indent=2)
    rows = []
    for month in (1, 2, 3, 4, 5):
        for i in range(2):
            rows.append({"path": os.path.join(root, "m%d_%d.bin" % (month, i)),
                         "label": i % 2, "month": month, "family": "unknown"})
    with open(os.path.join(root, "metadata.jsonl"), "w", encoding="utf-8") as h:
        for r in rows:
            h.write(json.dumps(r, ensure_ascii=False) + "\n")
    return root


def main():
    from data_loader import PELoader

    tmp = tempfile.mkdtemp(prefix="split_roles_")
    try:
        # ── 1. 显式角色 ───────────────────────────────────────────────
        d = make_dataset(os.path.join(tmp, "roles"),
                         roles={"train": [1, 2, 3], "model_val": [4],
                                "calibration": [], "test": [5]})
        loader = PELoader(d).load()
        check("roles: train months", loader.train_months == [1, 2, 3], loader.train_months)
        check("roles: model_val months", loader.model_val_months == [4], loader.model_val_months)
        check("roles: test months", loader.test_months == [5], loader.test_months)
        check("roles: eval 不含 model_val", 4 not in loader.eval_months, loader.eval_months)
        check("roles: eval 不含 test", 5 not in loader.eval_months, loader.eval_months)
        check("roles: model_val 与 test 不重叠",
              not (set(loader.model_val_months) & set(loader.test_months)))
        check("roles: flag", loader.split_roles is True)

        # ── 2. 旧路径保持兼容 ─────────────────────────────────────────
        d2 = make_dataset(os.path.join(tmp, "legacy"), train_months=[1])
        loader2 = PELoader(d2).load()
        check("legacy: train=[1]", loader2.train_months == [1], loader2.train_months)
        check("legacy: eval 合并剩余月份（已知缺陷，仅作兼容对照）",
              loader2.eval_months == [2, 3, 4, 5], loader2.eval_months)
        check("legacy: 无 model_val", loader2.model_val_months == [])
        check("legacy: flag", loader2.split_roles is False)

        # ── 3. 早停使用外部 model_val ──────────────────────────────────
        try:
            import torch
            import torch.nn as nn
        except ImportError:
            print("  SKIP 早停验证（无 torch）")
            torch = None
        if torch is not None:
            from train_all import train_torch_model

            class Tiny(nn.Module):
                def __init__(self, input_dim=3):
                    super().__init__()
                    self.fc = nn.Linear(input_dim, 1)

                def forward(self, x):
                    return torch.sigmoid(self.fc(x.float()))

            import numpy as np
            rng = np.random.default_rng(0)
            X = rng.normal(size=(200, 3)).astype(np.float32)
            y = (X[:, 0] > 0).astype(np.float32)
            Xv = rng.normal(size=(40, 3)).astype(np.float32)
            yv = (Xv[:, 0] > 0).astype(np.float32)
            _, info = train_torch_model(
                Tiny, {"input_dim": 3}, X, y, device="cpu", loss_kind="bce",
                x_dtype="float32", epochs=3, lr=1e-3, patience=2, seed=0,
                X_val=Xv, y_val=yv)
            check("早停验证集来自外部 model_val",
                  info.get("val_source") == "model_val(external)", info.get("val_source"))
            check("早停验证样本数 = 外部集大小",
                  info.get("n_val") == 40, info.get("n_val"))

            _, info2 = train_torch_model(
                Tiny, {"input_dim": 3}, X, y, device="cpu", loss_kind="bce",
                x_dtype="float32", epochs=3, lr=1e-3, patience=2, seed=0)
            check("无外部验证时退回训练集随机 10%",
                  info2.get("val_source") == "train-random-10%", info2.get("val_source"))

        # ── 4. 旧 cache key 不含特征版本（已知问题，仅记录）─────────────
        print("\n  注：缓存键不含 schema/后端/掩码指纹（review §4.3），本次未修，"
              "需配合新缓存命名空间使用。")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n%s" % ("全部通过" if not FAILURES else "失败 %d 项: %s" % (len(FAILURES), FAILURES)))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
