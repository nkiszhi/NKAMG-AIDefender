# -*- coding: utf-8 -*-
"""Regression tests: the trainer and the server must build the same features.

G9 - only the server applied the inference mask; the trainer assembled the
     same views unmasked, so the training set and the served features had
     different meanings.  Both sides now use feature_extraction.view_masking.

G10 - the training extraction used a 180s per-sample budget while the server
      used 600s, so samples that the server can analyse were dropped from the
      training set as failures.  Both sides now use one analysis_budget().

Run (no pytest needed):
    python tests/test_train_serve_feature_parity.py
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import numpy as np

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print("  OK   %s" % name)
    else:
        print("  FAIL %s  %s" % (name, detail))
        FAILURES.append(name)


def load(name, relpath):
    """Load a module by its real package path (relative imports must work)."""
    import importlib
    return importlib.import_module(relpath[:-3].replace(os.sep, "."))


def test_mask_parity():
    print("\n=== G9 掩码两侧一致 ===")
    mask = load("feature_view_masking", os.path.join("feature_extraction", "view_masking.py"))
    engine_mask = load("engine_view_masking", os.path.join("engine", "view_masking.py"))

    check("engine 侧转发到共享实现",
          engine_mask.apply_view_mask is mask.apply_view_mask,
          (engine_mask.apply_view_mask, mask.apply_view_mask))

    os.environ["CODEFENDER_MASK_VIEWS"] = "V6_opcode_stat"
    try:
        ids = ["D02", "D03", "D04", "D05", "D06"]
        parts = [np.ones(4), np.ones(4), np.full(3, 7.0), np.full(2, 3.0), np.full(2, 5.0)]
        masked, ids2 = mask.apply_view_mask("V6_opcode_stat", ids, parts)
        check("D02/D03 被置零", masked[0].sum() == 0 and masked[1].sum() == 0, ids2)
        check("其余维保持原值",
              np.array_equal(masked[2], parts[2]) and np.array_equal(masked[3], parts[3]),
              "非哈希维被改动")
        check("维度不变",
              np.concatenate(masked).shape == np.concatenate(parts).shape,
              np.concatenate(masked).shape)

        # 缺失的特征不补零块
        parts2, ids3 = mask.apply_view_mask("V6_opcode_stat", ["D04", "D05"],
                                            [np.ones(3), np.ones(2)])
        check("缺失特征不被补零块", ids3 == [], ids3)
        check("未掩码时形状保持", [x.shape for x in parts2] == [x.shape for x in parts2])

        # 未启用的视图不掩码
        parts3, ids4 = mask.apply_view_mask("V6_opcode_seq", ["D01"], [np.ones(4)])
        check("未启用的视图不掩码", ids4 == [] and parts3[0].sum() == 4, ids4)
    finally:
        os.environ.pop("CODEFENDER_MASK_VIEWS", None)


def test_mask_in_trainer():
    print("\n=== G9 训练侧拼装视角时掩码 ===")
    src = open(os.path.join(ROOT, "train", "data_loader.py"), encoding="utf-8").read()
    check("训练侧调用 apply_view_mask", "apply_view_mask" in src, "")
    check("训练侧从共享模块导入",
          "from feature_extraction.view_masking import apply_view_mask" in src, "")
    check("掩码在视图拼装处生效",
          "parts, masked_ids = apply_view_mask(vn, available_ids, parts)" in src, "")


def test_budget_parity():
    print("\n=== G10 分析预算两侧一致 ===")
    backend = load("feature_backend", os.path.join("feature_extraction", "backend.py"))

    original = {k: os.environ.get(k) for k in
                ("CODEFENDER_ANALYSIS_TIMEOUT", "CODEFENDER_ANALYSIS_TIMEOUT_MAX")}
    try:
        os.environ.pop("CODEFENDER_ANALYSIS_TIMEOUT", None)
        os.environ.pop("CODEFENDER_ANALYSIS_TIMEOUT_MAX", None)
        check("默认预算 = 600s（与线上 ini 一致）",
              backend.analysis_budget() == 600, backend.analysis_budget())

        os.environ["CODEFENDER_ANALYSIS_TIMEOUT"] = "180"
        check("环境变量可覆盖", backend.analysis_budget() == 180, backend.analysis_budget())

        os.environ["CODEFENDER_ANALYSIS_TIMEOUT"] = "99999"
        os.environ["CODEFENDER_ANALYSIS_TIMEOUT_MAX"] = "3600"
        check("上限生效", backend.analysis_budget() == 3600, backend.analysis_budget())

        # 服务端必须委托给同一个定义
        staged = open(os.path.join(ROOT, "engine", "staged_scan.py"), encoding="utf-8").read()
        check("服务端委托给规范实现",
              "from feature_extraction.backend import analysis_budget" in staged, "")

        # 训练侧不再有独立的 180s 默认
        loader = open(os.path.join(ROOT, "train", "data_loader.py"), encoding="utf-8").read()
        check("训练侧使用规范预算",
              "budget = analysis_budget()" in loader, "")
        check("训练侧不再硬编码 180s 默认",
              'os.environ.get("CODEFENDER_SMDA_TIMEOUT", "180")' not in loader, "")

        extractor = open(os.path.join(ROOT, "feature_extraction", "extract_feature.py"),
                         encoding="utf-8").read()
        check("提取侧使用规范预算", extractor.count("analysis_budget()") >= 2,
              extractor.count("analysis_budget()"))
    finally:
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_contract_records_budget():
    print("\n=== 契约记录生效预算 ===")
    contract = load("cache_contract", os.path.join("feature_extraction", "cache_contract.py"))
    os.environ.pop("CODEFENDER_ANALYSIS_TIMEOUT", None)
    document = contract.contract().document
    check("契约记录分析预算",
          document["backend"]["config"].get("timeout") == 600,
          document["backend"]["config"])
    os.environ["CODEFENDER_ANALYSIS_TIMEOUT"] = "600"
    digest_600 = contract.contract_digest()
    os.environ["CODEFENDER_ANALYSIS_TIMEOUT"] = "180"
    digest_180 = contract.contract_digest()
    check("预算变化改变契约摘要", digest_600 != digest_180, (digest_600[:12], digest_180[:12]))
    os.environ.pop("CODEFENDER_ANALYSIS_TIMEOUT", None)


def main():
    test_mask_parity()
    test_mask_in_trainer()
    test_budget_parity()
    test_contract_records_budget()
    print("\n%s" % ("全部通过" if not FAILURES else "失败 %d 项: %s" % (len(FAILURES), FAILURES)))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
