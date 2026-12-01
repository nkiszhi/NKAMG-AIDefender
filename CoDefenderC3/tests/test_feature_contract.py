# -*- coding: utf-8 -*-
"""Regression tests for the feature contract (G7) and dimension strictness (G8).

G7: the training cache used to be keyed on md5(sample path).  Nothing in the
    key said how the features were produced, so a cache written by an older
    backend / budget / hashing scheme was still accepted.  The cache identity
    must now bind content + backend + analysis + schema + views + mask + code,
    and live in its own namespace.

G8: when two months of the same view have different widths, the old code
    right-padded the narrower one with zeros and concatenated anyway, which
    turns a contract mismatch into "looks usable" training data.  It must fail.

Run (no pytest needed):
    python tests/test_feature_contract.py
"""
import hashlib
import importlib.util
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import numpy as np


def _load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relpath))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print("  OK   %s" % name)
    else:
        print("  FAIL %s  %s" % (name, detail))
        FAILURES.append(name)


def test_contract_identity():
    print("\n=== 特征契约 ===")
    contract = _load("cache_contract", os.path.join("feature_extraction", "cache_contract.py"))
    value = contract.contract()
    document = value.document
    for key in ("schema_version", "backend", "extractor", "features", "views"):
        check("契约包含 %s" % key, key in document, list(document))
    check("契约 schema 是上游格式", document["schema_version"] == "retrain-features-v1",
          document["schema_version"])
    check("契约包含后端版本", bool(document["backend"]["version"]), document["backend"])
    check("契约包含分析预算", "timeout" in document["backend"]["config"],
          document["backend"]["config"])
    check("契约包含提取器修订", len(document["extractor"]["revision"]) == 64,
          document["extractor"]["revision"][:16])
    check("契约包含包版本", bool(document["extractor"]["packages"]),
          document["extractor"]["packages"])
    check("契约包含视角定义", len(document["views"]) > 0, len(document["views"]))
    check("契约包含每特征 shape/dtype",
          all(set(spec) == {"shape", "dtype"} for spec in document["features"].values()),
          "feature spec keys")
    digest1 = value.fingerprint
    check("契约摘要稳定", digest1 == contract.contract_digest(), digest1)
    check("命名空间带后端名", "smda" in contract.namespace_prefix(),
          contract.namespace_prefix())

    # 掩码变化必须改变契约摘要
    original = os.environ.get("CODEFENDER_MASK_VIEWS")
    try:
        os.environ["CODEFENDER_MASK_VIEWS"] = "V6_opcode_stat"
        masked = contract.contract_digest()
        check("掩码变化改变契约摘要", masked != digest1, (digest1[:12], masked[:12]))
        masked_doc = contract.contract().document
        check("掩码写进契约的视图规格",
              masked_doc["views"]["V6_opcode_stat"]["masked_features"] == ["D02", "D03"],
              masked_doc["views"]["V6_opcode_stat"]["masked_features"])
    finally:
        if original is None:
            os.environ.pop("CODEFENDER_MASK_VIEWS", None)
        else:
            os.environ["CODEFENDER_MASK_VIEWS"] = original


def test_content_addressed_key():
    print("\n=== 内容寻址 ===")
    contract = _load("cache_contract", os.path.join("feature_extraction", "cache_contract.py"))
    root = tempfile.mkdtemp(prefix="contract_")
    try:
        path_a = os.path.join(root, "a.bin")
        path_b = os.path.join(root, "b.bin")
        with open(path_a, "wb") as handle:
            handle.write(b"same bytes")
        with open(path_b, "wb") as handle:
            handle.write(b"same bytes")
        with open(path_a, "ab") as handle:
            handle.write(b"")
        path_c = os.path.join(root, "c.bin")
        with open(path_c, "wb") as handle:
            handle.write(b"different")

        key_a = contract.sample_cache_key(path_a)
        key_b = contract.sample_cache_key(path_b)
        key_c = contract.sample_cache_key(path_c)
        check("相同内容不同路径 → 同键", key_a == key_b, (key_a[:12], key_b[:12]))
        check("不同内容 → 不同键", key_a != key_c, (key_a[:12], key_c[:12]))

        other = contract.sample_cache_key(path_a, "deadbeef")
        check("契约不同 → 不同键", key_a != other, (key_a[:12], other[:12]))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_loader_namespace():
    print("\n=== 缓存命名空间 ===")
    root = tempfile.mkdtemp(prefix="loader_ns_")
    try:
        from train import data_loader  # noqa: F401  (import for side effects)
    except Exception:
        sys.path.insert(0, os.path.join(ROOT, "train"))
        import data_loader  # noqa: F401
    loader = data_loader.PELoader(data_dir=root)
    check("缓存目录带契约命名空间",
          "main-" in os.path.basename(loader.cache_dir), loader.cache_dir)
    check("per_sample 在命名空间内",
          loader._sample_cache.startswith(loader.cache_dir), loader._sample_cache)
    check("per_month 在命名空间内",
          loader._month_cache.startswith(loader.cache_dir), loader._month_cache)

    # 样本缓存键必须内容寻址
    sample = os.path.join(root, "s.bin")
    with open(sample, "wb") as handle:
        handle.write(b"payload")
    key1 = os.path.basename(loader._sample_cache_path(sample))
    moved = os.path.join(root, "moved.bin")
    shutil.move(sample, moved)
    key2 = os.path.basename(loader._sample_cache_path(moved))
    check("换路径后缓存键不变", key1 == key2, (key1, key2))
    with open(moved, "wb") as handle:
        handle.write(b"changed")
    loader._content_hashes.clear()
    key3 = os.path.basename(loader._sample_cache_path(moved))
    check("内容变化后缓存键变化", key1 != key3, (key1, key3))
    shutil.rmtree(root, ignore_errors=True)


def test_dimension_mismatch_fails():
    print("\n=== 维度错位必须失败 ===")
    sys.path.insert(0, os.path.join(ROOT, "train"))
    import train_all

    class FakeLoader:
        def __init__(self):
            self.months = {}

        def get_month(self, month):
            return month, np.array([0, 1])

        def all_views(self, month):
            return {"V2_byte_stat": self.months[month]}

    loader = FakeLoader()
    loader.months[1] = np.zeros((3, 512), dtype=np.float32)
    loader.months[2] = np.zeros((2, 500), dtype=np.float32)
    raised = False
    try:
        train_all.build_matrix(loader, [1, 2], ["V2_byte_stat"])
    except train_all.DimensionMismatchError as exc:
        raised = True
        check("维度不一致抛 DimensionMismatchError", True)
        check("错误信息指出视角名", "V2_byte_stat" in str(exc), str(exc))
    if not raised:
        check("维度不一致抛 DimensionMismatchError", False, "没有抛异常")

    # 维度一致时正常拼接
    loader.months[2] = np.ones((2, 512), dtype=np.float32)
    mat, y = train_all.build_matrix(loader, [1, 2], ["V2_byte_stat"])
    check("维度一致正常拼接", mat["V2_byte_stat"].shape == (5, 512), mat["V2_byte_stat"].shape)
    check("标签拼接正确", list(y) == [0, 1, 0, 1], list(y))

    # 跨 split 维度不一致也要失败
    raised = False
    try:
        train_all.assert_matrices_agree({
            "train": {"V2_byte_stat": np.zeros((3, 512), dtype=np.float32)},
            "test": {"V2_byte_stat": np.zeros((2, 500), dtype=np.float32)},
        })
    except train_all.DimensionMismatchError:
        raised = True
    check("跨 split 维度不一致抛错", raised, "")

    raised = False
    try:
        train_all.assert_matrices_agree({
            "train": {"V2_byte_stat": np.zeros((3, 512), dtype=np.float32)},
            "test": {"V2_byte_stat": np.zeros((2, 512), dtype=np.float32)},
        })
    except train_all.DimensionMismatchError:
        raised = True
    check("跨 split 维度一致通过", not raised, "")


def main():
    test_contract_identity()
    test_content_addressed_key()
    test_loader_namespace()
    test_dimension_mismatch_fails()
    print("\n%s" % ("全部通过" if not FAILURES else "失败 %d 项: %s" % (len(FAILURES), FAILURES)))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
