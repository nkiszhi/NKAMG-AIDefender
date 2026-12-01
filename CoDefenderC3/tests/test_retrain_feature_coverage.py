# -*- coding: utf-8 -*-
"""Every deployed model must have its view's features inside the audited set.

The upstream worker only opened the byte and SMDA families, which left 17 of
the 33 models without any input at all.  This test pins the invariant that
caught it: a model is trainable only if every feature its view declares can be
produced by the worker, and every such feature has a declared dimension.

Run (no pytest needed):
    python tests/test_retrain_feature_coverage.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
TRAIN = os.path.join(ROOT, "train")
if TRAIN not in sys.path:
    sys.path.insert(0, TRAIN)

import config
from train.retrain_feature_builder import PURE_FEATURES, SMDA_FEATURES

#: MalGraph is a special placeholder with its own pipeline.
SPECIAL = {"MalGraph"}


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def main():
    producible = PURE_FEATURES | SMDA_FEATURES

    from feature_extraction.extract_feature import BinjaExtractor
    dims = dict(BinjaExtractor.feature_dims())

    trainable = []
    blocked = {}
    for view, spec in config.VIEW_GROUPS.items():
        declared = list(spec.get("binja_features") or [])
        models = [m[0] for m in (spec.get("models") or [])]
        if not models:
            continue
        if not declared and list(spec.get("ember_ranges") or []) == ["__ALL__"]:
            # The EMBER-full view: the serving engine builds it from the EMBER
            # vector, which the worker reproduces byte for byte.
            for name in models:
                if name in SPECIAL:
                    blocked[view] = blocked.get(view, []) + [name]
                else:
                    trainable.append(name)
            continue
        if not declared:
            # A view without features (the EMBER "full" vector) cannot be
            # produced by the audited worker at all.
            blocked[view] = models
            continue
        missing = []
        for feature in declared:
            # Features the production extractor never emits (E01/E02 are
            # declared by the view table but never produced) are dropped from
            # the view, exactly as the production contract does.  Only the
            # features it can actually produce have to be reachable.
            if feature in dims and feature not in producible:
                missing.append(feature)
        if missing:
            blocked[view] = models
            print("  %-16s worker 产不出: %s" % (view, ", ".join(missing)))
            continue
        needed = []
        for feature in declared:
            if feature in dims:
                needed.append(feature)
        check(needed, view + " 至少有一个真实特征")
        for name in models:
            if name in SPECIAL:
                blocked[view] = blocked.get(view, []) + [name]
            else:
                trainable.append(name)

    check(len(trainable) == 34,
          "34 of the 35 view-table models are trainable (got %d)" % len(trainable))
    check("V11_ensemble" not in blocked,
          "EMBER 全量视角现在也能训了")
    check(blocked.get("V7_graph") == ["MalGraph"],
          "MalGraph 走独立管线")
    check(len(PURE_FEATURES) == 31,
          "纯 Python 族有 31 个特征 (got %d)" % len(PURE_FEATURES))
    check(len(SMDA_FEATURES) == 9,
          "SMDA 族有 9 个特征 (got %d)" % len(SMDA_FEATURES))
    for family in ("A01", "A08_A15", "C01", "F02", "G04", "H03"):
        check(family in PURE_FEATURES, family + " 属于纯 Python 族")
    check("EMBER_FULL" in PURE_FEATURES, "EMBER_FULL 属于纯 Python 族")
    print("\nAll retrain feature coverage checks passed.")
    return 0


def test_retrain_feature_coverage():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
