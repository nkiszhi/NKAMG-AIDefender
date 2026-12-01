"""Print the models the split-aware retrain path can actually train.

The authoritative list is the **deployed ensemble**: its ``model_names`` say
what is really in production, and its ``available_views`` say which views
have data.  The config's view table additionally lists models that were never
deployed (Ember_NDF, EmberGBDT on the EMBER-only view), and asking the
contract for their view fails.

MalGraph is a special placeholder with its own pipeline, so it is not part of
the generic retrain either.

Usage:
    python -B -X utf8 train/list_trainable_models.py
    python -B -X utf8 train/list_trainable_models.py --explain
"""
from __future__ import annotations

import argparse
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

SPECIAL = {"MalGraph"}

DEFAULT_BASELINE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "ensemble.pkl")


def deployed_models(baseline=DEFAULT_BASELINE):
    """The model names the deployed ensemble actually carries."""
    import pickle

    with open(baseline, "rb") as handle:
        raw = pickle.load(handle)
    return sorted(raw.get("model_names") or [])


def collect(baseline=DEFAULT_BASELINE):
    producible = PURE_FEATURES | SMDA_FEATURES
    try:
        from feature_extraction.extract_feature import BinjaExtractor
        dims = dict(BinjaExtractor.feature_dims())
    except Exception:
        dims = {}
    view_of = {}
    for view, spec in config.VIEW_GROUPS.items():
        for entry in (spec.get("models") or []):
            view_of.setdefault(entry[0], view)
    trainable = []
    blocked = []
    for name in deployed_models(baseline):
        view = view_of.get(name)
        if view is None:
            blocked.append(("?", [name], "部署集里有，但视角表里找不到"))
            continue
        if name in SPECIAL:
            blocked.append((view, [name], "special 占位模型，走独立管线"))
            continue
        spec = config.VIEW_GROUPS[view]
        declared = list(spec.get("binja_features") or [])
        needed = [f for f in declared if f in dims] if dims else declared
        missing = [f for f in needed if f not in producible]
        if missing:
            blocked.append((view, [name], "worker 产不出: " + ", ".join(missing)))
            continue
        trainable.append(name)
    return trainable, blocked


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--baseline", default=DEFAULT_BASELINE)
    args = parser.parse_args(argv)
    trainable, blocked = collect(args.baseline)
    if args.explain:
        for view, models, reason in blocked:
            print("被挡下 %-16s %s (%s)" % (view, ", ".join(models), reason))
    print(",".join(trainable))
    return 0


if __name__ == "__main__":
    sys.exit(main())
