# -*- coding: utf-8 -*-
"""Every registered model must have a frozen, explicit, JSON-safe constructor.

The retrain contract refuses constructors that download pretrained weights or
carry values the contract cannot reproduce.  InceptionV3 broke that: its
registry entry asked for ``pretrained=True``, which both violates the contract
and makes the deployed image try to download ImageNet weights at start-up (the
image ships no torchvision weight cache).

Run (no pytest needed):
    python tests/test_model_registry_constructors.py
"""
import importlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import model_registry
from models.input_contract import freeze_constructor


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def main():
    failures = []
    pretrained = []
    for name, cfg in sorted(model_registry.REGISTRY.items()):
        kwargs = dict(cfg.get("model_kwargs") or {})
        if kwargs.get("pretrained"):
            pretrained.append(name)
        try:
            module = importlib.import_module(cfg["module"])
            cls = getattr(module, cfg["class"])
            freeze_constructor(cls, kwargs)
        except Exception as error:
            failures.append("%s: %s: %s" % (name, type(error).__name__, error))
    check(not failures, "every registered constructor can be frozen: %s" % failures[:3])
    check(not pretrained,
          "no model asks for pretrained weights: %s" % pretrained)
    print("\nAll model registry constructor checks passed.")
    return 0


def test_model_registry_constructors():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
