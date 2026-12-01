# -*- coding: utf-8 -*-
"""Inference-time feature masking (server-side entry point).

The implementation now lives in ``feature_extraction/view_masking.py`` so the
trainer and the server share one definition (they used to drift: only the
server masked, the trainer silently built unmasked views).
"""
from __future__ import annotations

import os as _os
import sys as _sys

# Executed as a script (``python engine/view_masking.py``) the package root is
# not on sys.path yet; imported as ``engine.view_masking`` it already is.
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

from feature_extraction.view_masking import (  # noqa: E402,F401
    ENV_KEY,
    HASH_DEPENDENT_FEATURES,
    apply_view_mask,
    enabled_views,
    mask_features_for_view,
)

__all__ = ["ENV_KEY", "HASH_DEPENDENT_FEATURES", "apply_view_mask",
           "enabled_views", "mask_features_for_view"]


if __name__ == "__main__":
    from feature_extraction.view_masking import _self_test
    _self_test()
