"""Minimal vendored init for feature extraction only.

The upstream __init__ imports pandas and lightgbm for the dataset training
helpers (create_vectorized_features / train_model).  The engine and the
retrain worker only need the feature extractor, so those two heavy imports are
left out; the original file is kept next to this one as __init__.py.orig.
"""
from .features import PEFeatureExtractor

__all__ = ["PEFeatureExtractor"]
