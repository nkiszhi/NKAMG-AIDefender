# -*- coding: utf-8 -*-
"""Feature contract: one schema shared by the training cache and the runtime.

The canonical format is the upstream ``engine.feature_contract.FeatureContract``
document (schema ``retrain-features-v1``): backend identity, extractor
revision, per-feature shape/dtype and per-view ordered features with an
**explicit** mask.

The training cache namespace is the fingerprint of that document, so a change in
backend, package version, extractor source, view layout or mask lands in a
different cache directory instead of silently reusing stale features.  The very
same document can be frozen to a file and handed to the trainer, so the
training side and the serving side are described by one artefact.

What the document says
----------------------
backend    name / version / config of the disassembly backend in force
extractor  revision (sha256 of the extraction sources) and exact package versions
features   every feature id with its fixed shape and dtype
views      every view with its ordered feature list, dtype, length and the
           explicit list of masked features

2026-11-14
"""
from __future__ import annotations

import hashlib
import json
import os
import sys as _sys
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

# Executed as a script the package root is not on sys.path yet.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

CONTRACT_VERSION = "retrain-features-v1"

#: Features whose values came from the process-random hash(); masking them is a
#: deliberate, contract-level choice rather than an ambient environment switch.
HASH_DEPENDENT_FEATURES = ("D01", "D02", "D03", "D07")

#: Views the loader assembles as int32 (the rest are float32).
INT_VIEWS = ("V1_byte", "V6_opcode_seq")

#: The loader truncates the raw byte view to this many int32 entries.
RAW_BYTE_LENGTH = 32768

#: Source files whose content defines the numerical meaning of a feature row.
EXTRACTOR_SOURCES = (
    "extract_feature.py",
    "hashing.py",
    "smda_extract.py",
    "features_from_ir.py",
    "unified.py",
)

#: Packages whose exact versions take part in the identity.
TRACKED_PACKAGES = ("smda", "numpy", "scipy", "pefile", "torch")


def content_sha256(path: str) -> str:
    """sha256 of the sample bytes (not of its path)."""
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, default=str).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _backend_identity() -> Dict[str, Any]:
    try:
        try:
            from .backend import analysis_config, backend_version, current_backend
        except ImportError:  # executed as a script
            from feature_extraction.backend import (analysis_config, backend_version,
                                                   current_backend)
        name = current_backend()
        try:
            version = backend_version(name)
        except Exception as exc:
            version = "unavailable:%s" % type(exc).__name__
        try:
            config = analysis_config(name)
        except Exception:
            config = {}
    except Exception as exc:                # pragma: no cover - import guard
        name = os.environ.get("CODEFENDER_DISASM_BACKEND", "smda").strip().lower()
        version = "unavailable:%s" % type(exc).__name__
        config = {}
    return {"name": name, "version": str(version), "config": dict(config)}


def _extractor_identity() -> Dict[str, Any]:
    here = os.path.dirname(os.path.abspath(__file__))
    parts = {}
    for name in EXTRACTOR_SOURCES:
        path = os.path.join(here, name)
        try:
            with open(path, "rb") as handle:
                parts[name] = hashlib.sha256(handle.read()).hexdigest()
        except OSError:
            parts[name] = "missing"
    packages = {}
    for name in TRACKED_PACKAGES:
        try:
            from importlib.metadata import version
            packages[name] = version(name)
        except Exception:
            packages[name] = "unavailable"
    return {"revision": _digest(parts), "packages": packages}


def _feature_specs() -> Dict[str, Any]:
    """{feature_id: {shape, dtype}} for every feature the extractor can produce."""
    try:
        try:
            from .extract_feature import BinjaExtractor
        except ImportError:  # executed as a script
            from feature_extraction.extract_feature import BinjaExtractor
        dims = dict(BinjaExtractor.feature_dims())
    except Exception:                      # pragma: no cover - import guard
        dims = {}
    specs = {}
    for fid, dim in dims.items():
        specs[fid] = {"shape": [int(dim)], "dtype": "float32"}
    return specs


def _view_specs(features: Mapping[str, Any], masked_views: Iterable[str]) -> Dict[str, Any]:
    """{view: {features, dtype, length, masked_features}}.

    Only the features that are actually produced are listed: E01/E02 are declared
    by the view table but the extractor never emits them, so a contract that
    claimed them would be a lie the loader could not honour.
    """
    try:
        import config
    except Exception:                      # pragma: no cover - import guard
        return {}
    masked = set(masked_views or ())
    views = {}
    for name, spec in getattr(config, "VIEW_GROUPS", {}).items():
        declared = list(spec.get("binja_features", []))
        if not declared:
            continue
        present = [fid for fid in declared if fid in features]
        if not present:
            continue
        dtype = "int32" if name in INT_VIEWS else "float32"
        length = RAW_BYTE_LENGTH if name == "V1_byte" else None
        views[name] = {
            "features": present,
            "dtype": dtype,
            "length": length,
            "masked_features": [fid for fid in present
                                 if fid in HASH_DEPENDENT_FEATURES and name in masked],
        }
    # feature dtypes follow the view that carries them (int views win only when
    # the feature is exclusive to them).
    for name, view in views.items():
        for fid in view["features"]:
            if view["dtype"] == "int32":
                specs = features[fid]
                specs["dtype"] = "int32"
    return views


def contract_document(masked_views: Optional[Iterable[str]] = None,
                      only_features: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Build the ``retrain-features-v1`` document for the current environment.

    ``only_features`` restricts the document to a producible subset.  The
    offline retrain worker can emit the byte and SMDA features but not the
    graph or hash families, so a contract that lists all of them would promise
    views the extractor cannot deliver.
    """
    if masked_views is None:
        masked_views = (os.environ.get("CODEFENDER_MASK_VIEWS") or "").strip().split(",")
    masked_views = [v.strip() for v in masked_views if v and v.strip()]
    features = _feature_specs()
    if only_features is not None:
        keep = {str(v) for v in only_features}
        features = {fid: spec for fid, spec in features.items() if fid in keep}
    views = _view_specs(features, masked_views)
    return {
        "schema_version": CONTRACT_VERSION,
        "backend": _backend_identity(),
        "extractor": _extractor_identity(),
        "features": features,
        "views": views,
    }


def contract(masked_views: Optional[Iterable[str]] = None,
             only_features: Optional[Iterable[str]] = None):
    """The validated contract object (upstream ``FeatureContract``)."""
    from engine.feature_contract import FeatureContract
    return FeatureContract(contract_document(masked_views, only_features))


def contract_digest(masked_views: Optional[Iterable[str]] = None) -> str:
    """Fingerprint of the contract; also the cache namespace seed."""
    return contract(masked_views).fingerprint


def namespace_prefix(masked_views: Optional[Iterable[str]] = None) -> str:
    """Short, human-readable cache namespace for the current contract."""
    value = contract(masked_views)
    return "main-%s-%s" % (value.document["backend"]["name"], value.fingerprint[:16])


def masked_features_for(view_name: str, contract_value=None) -> List[str]:
    """The features this contract masks in one view (empty when none)."""
    value = contract_value if contract_value is not None else contract()
    spec = value.document.get("views", {}).get(view_name)
    if not spec:
        return []
    return list(spec.get("masked_features", []))


def sample_cache_key(path: str, contract_id: Optional[str] = None,
                     content_hash: Optional[str] = None) -> str:
    """Cache key of one sample's feature row.

    Content addressed: the same bytes under a different path share an entry,
    and changed bytes never reuse the old one.
    """
    sha = content_hash if content_hash is not None else content_sha256(path)
    prefix = contract_id or contract_digest()
    return _digest({"contract": prefix, "content_sha256": sha})


def describe() -> Dict[str, Any]:
    """Human-readable description of the contract in force."""
    value = contract()
    document = value.document
    return {
        "schema_version": document["schema_version"],
        "fingerprint": value.fingerprint,
        "feature_fingerprint": value.feature_fingerprint,
        "namespace": namespace_prefix(),
        "backend": document["backend"],
        "extractor": {"revision": document["extractor"]["revision"][:16],
                      "packages": document["extractor"]["packages"]},
        "feature_count": len(document["features"]),
        "view_count": len(document["views"]),
        "masked": {name: spec["masked_features"]
                   for name, spec in document["views"].items() if spec["masked_features"]},
    }


if __name__ == "__main__":
    print(json.dumps(describe(), ensure_ascii=False, indent=2))
