"""Request-level degradation when D/E features are unavailable.

This module lives outside the frozen model-input implementation revision.
It never fabricates zero D/E features or changes FeatureContract. Instead,
when a contract-bound extraction fails specifically because D/E keys are
missing, it retries through the existing fast-only path. The decision layer
then renormalizes weights over the models whose real views exist.
"""
from __future__ import annotations

import logging
import re

from engine.contract_pipeline import scan_directory, scan_paths, scan_upload

log = logging.getLogger("codefender.engine")
_DE_KEY_RE = re.compile(r"\b(?:D0[1-7]|E0[34])\b")


def is_missing_de_error(exc):
    """True only for a contract failure caused by missing D/E feature keys."""
    message = str(exc)
    return "feature key set mismatch" in message and bool(_DE_KEY_RE.search(message))


def mark_fallback(result, reason, scope):
    if not isinstance(result, dict):
        return result
    result["DecisionFallback"] = {
        "requested_include_de": True,
        "effective_include_de": False,
        "scope": scope,
        "reason": str(reason),
    }
    return result


def run_upload_degraded(operation, content, filename, include_de, *args, **kwargs):
    """Run a staged/upload callback, retrying fast-only on missing D/E."""
    try:
        return operation(content, filename, include_de, *args, **kwargs)
    except Exception as exc:
        if not include_de or not is_missing_de_error(exc):
            raise
        log.warning("[degrade] D/E unavailable, retrying fast-only upload file=%s reason=%s",
                    filename, exc)
        result = operation(content, filename, False, *args, **kwargs)
        return mark_fallback(result, exc, "staged_upload")


def scan_upload_degraded(core, content, filename, include_de, formatter, **kwargs):
    try:
        return scan_upload(core, content, filename, include_de, formatter, **kwargs)
    except Exception as exc:
        if not include_de or not is_missing_de_error(exc):
            raise
        log.warning("[degrade] D/E unavailable, retrying fast-only file=%s reason=%s",
                    filename, exc)
        result = scan_upload(core, content, filename, False, formatter, **kwargs)
        return mark_fallback(result, exc, "contract_upload")


def _refresh_directory_summary(payload, degraded_count):
    results = list(payload.get("Results") or [])
    successful = [r for r in results if r.get("Status") != -1]
    failed = [r for r in results if r.get("Status") == -1]
    timeouts = sum(r.get("StatusLabel") == "Timeout" for r in failed)
    malicious = sum(bool(r.get("IsMalicious")) for r in successful)
    summary = dict(payload.get("Summary") or {})
    summary.update({
        "ScannedFiles": len(successful),
        "MaliciousCount": malicious,
        "BenignCount": len(successful) - malicious,
        "ErrorCount": len(failed) - timeouts,
        "TimeoutCount": timeouts,
        "DecisionDegradedCount": int(degraded_count),
    })
    payload["Summary"] = summary
    return payload


def scan_directory_degraded(core, directory, recursive, include_de, formatter, **kwargs):
    try:
        payload = scan_directory(core, directory, recursive, include_de, formatter, **kwargs)
    except Exception as exc:
        if not include_de or not is_missing_de_error(exc):
            raise
        log.warning("[degrade] D/E unavailable, retrying fast-only directory=%s reason=%s",
                    directory, exc)
        payload = scan_directory(core, directory, recursive, False, formatter, **kwargs)
        return _refresh_directory_summary(payload, 0)

    if not include_de:
        return payload

    results = list(payload.get("Results") or [])
    failed = [item for item in results
              if item.get("Status") == -1
              and is_missing_de_error(RuntimeError(item.get("Error", "")))]
    if not failed:
        return payload

    paths = [item["FilePath"] for item in failed if item.get("FilePath")]
    if not paths:
        return payload

    ens = core._load_ensemble()
    expected = core._infer_expected_view_dims(ens)
    replacement = scan_paths(core, paths, ens, expected, False, formatter)
    by_path = {item.get("FilePath"): item for item in replacement if item.get("FilePath")}
    swapped = 0
    updated = []
    for item in results:
        path = item.get("FilePath")
        if path in by_path:
            new_item = by_path[path]
            new_item["DecisionFallback"] = {
                "requested_include_de": True,
                "effective_include_de": False,
                "scope": "directory",
                "reason": item.get("Error", "missing D/E features"),
            }
            updated.append(new_item)
            swapped += 1
        else:
            updated.append(item)
    if swapped:
        log.warning("[degrade] D/E unavailable, fast-only results produced for %d/%d files in %s",
                    swapped, len(results), directory)
    payload["Results"] = updated
    return _refresh_directory_summary(payload, swapped)
