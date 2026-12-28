# -*- coding: utf-8 -*-
"""The MalGraph graph the 2026 retrain was trained against.

The retrain froze its graph extractor in ``train/retrain_malgraph_worker.py``:
a ``SmdaExtractor`` subclass whose ``_call_edges`` recovers the imported API
call edges from the block instruction list and returns a de-duplicated edge
set.  The training runtime also pins the raw API name style.

The serving path used the base extractor, and the two differ in ways that are
visible in the model input (measured on the 2026-12 calibration role):

* the base extractor misses the API call edges -- SMDA's ``getCodeOutrefs``
  only returns resolved in-binary xrefs -- and adds duplicate edges.  The
  training graph carries on average 139 more API edges and 20 more local
  edges per sample, while the base graph carries 485 duplicate edges;
* the base extractor is free to use the short API name style, but the
  retrained vocabulary holds only the raw ``dll!Name`` forms (316,298 of
  316,298 entries), so a short name never hits the vocabulary and every
  external function degrades to ``<unk>``.

This module reproduces the training graph without touching
``feature_extraction/smda_extract.py``: that file is pinned by the training
runtime contract, so editing it would change the contract fingerprint and
invalidate the cached graphs and the frozen run.

The D/E feature view is not affected.  ``extract_de`` uses the API names only
as a self-consistent lookup key (``{name: 0 for name in api_names}``), so the
number of distinct API names never reaches a feature value; the style change
is therefore scoped to this call and never leaks into the feature view.

Pinned SMDA runtime
-------------------
SMDA 4.3.10 and 5.0.2 are not interchangeable.  Measured on the 2026-12
calibration role: the D/E feature vector changes for 50% of the samples
(30/60), always in the structural features (D05/D06/E03/E04, the function,
basic-block and call-graph statistics).  The cause is algorithmic -- 5.0.2
rewrote the function-candidate discovery (pointer-table candidates, declared
function extents, pdata-interior refusal) and changed the operand text
normalisation; the three new PE switches (``USE_LSDA_LANDING_PADS``,
``RESOLVE_COMPUTED_IMPORT_SLOTS``, ``USE_PE_X64_PDATA_INTERIOR_GAPS``) do
not restore the 4.3.10 behaviour (every combination still matches 30/60).

So the graph runtime is pinned instead of emulated:

* ``CODEFENDER_MALGRAPH_SMDA_PATH`` points at a directory that holds the SMDA
  runtime the MalGraph weights were trained with.  When it is set and holds
  a different SMDA than this interpreter, the graph is produced by a child
  interpreter that owns that runtime, while the D/E feature view keeps the
  runtime of the image.
* Without it, the graph is produced in-process by the runtime of the image,
  which is the correct choice when the weights were trained with it.

``CODEFENDER_MALGRAPH_SMDA_VERSION`` optionally pins the expected version of
the pinned runtime; a mismatch fails closed instead of silently serving a
graph the weights were not trained on.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from typing import Any, Dict, Optional

from feature_extraction import smda_extract as _smda

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

API_NAME_STYLE = "raw"
BACKEND = "intel"
DEFAULT_TIMEOUT = 600

RUNTIME_PATH_ENV = "CODEFENDER_MALGRAPH_SMDA_PATH"
RUNTIME_VERSION_ENV = "CODEFENDER_MALGRAPH_SMDA_VERSION"


class StrictSmdaGraphExtractor(_smda.SmdaExtractor):
    """``SmdaExtractor`` with the edge semantics of the training run.

    This is the same override as ``train/retrain_malgraph_worker.py``:
    SMDA's ``getCodeOutrefs`` contains only resolved in-binary xrefs, not
    imported APIs, so the API edges are recovered from the block instruction
    list; the edge set is de-duplicated because a function may call the same
    target several times.
    """

    @staticmethod
    def _call_edges(func, local_index, api_index):
        edges = set()
        apirefs = getattr(func, "apirefs", {}) or {}
        for block in (getattr(func, "blocks", {}) or {}).values():
            for ins in block:
                if (ins.mnemonic or "").lower() == "call" and ins.offset in apirefs:
                    name = _smda._api_name(apirefs[ins.offset])
                    if name in api_index:
                        edges.add((api_index[name], False))
        for xr in func.getCodeOutrefs():
            src = getattr(xr, "from_instruction", None)
            callee = getattr(xr, "to_function", None)
            if src is not None and (src.mnemonic or "").lower() == "call" and callee is not None:
                offset = getattr(callee, "offset", None)
                if offset in local_index:
                    edges.add((local_index[offset], offset == getattr(func, "offset", None)))
        return sorted(edges)


class _ScopedEnvironment(object):
    """Apply environment overrides for the duration of a block."""

    def __init__(self, **values):
        self.values = values
        self.previous = {}

    def __enter__(self):
        for key, value in self.values.items():
            self.previous[key] = os.environ.get(key)
            os.environ[key] = value
        return self

    def __exit__(self, *exc_info):
        for key, value in self.previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        return False


def smda_version() -> Optional[str]:
    """The version of the SMDA that this interpreter would import."""
    try:
        import importlib.metadata as metadata

        return metadata.version("smda")
    except Exception:
        return None


def pinned_runtime() -> Optional[Dict[str, Any]]:
    """The pinned SMDA runtime for the graph, or ``None`` to use this one."""
    path = os.environ.get(RUNTIME_PATH_ENV, "").strip()
    if not path:
        return None
    resolved = os.path.abspath(path)
    if not os.path.isdir(resolved):
        raise RuntimeError("pinned SMDA runtime directory is missing: " + resolved)
    return {"path": resolved,
            "expected_version": os.environ.get(RUNTIME_VERSION_ENV, "").strip() or None}


def extract_training_graph(pe_path: str, timeout: int = DEFAULT_TIMEOUT,
                           backend: str = BACKEND,
                           use_pinned: bool = True) -> Optional[Dict[str, Any]]:
    """The CFG/FCG graph the retrained MalGraph was trained on.

    The result has the same structure as
    ``models.MalGraph_2022.utils.extract_cfg_and_fcg`` (``acfg_list``,
    ``function_names``, ``function_edges``), so the serving path can consume
    it unchanged.  ``None`` means the file has no resolvable function.
    """
    runtime = pinned_runtime() if use_pinned else None
    if runtime is not None:
        graph = _run_pinned_child(pe_path, timeout, runtime)
        expected = runtime.get("expected_version")
        if expected:
            actual = _child_version(runtime)
            if actual != expected:
                raise RuntimeError("pinned SMDA runtime is %s, expected %s"
                                   % (actual, expected))
        return graph
    with _ScopedEnvironment(CODEFENDER_SMDA_API_NAME_STYLE=API_NAME_STYLE,
                            CODEFENDER_SMDA_BACKEND=backend):
        extractor = StrictSmdaGraphExtractor(timeout=max(30, int(timeout)),
                                             backend=backend)
        return extractor.extract_cfg_and_fcg(pe_path, {})


def _child_environment(runtime: Dict[str, Any]) -> Dict[str, str]:
    """A child environment that imports the pinned SMDA first."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CODEFENDER_MALGRAPH_", "PYTHONPATH"))}
    env["PYTHONPATH"] = os.pathsep.join([runtime["path"], PROJECT])
    env["CODEFENDER_SMDA_API_NAME_STYLE"] = API_NAME_STYLE
    env["CODEFENDER_SMDA_BACKEND"] = BACKEND
    # Distro Python may keep installed packages under /usr/local and only add
    # that prefix when site processing is enabled. Keep isolation for venvs,
    # but do not hide the production interpreter's system site-packages.
    if sys.prefix != sys.base_prefix:
        env["PYTHONNOUSERSITE"] = "1"
    else:
        env.pop("PYTHONNOUSERSITE", None)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONHASHSEED"] = "0"
    return env


def _run_pinned_child(pe_path: str, timeout: int,
                      runtime: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Produce the graph in a child interpreter that owns the pinned runtime."""
    with tempfile.TemporaryDirectory(prefix="malgraph-graph-") as directory:
        request = os.path.join(directory, "request.json")
        response = os.path.join(directory, "graph.json")
        with open(request, "w", encoding="utf-8") as handle:
            json.dump({"sample_path": pe_path, "timeout": int(timeout),
                       "response": response}, handle)
        command = [sys.executable, "-X", "utf8", os.path.abspath(__file__),
                   "--child", request]
        try:
            process = subprocess.run(command, env=_child_environment(runtime),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     timeout=max(30, int(timeout)) + 60)
        except subprocess.TimeoutExpired:
            raise RuntimeError("pinned SMDA graph worker hit its hard timeout")
        if not os.path.exists(response):
            detail = process.stderr.decode("utf-8", "replace")[-2000:]
            raise RuntimeError("pinned SMDA graph worker failed: " + detail)
        with open(response, encoding="utf-8") as handle:
            document = json.load(handle)
    if document.get("error"):
        raise RuntimeError("pinned SMDA graph worker error: " + str(document["error"]))
    return document.get("graph")


def _child_version(runtime: Dict[str, Any]) -> Optional[str]:
    """The SMDA version of the pinned runtime."""
    with tempfile.TemporaryDirectory(prefix="malgraph-version-") as directory:
        request = os.path.join(directory, "request.json")
        response = os.path.join(directory, "version.json")
        with open(request, "w", encoding="utf-8") as handle:
            json.dump({"sample_path": "", "timeout": 30, "response": response,
                       "version_only": True}, handle)
        command = [sys.executable, "-X", "utf8", os.path.abspath(__file__),
                   "--child", request]
        process = subprocess.run(command, env=_child_environment(runtime),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=120)
        if not os.path.exists(response):
            return None
        with open(response, encoding="utf-8") as handle:
            document = json.load(handle)
    return document.get("smda_version")


def _child_main(request_path: str) -> int:
    """Entry point of the pinned-runtime graph worker."""
    with open(request_path, encoding="utf-8") as handle:
        request = json.load(handle)
    document = {"smda_version": smda_version(), "status": "ok"}
    try:
        if request.get("version_only"):
            document["graph"] = None
        else:
            document["graph"] = extract_training_graph(
                request["sample_path"], timeout=request.get("timeout", DEFAULT_TIMEOUT),
                backend=BACKEND, use_pinned=False)
            if document["graph"] is None:
                # The extractor answers "no resolvable function" with None; the
                # caller maps that to an unavailable model, exactly like the
                # in-process path.
                document["status"] = "no_graph"
    except Exception as error:
        document["error"] = type(error).__name__ + ": " + str(error)
        document["status"] = "error"
    with open(request["response"], "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return 0 if "error" not in document else 1


def graph_identity(graph: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A small, comparable fingerprint of a graph, for parity checks."""
    if not graph:
        return {"present": False}
    sources, targets = graph.get("function_edges", [[], []])
    local = len(graph.get("acfg_list", []))
    return {
        "present": True,
        "local_functions": local,
        "external_functions": len(graph.get("function_names", [])) - local,
        "fcg_edges": len(sources),
        "fcg_edges_unique": len(set(zip(sources, targets))),
        "blocks": sum(len(cfg.get("block_features", []))
                      for cfg in graph.get("acfg_list", [])),
    }


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        sys.exit(_child_main(sys.argv[2]))
    raise SystemExit("usage: smda_graph_strict.py --child <request.json>")