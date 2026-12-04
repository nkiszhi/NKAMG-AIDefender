# -*- coding: utf-8 -*-
"""Regression test: the served MalGraph graph must match the trained one.

The 2026 MalGraph retrain froze the graph extractor in
``train/retrain_malgraph_worker.py``.  The serving path used the base
``SmdaExtractor``, which drops the imported API call edges and may use the
short API name style, so the served graph did not match the trained model.

``feature_extraction/smda_graph_strict.py`` reproduces the training graph.
This test pins the two properties that matter:

* the strict edge rule is the same as the training one (the two
  implementations are compared on a synthetic SMDA function);
* the API name style is scoped to the graph call, so the D/E feature view
  keeps whatever the ambient environment says.

Run (no pytest needed):
    python tests/test_smda_graph_strict.py
"""
import os
import json
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "train")):
    if path not in sys.path:
        sys.path.insert(0, path)

from feature_extraction import smda_graph_strict as strict
from feature_extraction import smda_extract as smda

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print("  OK   %s" % name)
    else:
        print("  FAIL %s  %s" % (name, detail))
        FAILURES.append(name)


def load_training_edge_rule():
    """Compile the nested training class out of the trainer source.

    ``train/retrain_malgraph_worker.py`` defines ``StrictSmdaGraphExtractor``
    inside ``main()``, so it cannot be imported.  Extracting the class node
    with ``ast`` keeps this test honest: it compares the *actual* training
    rule, and fails as soon as the trainer and the server drift apart.
    """
    import ast
    path = os.path.join(ROOT, "train", "retrain_malgraph_worker.py")
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    target = None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "StrictSmdaGraphExtractor":
            target = node
            break
    if target is None:
        raise RuntimeError("the trainer no longer defines StrictSmdaGraphExtractor")
    namespace = {"mod": smda}
    exec(compile(ast.Module(body=[target], type_ignores=[]), path, "exec"), namespace)
    return namespace["StrictSmdaGraphExtractor"]


class FakeInstruction(object):
    def __init__(self, offset, mnemonic):
        self.offset = offset
        self.mnemonic = mnemonic


class FakeFunction(object):
    def __init__(self, offset, apirefs=None, blocks=None, outrefs=None):
        self.offset = offset
        self.apirefs = apirefs or {}
        self.blocks = blocks or {}
        self._outrefs = outrefs or []

    def getCodeOutrefs(self):
        return self._outrefs


class FakeXref(object):
    def __init__(self, src, callee):
        self.from_instruction = src
        self.to_function = callee


def build_case():
    """A function that calls one local function and one imported API twice."""
    callee = FakeFunction(0x200)
    caller = FakeFunction(
        0x100,
        apirefs={0x110: "kernel32.dll!LoadLibraryA", 0x120: "kernel32.dll!LoadLibraryA"},
        blocks={0x100: [FakeInstruction(0x108, "nop"),
                        FakeInstruction(0x110, "call"),
                        FakeInstruction(0x120, "call")]},
        outrefs=[FakeXref(FakeInstruction(0x108, "call"), callee)],
    )
    local_index = {0x100: 0, 0x200: 1}
    api_index = {"kernel32.dll!LoadLibraryA": 2}
    return caller, local_index, api_index


def test_parity_with_training_worker():
    print("\n=== edge rule identical to the training one ===")
    worker = load_training_edge_rule()
    key = "CODEFENDER_SMDA_API_NAME_STYLE"
    previous = os.environ.get(key)
    os.environ[key] = "raw"
    try:
        caller, local_index, api_index = build_case()
        trained = worker._call_edges(caller, local_index, api_index)
        served = strict.StrictSmdaGraphExtractor._call_edges(caller, local_index, api_index)
        check("strict edge set equals the training one", trained == served, (trained, served))
        check("the API call edge is present", (2, False) in served, served)
        check("the local call edge is present", (1, False) in served, served)
        check("a repeated API call is one edge",
              len([e for e in served if e == (2, False)]) == 1, served)

        base = smda.SmdaExtractor._call_edges(caller, local_index, api_index)
        check("the base rule really drops the API edge", (2, False) not in base, base)
        check("the strict rule has more edges than the base rule",
              len(served) > len(base), (len(served), len(base)))

        # The second half of the mismatch: the short API name style makes the
        # raw vocabulary unreachable, so the API edges disappear as well.
        os.environ[key] = "short"
        short = strict.StrictSmdaGraphExtractor._call_edges(caller, local_index, api_index)
        check("the short API name style drops the API edge", (2, False) not in short, short)
    finally:
        if previous is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = previous


def test_recursive_edge():
    print("\n=== recursive edge ===")
    self_ref = FakeFunction(0x100)
    self_ref = FakeFunction(0x100, outrefs=[FakeXref(FakeInstruction(0x108, "call"), self_ref)])
    edges = strict.StrictSmdaGraphExtractor._call_edges(self_ref, {0x100: 0}, {})
    check("a self call is marked recursive", (0, True) in edges, edges)


def test_environment_is_scoped():
    print("\n=== the API name style is scoped ===")
    key = "CODEFENDER_SMDA_API_NAME_STYLE"
    previous = os.environ.pop(key, None)
    try:
        with strict._ScopedEnvironment(**{key: strict.API_NAME_STYLE}):
            check("the raw style is active during the call",
                  os.environ.get(key) == "raw", os.environ.get(key))
        check("the environment is restored after the call",
              key not in os.environ, os.environ.get(key))

        os.environ[key] = "short"
        graph = strict.extract_training_graph(os.path.join(ROOT, "does-not-exist"))
        check("a missing file returns None instead of raising", graph is None, graph)
        check("the environment is untouched after a missing file",
              os.environ.get(key) == "short", os.environ.get(key))
    finally:
        if previous is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = previous


def test_feature_view_is_not_coupled():
    print("\n=== the D/E feature view is not coupled ===")
    source = open(os.path.join(ROOT, "feature_extraction", "smda_extract.py"),
                  encoding="utf-8").read()
    check("the API names are only a self-consistent lookup key",
          "{n: 0 for n in api_names}" in source,
          "the API name usage in extract_de changed")
    check("the strict graph module exists",
          os.path.exists(os.path.join(ROOT, "feature_extraction", "smda_graph_strict.py")),
          "the strict graph module is missing")


def test_pinned_runtime():
    print("\n=== the pinned SMDA runtime is explicit ===")
    path_key = strict.RUNTIME_PATH_ENV
    version_key = strict.RUNTIME_VERSION_ENV
    previous_path = os.environ.pop(path_key, None)
    previous_version = os.environ.pop(version_key, None)
    try:
        check("no pinned runtime without the environment variable",
              strict.pinned_runtime() is None, strict.pinned_runtime())
        os.environ[path_key] = os.path.join(ROOT, "does-not-exist")
        try:
            strict.pinned_runtime()
            check("a missing pinned runtime directory fails closed", False, "no error")
        except RuntimeError:
            check("a missing pinned runtime directory fails closed", True)
        os.environ[path_key] = ROOT
        os.environ[version_key] = "5.0.2"
        runtime = strict.pinned_runtime()
        check("the pinned runtime is reported", runtime is not None
              and runtime["expected_version"] == "5.0.2", runtime)
    finally:
        for key, value in ((path_key, previous_path), (version_key, previous_version)):
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_child_entry_point():
    print("\n=== the pinned-runtime child reports failures ===")
    import tempfile
    with tempfile.TemporaryDirectory() as directory:
        request = os.path.join(directory, "request.json")
        response = os.path.join(directory, "graph.json")
        with open(request, "w", encoding="utf-8") as handle:
            json.dump({"sample_path": os.path.join(directory, "missing.exe"),
                       "timeout": 30, "response": response}, handle)
        code = strict._child_main(request)
        check("the child writes a response", os.path.exists(response))
        with open(response, encoding="utf-8") as handle:
            document = json.load(handle)
        check("a missing sample is reported as 'no graph', not as a graph",
              document.get("graph") is None and document.get("status") == "no_graph",
              document)
        check("a missing sample is not an internal error",
              "error" not in document, document)
        check("the child exits zero for a file without a graph", code == 0, code)


def main():
    test_parity_with_training_worker()
    test_recursive_edge()
    test_environment_is_scoped()
    test_feature_view_is_not_coupled()
    test_pinned_runtime()
    test_child_entry_point()
    print("\n%d failure(s)" % len(FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
