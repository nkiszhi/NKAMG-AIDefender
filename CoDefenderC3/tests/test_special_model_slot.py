# -*- coding: utf-8 -*-
"""A special pipeline model (MalGraph) must fit the frozen input contract.

MalGraph reads the CFG/FCG graph that its own pipeline produces, so it has
no feature view and no constructor.  The contract still has to carry it in
the ordered allowlist, because the decision policy and the frozen fusion
rule are indexed by that order.

Run (no pytest needed):
    python tests/test_special_model_slot.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.feature_contract import ContractError
from models.contract_serialization import contract_layout
from models.input_contract import ModelInputContract

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print("PASS", name)
    else:
        print("FAIL", name, detail)
        FAILURES.append(name)


def feature_contract():
    return {
        "schema_version": "retrain-features-v1",
        "backend": {"name": "smda", "version": "4.3.10",
                    "config": {"hard_timeout_seconds": 600, "analysis_timeout_seconds": 600,
                               "disassembler": "intel", "api_name_style": "raw"}},
        "extractor": {"revision": "0" * 64,
                      "packages": {"python": "3.11.17", "numpy": "2.2.6", "smda": "4.3.10"}},
        "features": {"F01": {"shape": [4], "dtype": "<f4"}},
        "views": {"V_float": {"dtype": "<f4", "features": ["F01"], "length": None,
                              "masked_features": []}},
    }


def build_document(models=None, names=None):
    identity = {"module": "models.M", "class_name": "M",
                "source": "models/M.py", "source_sha256": "0" * 64}
    if models is None:
        models = {
            "M_float": {"view": "V_float", "engine": "pytorch",
                        "constructor": {"input_dim": 4},
                        "class_identity": identity,
                        "tensor_dtype": "float32", "output": "probability_1",
                        "output_container": "first_if_tuple"},
            "MalGraph": {"engine": "special", "pipeline": "malgraph",
                         "output": "probability_1",
                         "output_container": "first_if_tuple"},
        }
    if names is None:
        names = ["M_float", "MalGraph"]
    return {
        "schema_version": "model-input-contract-v1",
        "feature_contract": feature_contract(),
        "model_names": names,
        "models": models,
        "packages": {"python": "3.11.17", "numpy": "2.2.6", "torch": "2.6.0"},
        "implementation_revision": "0" * 64,
    }


def main():
    contract = ModelInputContract(build_document())
    check("the contract accepts a special model slot", "MalGraph" in contract.model_names,
          contract.model_names)
    check("the special spec keeps its pipeline name",
          contract.spec("MalGraph")["pipeline"] == "malgraph", contract.spec("MalGraph"))

    groups, indices = contract_layout(contract)
    check("the special model owns no view", "MalGraph" not in groups.get("V_float", []),
          groups)
    check("the view indices skip the special model",
          all("MalGraph" not in [contract.model_names[i] for i in members]
              for members in indices.values()), indices)
    check("the ordered allowlist still carries it",
          contract.model_names[-1] == "MalGraph", contract.model_names)

    check("a special model needs no constructor",
          contract.validate_model("MalGraph", None, {}) is None)
    try:
        contract.validate_model("MalGraph", None, {"input_dim": 4})
        check("a special model with a constructor is rejected", False, "no error")
    except ContractError:
        check("a special model with a constructor is rejected", True)

    broken = build_document()
    broken["models"]["MalGraph"] = {"engine": "special", "output": "probability_1",
                                    "output_container": "first_if_tuple"}
    try:
        ModelInputContract(broken)
        check("a special spec without a pipeline is rejected", False, "no error")
    except ContractError:
        check("a special spec without a pipeline is rejected", True)

    broken2 = build_document()
    broken2["models"]["MalGraph"]["output"] = "logits_2"
    try:
        ModelInputContract(broken2)
        check("a special spec with a non-probability output is rejected", False, "no error")
    except ContractError:
        check("a special spec with a non-probability output is rejected", True)

    print("%d failure(s)" % len(FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
