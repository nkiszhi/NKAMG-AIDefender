"""Measure ProgramIR candidate vs main D/E feature equivalence and model-score impact.

Read-only: it never writes to the repository, the signature DB or the ensemble.
The IR candidate is opt-in (CODEFENDER_NON_MALGRAPH_IR=1); this tool compares the
two production paths directly instead of enabling the candidate globally.

Usage (from the CoDefenderC3 directory):
    python -B -X utf8 tools/verify_ir_feature_equivalence.py --sample-dir D:\samples --pattern "*.exe"
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

DE_SHAPES = {"D01": 4096, "D02": 256, "D03": 256, "D04": 15, "D05": 12,
              "D06": 10, "D07": 6144, "E03": 12, "E04": 10}
# Models whose input view contains the size-derived D/E features.
AFFECTED_MODELS = ["OpcodeStatNet", "CFGGAT", "CFGGCN", "CFGDGCNN", "CallGraphGNN", "GraphStatNet"]


def compare(main, candidate):
    import numpy as np
    a = np.asarray(main, dtype=np.float64)
    b = np.asarray(candidate, dtype=np.float64)
    result = {"shape_main": list(a.shape), "shape_ir": list(b.shape)}
    if a.shape != b.shape:
        result["shape_match"] = False
        return result
    result["shape_match"] = True
    if a.size == 0:
        result.update({"exact_ratio": 1.0, "max_abs_diff": 0.0, "exact": True})
        return result
    exact = float(np.mean(a == b))
    denominator = float(np.linalg.norm(a) * np.linalg.norm(b))
    result.update({
        "exact_ratio": round(exact, 6),
        "exact": bool(exact == 1.0),
        "max_abs_diff": float(np.max(np.abs(a - b))),
        "rel_l2": float(np.linalg.norm(a - b) / (np.linalg.norm(a) or 1.0)),
        "cosine": round(float(np.dot(a.ravel(), b.ravel()) / denominator), 8) if denominator > 0 else 1.0,
        "main_sum": float(a.sum()), "ir_sum": float(b.sum()),
        "main_nonzero": int(np.count_nonzero(a)), "ir_nonzero": int(np.count_nonzero(b)),
    })
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-dir", required=True, type=Path)
    parser.add_argument("--pattern", default="*")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--skip-scores", action="store_true",
                        help="Only compare features; do not run the affected models.")
    args = parser.parse_args()
    files = sorted(args.sample_dir.glob(args.pattern))
    if not files:
        parser.error("no PE inputs matched")
    os.chdir(ROOT)
    os.environ.update(PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
                      CODEFENDER_NON_MALGRAPH_IR="0", CODEFENDER_HASH_DB_ENABLED="0",
                      CODEFENDER_FUZZY_DB_ENABLED="0", CODEFENDER_REQUIRE_HASH_DB="0",
                      CODEFENDER_RUNTIME_CFG_DISABLE="1", CODEFENDER_MODEL_DEVICE="cpu",
                      CODEFENDER_MALGRAPH_DEVICE="cpu", CODEFENDER_ENABLE_MALGRAPH="0",
                      CODEFENDER_MASK_VIEWS="", CODEFENDER_ANALYSIS_TIMEOUT=str(args.timeout))
    os.environ.pop("CODEFENDER_DISASM_BACKEND", None)
    report = {"timestamp": datetime.now(timezone.utc).isoformat(),
              "scope": "IR candidate vs main D/E features and affected model scores; "
                       "local CPU only, no BN parity, no Docker, no signature DB.",
              "affected_models": AFFECTED_MODELS, "samples": [], "passed": False}
    try:
        import numpy as np
        import torch
        torch.set_num_threads(2)
        import engine.app as app
        from feature_extraction.smda_extract import SmdaExtractor
        from feature_extraction.backend import build_ir_for_features
        from feature_extraction.features_from_ir import disassembly_features, graph_features

        ensemble = app._load_ensemble()
        expected = app._infer_expected_view_dims(ensemble)
        report["expected_view_dims"] = expected
        for file in files:
            item = {"input": str(file), "passed": False}
            try:
                main_features = SmdaExtractor(timeout=args.timeout).extract_de(str(file))
                ir = build_ir_for_features(str(file))
                ir.validate()
                candidate = dict(disassembly_features(ir))
                candidate.update(graph_features(ir))
                item["ir_stats"] = {"functions": len(ir.functions), "backend": ir.backend,
                                    "backend_version": ir.backend_version,
                                    "instructions": sum(len(b.instructions) for f in ir.functions for b in f.blocks)}
                item["features"] = {key: compare(main_features.get(key, []), candidate.get(key, []))
                                    for key in sorted(set(main_features) | set(candidate))}
                item["exact_all"] = all(value.get("exact") for value in item["features"].values())
                item["shapes_all_match"] = all(value.get("shape_match") for value in item["features"].values())
                if not args.skip_scores:
                    fast = app._get_extractor().extract_fast(str(file))
                    required = [view for view in ensemble.view_groups
                                if any(name in AFFECTED_MODELS for name in ensemble.view_groups[view])]
                    selected = set(AFFECTED_MODELS)

                    def run(features):
                        combined = dict(fast, **features)
                        views, meta = app._extract_views_for_single_sample(
                            str(file), required, True, expected, extracted_features=combined)
                        results = app._predict_per_model(ensemble, views, view_meta=meta, pe_path=str(file),
                                                         include_de=True, selected_models=selected,
                                                         malgraph_sample=None)
                        return {result["model"]: result.get("score") for result in results}

                    main_scores = run(main_features)
                    ir_scores = run(candidate)
                    item["model_scores"] = []
                    for name in AFFECTED_MODELS:
                        left, right = main_scores.get(name), ir_scores.get(name)
                        item["model_scores"].append({
                            "model": name, "score_main": left, "score_ir": right,
                            "delta": None if left is None or right is None else float(right - left),
                            "flipped": None if left is None or right is None else bool((left > 0.5) != (right > 0.5)),
                        })
                item["passed"] = item["shapes_all_match"]
            except Exception as error:
                item["error"] = f"{type(error).__name__}: {error}"
                item["traceback"] = traceback.format_exc()[-1500:]
            report["samples"].append(item)
            print(("PASS" if item["passed"] else "FAIL"), file.name,
                  "exact_all=", item.get("exact_all"), flush=True)
        report["summary"] = {
            "attempted": len(files),
            "shape_matched": sum(item.get("shapes_all_match", False) for item in report["samples"]),
            "bit_exact": sum(item.get("exact_all", False) for item in report["samples"]),
        }
        report["passed"] = report["summary"]["shape_matched"] == len(files)
    except Exception as error:
        report["fatal_error"] = str(error)
        report["traceback"] = traceback.format_exc()
        print("FATAL", error, flush=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Evidence:", args.report.resolve(), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
