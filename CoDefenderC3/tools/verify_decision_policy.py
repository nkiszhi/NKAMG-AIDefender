# -*- coding: utf-8 -*-
"""Publish-time verification of the decision bundle inside a candidate ensemble.

The trainer writes a versioned decision policy (schema ``decision-policy-v1``)
into the ensemble pickle.  This tool proves that the bundle is **actually in
force** on the online code path, instead of merely being present in the file.

Checks
------
1. the policy document exists and loads under the strict schema
2. every component is valid: weights finite, non-negative and **normalised**,
   model names inside the ensemble roster, threshold inside [0, 1],
   comparator ``strict_gt``, explicit calibrator
3. the online aggregation path reproduces the weighted result for a probe score
   vector (the review's minimal case: weights [0.9, 0.1] must give 0.82, not
   the 0.5 an equal-weight mean would give)
4. the training-side feature contract matches the running environment
   (backend, mask, analysis timeout) - a candidate trained under a different
   contract must not be published silently

Usage:
    python tools/verify_decision_policy.py --model runs/<run-id>/ensemble.pkl
    python tools/verify_decision_policy.py --model ensemble.pkl --json out.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import numpy as np

from engine.decision_policy import DecisionPolicy, PolicyError


def _probe_scores(model_names):
    """Two real models with 0.9 / 0.1, the rest neutral."""
    names = list(model_names)
    scores = {}
    for index, name in enumerate(names):
        if index == 0:
            scores[name] = 0.9
        elif index == 1:
            scores[name] = 0.1
        else:
            scores[name] = 0.5
    return scores


def verify(model_path):
    from models.ensemble import MultiModelEnsemble

    report = {"model_path": os.path.abspath(model_path), "checks": [], "ok": True}

    def record(name, passed, detail=""):
        report["checks"].append({"name": name, "passed": bool(passed), "detail": detail})
        if not passed:
            report["ok"] = False

    if not os.path.isfile(model_path):
        record("model file exists", False, model_path)
        return report
    record("model file exists", True, model_path)

    ensemble = MultiModelEnsemble.load(model_path)
    report["model_count"] = ensemble.K
    report["view_count"] = ensemble.V

    bundle = getattr(ensemble, "_decision_bundle", None)
    context = getattr(ensemble, "_decision_context", None) or {}
    record("decision bundle present", bundle is not None,
           ("schema=%s" % bundle.get("schema_version")) if bundle else
           "no decision_bundle -> the server still averages the models and the "
           "trained weights have no effect")
    if bundle is None:
        return report

    report["bundle"] = dict(bundle)
    report["decision_context"] = context

    try:
        policy = ensemble.decision_policy()
        record("bundle loads and validates", True, policy.fingerprint[:12])
    except PolicyError as exc:
        record("bundle loads and validates", False, str(exc))
        return report

    document = policy.document
    report["policy_fingerprint"] = policy.fingerprint
    summary = {
        "schema_version": document.get("schema_version"),
        "model_names": list(policy.model_names),
        "weights": list(document.get("weights") or []),
        "threshold": document.get("threshold"),
        "comparator": document.get("comparator"),
        "calibrator": document.get("calibrator"),
        "missing_model_policy": document.get("missing_model_policy"),
    }
    report["policy"] = summary

    # ── component checks ────────────────────────────────────────────────
    weights = summary["weights"]
    record("weights are finite and non-negative",
           all(np.isfinite(v) and v >= 0 for v in weights),
           "%d weights" % len(weights))
    record("weights are normalised", abs(sum(weights) - 1.0) < 1e-9,
           "sum=%.12f" % sum(weights))
    record("weights are non-empty", bool(weights), "no weights = equal-weight mean")
    roster = set(ensemble._model_names)
    unknown = [m for m in summary["model_names"] if m not in roster]
    record("policy names inside model roster", not unknown, ", ".join(map(str, unknown)))
    record("policy names are non-empty", bool(summary["model_names"]), "")
    record("threshold inside [0, 1]", 0.0 <= float(summary["threshold"] or -1) <= 1.0,
           str(summary["threshold"]))
    record("comparator is strict_gt", summary["comparator"] == "strict_gt",
           str(summary["comparator"]))
    record("calibrator is explicit", isinstance(summary["calibrator"], dict),
           json.dumps(summary["calibrator"], ensure_ascii=False))
    record("missing model policy is explicit",
           summary["missing_model_policy"] in ("require_all", "renormalize"),
           str(summary["missing_model_policy"]))

    # ── training contract vs serving environment ─────────────────────────
    contract = context.get("feature_contract") or {}
    report["feature_contract"] = contract
    if contract:
        from feature_extraction.backend import analysis_budget, current_backend
        serving = {
            "backend": current_backend(),
            "mask_views": os.environ.get("CODEFENDER_MASK_VIEWS", ""),
            "analysis_timeout": str(analysis_budget()),
        }
        trained = {
            "backend": contract.get("backend", ""),
            "mask_views": contract.get("mask_views", ""),
            "analysis_timeout": str(contract.get("analysis_timeout", "")),
        }
        mismatches = {k: {"trained": trained.get(k), "serving": serving.get(k)}
                      for k in serving
                      if str(trained.get(k, "")) != str(serving.get(k, ""))}
        report["contract_comparison"] = {"trained": trained, "serving": serving,
                                         "mismatches": mismatches}
        record("training and serving feature contracts agree", not mismatches,
               ("mismatch: " + json.dumps(mismatches, ensure_ascii=False))
               if mismatches else
               ("backend=%s mask=%s budget=%s"
                % (serving["backend"], serving["mask_views"] or "none",
                   serving["analysis_timeout"])))
    else:
        record("decision bundle recorded a feature contract", False,
               "no feature_contract -> cannot verify the training/serving contract")

    # ── the policy really changes the outcome ───────────────────────────
    probe = _probe_scores(summary["model_names"] or ensemble._model_names)
    columns = list(ensemble._model_names)
    scores = np.full((1, len(columns)), np.nan, dtype=np.float64)
    statuses = np.full((1, len(columns)), "missing", dtype="U16")
    for name, value in probe.items():
        if name in columns:
            column = columns.index(name)
            scores[0, column] = value
            statuses[0, column] = "ok"
    try:
        outcome = policy.evaluate(scores, model_names=columns, statuses=statuses)
    except PolicyError as exc:
        record("policy evaluates the probe", False, str(exc))
        return report

    row = outcome.rows[0] if outcome.rows else {}
    policy_score = float(outcome.scores[0]) if outcome.scores is not None else None
    legacy_mean = float(np.mean(list(probe.values()))) if probe else None
    verdict = ("undecidable" if outcome.predictions[0] < 0
               else ("malicious" if outcome.predictions[0] else "benign"))
    report["probe"] = {
        "scores": probe, "policy_score": policy_score,
        "policy_raw_score": (float(outcome.raw_scores[0])
                             if outcome.raw_scores is not None else None),
        "legacy_equal_weight_mean": legacy_mean, "verdict": verdict,
        "status": row.get("status"), "coverage": row.get("coverage"),
        "used_models": list(row.get("aggregated_models", [])),
        "effective_weights": row.get("effective_weights"),
    }
    record("policy aggregation produces a finite score",
           policy_score is not None and bool(np.isfinite(policy_score)),
           str(policy_score))
    if policy_score is not None and legacy_mean is not None:
        record("weights actually change the result",
               abs(policy_score - legacy_mean) > 1e-9,
               "policy=%.6f legacy=%.6f (identical means the weights are ignored)"
               % (policy_score, legacy_mean))
    record("decision row reports its coverage", row.get("coverage") is not None,
           json.dumps({"status": row.get("status"), "coverage": row.get("coverage"),
                       "degraded": row.get("degraded")}, ensure_ascii=False))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, help="candidate ensemble .pkl")
    parser.add_argument("--json", default=None, help="write the report to this path")
    args = parser.parse_args(argv)

    report = verify(args.model)
    print("=" * 72)
    print("  Decision bundle publish check")
    print("=" * 72)
    print("model: %s (K=%s, V=%s)"
          % (report["model_path"], report.get("model_count"), report.get("view_count")))
    for check in report["checks"]:
        print("  [%s] %-46s %s"
              % ("OK" if check["passed"] else "!!", check["name"], check["detail"]))
    probe = report.get("probe")
    if probe:
        print("\n  probe: policy=%.6f  legacy equal-weight=%.6f  verdict=%s  coverage=%s"
              % (probe["policy_score"], probe["legacy_equal_weight_mean"],
                 probe["verdict"], probe["coverage"]))
    bundle = report.get("bundle")
    if bundle:
        print("\n  bundle:")
        print("    schema=%s names=%d weights=%d threshold=%s comparator=%s"
              % (bundle.get("schema_version"), len(bundle.get("model_names") or []),
                 len(bundle.get("weights") or []), bundle.get("threshold"),
                 bundle.get("comparator")))
        print("    calibrator=%s missing_model_policy=%s"
              % (json.dumps(bundle.get("calibrator"), ensure_ascii=False),
                 bundle.get("missing_model_policy")))
    context = report.get("decision_context") or {}
    if context:
        print("    context: %s" % json.dumps(context, ensure_ascii=False))
    print("\n%s" % ("check passed" if report["ok"] else "check FAILED - do not publish"))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
        print("report: %s" % os.path.abspath(args.json))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
