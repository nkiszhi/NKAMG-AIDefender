"""Shared real-row inference and status-aware offline/HTTP decision adapter.

No model loaders, IR graph adapters, independent pools or CUDA copies here.
"""
from __future__ import annotations
from typing import Any, Callable, Dict, List, Optional, Tuple
import numpy as np
from engine.decision_policy import decide_records

def _infer_model_scores(
    core,
    ens: MultiModelEnsemble,
    model_name: str,
    rows: np.ndarray,
) -> np.ndarray:
    """Shared single/batch forward pass; return one float64 score per real row."""
    torch = core.torch
    model = ens._models[model_name]
    mtype = ens._model_types.get(model_name, "unknown")
    contract = getattr(ens, "_input_contract", None)
    spec = None
    if contract is not None:
        from models.contract_serialization import validate_binding
        validate_binding(ens)
        rows = contract.prepare(model_name, rows, batch=True)
        spec = contract.spec(model_name)
    if mtype == "numpy":
        proba = np.asarray(model.predict_proba(rows if contract is not None else np.asarray(rows, dtype=np.float32)))
        if (proba.shape != (len(rows), 2) or proba.dtype.kind not in "iuf"
                or not np.isfinite(proba).all() or np.any(proba < 0) or np.any(proba > 1)
                or not np.allclose(proba.sum(axis=1), 1, rtol=1e-6, atol=1e-6)):
            raise ValueError("invalid_binary_probabilities")
        scores = proba[:, 1]
    elif mtype == "pytorch":
        if torch is None:
            raise RuntimeError("torch is not available")
        x_dtype = (torch.long if spec["tensor_dtype"] == "int64" else torch.float32) if spec else (
            torch.long if core._input_dtype(model_name) == "long" else torch.float32)
        try:
            device = next(model.parameters()).device
        except StopIteration:
            device = torch.device("cpu")
        model.eval()
        dim = rows.shape[1]
        batch_size = (16 if dim > 100000 else 32 if dim > 10000 else
                      64 if dim > 2000 else 256 if dim > 500 else 512)
        chunks = []
        with torch.no_grad():
            for start in range(0, len(rows), batch_size):
                out = model(torch.tensor(rows[start:start + batch_size], dtype=x_dtype, device=device))
                if isinstance(out, tuple):
                    out = out[0]
                widths = {1 if spec["output"] == "probability_1" else 2} if spec else {1, 2}
                if out.ndim != 2 or len(out) != min(batch_size, len(rows)-start) or out.shape[-1] not in widths:
                    raise ValueError("invalid_binary_output_shape")
                score = (out.squeeze(-1) if out.shape[-1] == 1 else
                         torch.softmax(out, dim=1)[:, 1])
                chunks.append(score.detach().cpu().numpy().reshape(-1))
        scores = np.concatenate(chunks)
    else:
        raise RuntimeError(f"unsupported engine: {mtype}")
    scores = np.asarray(scores, dtype=np.float64).reshape(-1)
    if len(scores) != len(rows):
        raise ValueError(f"invalid score count: {len(scores)} != {len(rows)}")
    return scores


def _predict_per_model_batch(
    core,
    ens: MultiModelEnsemble,
    sample_views: Dict[int, Tuple[Dict[str, np.ndarray], Dict[str, Dict[str, Any]]]],
    pe_paths: List[Optional[str]],
    include_de: bool,
    malgraph_samples: Optional[Dict[int, Dict[str, Any]]] = None,
    on_result: Optional[Callable[[int, Dict[str, Any]], None]] = None,
    selected_models: Optional[set] = None,
) -> Dict[int, List[Dict[str, Any]]]:
    """Batch only real feature rows, keeping per-sample success/error records.

    A missing view never gets a zero-filled row. A failed batch forward pass is
    retried per row so one bad sample cannot suppress the model for its peers.
    MalGraph uses the same special pipeline and inclusion rules in both APIs.
    """
    results: Dict[int, List[Dict[str, Any]]] = {idx: [] for idx in sample_views}
    registered = set(ens._model_names)

    def emit(idx: int, item: Dict[str, Any]) -> None:
        results[idx].append(item)
        if on_result is not None:
            on_result(idx, item)

    def emit_score(idx: int, item: Dict[str, Any], score: float) -> None:
        score = float(score)
        if not np.isfinite(score) or not 0 <= score <= 1:
            item.update(status="error", reason="invalid_model_probability")
        else:
            item.update(status="ok", score=score, prediction=int(score > 0.5))
        emit(idx, item)

    def score_special_model(mname: str, view_label: str) -> None:
        """Score a special pipeline model (MalGraph) for every real row.

        The pipeline owns its own input (the CFG/FCG graph), so the model is
        not attached to a feature view; the decision policy and the fusion
        policy are indexed by the contract's ordered model list, so its score
        column still has to be produced.
        """
        for idx in sorted(sample_views):
            item: Dict[str, Any] = {"model": mname, "view": view_label, "engine": "special"}
            if mname != "MalGraph":
                item.update(status="skipped", reason="special_pipeline_not_supported")
            elif not include_de:
                item.update(status="skipped", reason="MalGraph requires D/E features; set include_de=true")
            elif not pe_paths[idx]:
                item.update(status="error", reason="missing pe_path for MalGraph inference")
            else:
                try:
                    sample = (malgraph_samples or {}).get(idx)
                    _, score, mg_meta = core._predict_malgraph_single(pe_paths[idx], sample=sample)
                    item["malgraph_meta"] = mg_meta
                    emit_score(idx, item, score)
                    continue
                except Exception as exc:
                    item.update(status="unavailable", reason=str(exc))
            emit(idx, item)

    for vname, model_names in ens.view_groups.items():
        for mname in model_names:
            if mname not in registered or (selected_models is not None and mname not in selected_models):
                continue
            model = ens._models.get(mname)
            mtype = ens._model_types.get(mname, "unknown")
            if mtype == "special":
                score_special_model(mname, vname)
                continue
            pending: List[Tuple[int, Dict[str, Any], np.ndarray]] = []
            for idx in sorted(sample_views):
                views, view_meta = sample_views[idx]
                item: Dict[str, Any] = {"model": mname, "view": vname, "engine": mtype}
                if mtype == "skip":
                    item.update(status="skipped", reason="model_pipeline_skipped")
                    emit(idx, item)
                    continue
                x_view = views.get(vname)
                if x_view is None:
                    reason = view_meta.get(vname, {}).get("reason", "missing_view_feature")
                    item.update(status="skipped", reason=f"missing_view_feature:{reason}")
                    emit(idx, item)
                    continue
                if model is None:
                    item.update(status="unavailable", reason="model_not_loaded")
                    emit(idx, item)
                    continue
                try:
                    expected = None
                    if getattr(ens, "_input_contract", None) is None:
                        expected = None if vname == "V1_byte" or vname.startswith("V8_") else core._expected_dim_for_model(ens, mname)
                    contract = getattr(ens, "_input_contract", None)
                    if contract is not None:
                        # Validate the frozen view here, but leave the view scaler to
                        # _infer_model_scores: it standardises the batch it is handed,
                        # so standardising here as well applied the scaler twice and fed
                        # every model on a normalised view an input the training never
                        # produced (measured: ALOHANet 0.1746 -> 0.4781 on one sample).
                        row = contract.feature_contract.validate_view(vname, x_view, batch=False)
                    else:
                        row, dim_note = core._coerce_row_dim(np.asarray(x_view).reshape(-1), expected)
                        if dim_note:
                            item["input_adjust"] = dim_note
                    pending.append((idx, item, row))
                except Exception as exc:
                    item.update(status="error", reason=str(exc))
                    emit(idx, item)

            # Models without a fixed input dimension may receive differently
            # sized real rows. Keep such rows in separate, compatible batches.
            groups: Dict[int, List[Tuple[int, Dict[str, Any], np.ndarray]]] = {}
            for entry in pending:
                groups.setdefault(len(entry[2]), []).append(entry)
            for entries in groups.values():
                rows = np.vstack([entry[2] for entry in entries])
                try:
                    scores = _infer_model_scores(core, ens, mname, rows)
                except Exception as exc:
                    if len(entries) == 1:
                        idx, item, _ = entries[0]
                        item.update(status="error", reason=str(exc))
                        emit(idx, item)
                        continue
                    # No 0.5 placeholder: record the real outcome of each retry.
                    for idx, item, row in entries:
                        try:
                            score = _infer_model_scores(core, ens, mname, row.reshape(1, -1))[0]
                            emit_score(idx, item, score)
                        except Exception as row_exc:
                            item.update(status="error", reason=str(row_exc))
                            emit(idx, item)
                else:
                    for (idx, item, _), score in zip(entries, scores):
                        emit_score(idx, item, score)

    # Special pipeline models that own no feature view still need a score
    # column: the decision policy and the fusion policy are indexed by the
    # contract's ordered model list, so MalGraph has to be scored even though
    # it is not attached to any view.
    view_members = {name for members in ens.view_groups.values() for name in members}
    for mname in sorted(registered):
        if ens._model_types.get(mname) != "special" or mname in view_members:
            continue
        if selected_models is not None and mname not in selected_models:
            continue
        score_special_model(mname, "special")
    return results


def _format_model_result(
    core,
    pe_path: str,
    file_name: str,
    file_size: int,
    ens: MultiModelEnsemble,
    per_model: List[Dict[str, Any]],
    formatter,
) -> Dict[str, Any]:
    """The sole model decision/formatting adapter for all Web contracts."""
    policy, decision = decide_records(ens, per_model)
    by_name = {item["model"]: item for item in per_model}
    ok_results = [by_name[name] for name in ens._model_names
                  if name in by_name and by_name[name].get("status") == "ok"]
    if not ok_results:
        raise RuntimeError("no_valid_model_predictions")
    model_names = [item["model"] for item in ok_results]
    scores_arr = np.asarray([item["score"] for item in ok_results], dtype=np.float64).reshape(1, -1)
    if not np.isfinite(scores_arr).all():
        raise ValueError("non_finite_model_scores")
    preds_arr = (scores_arr > 0.5).astype(np.int64)
    ens_score_arr = decision.scores
    ens_pred_arr = decision.predictions
    row_decision = decision.rows[0]
    document = policy.document

    identifiers = core.compute_identifiers(pe_path)
    identifiers["FileName"] = file_name
    identifiers["FileSize"] = file_size
    from engine.packer_detector import detect_packer
    pack_info = detect_packer(pe_path)

    drift_ev = {
        "drift_evidence": np.zeros((1, 3)),
        "sample_drift_type": np.array(["none"], dtype=object),
        "anomaly_score": np.zeros(1),
        "is_drift_candidate": np.zeros(1, dtype=bool),
        "drift_status": "unavailable_partial_model_matrix",
    }
    # SDD's baseline refers to registry column indices. Compact/partial model
    # matrices cannot be scored against it without inventing missing scores.
    if model_names == list(ens._model_names):
        try:
            drift_ev.update(core._get_sdd_engine().score_samples(scores_arr))
            drift_ev["drift_status"] = "ok"
        except Exception:
            drift_ev["drift_status"] = "unavailable_sdd_error"  # Optional, not a vote.

    total_models = len(per_model)
    ok_count = len(ok_results)
    skipped_count = sum(item.get("status") == "skipped" for item in per_model)
    malicious_votes = int(preds_arr.sum())
    model_stats = {
        "TotalModels": total_models,
        "OkModels": ok_count,
        "SkippedModels": skipped_count,
        "ErrorModels": total_models - ok_count - skipped_count,
        "MaliciousVotes": malicious_votes,
        "BenignVotes": ok_count - malicious_votes,
        "AgreementRate": round(malicious_votes / ok_count, 4),
        "EnsembleScore": round(float(ens_score_arr[0]), 6),
        "EnsemblePred": int(ens_pred_arr[0]),
        "ScoreRange": [round(float(scores_arr.min()), 4), round(float(scores_arr.max()), 4)],
        "AggregationMethod": "equal_weight_mean" if len(set(document["weights"])) == 1 else "weighted_mean",
        # Report the boundary that actually decided this row: DecisionPolicy
        # applies CODEFENDER_DECISION_THRESHOLD on top of the document.
        "DecisionThreshold": row_decision.get("threshold", document["threshold"]),
        "DecisionComparator": document["comparator"],
        "AggregatedModels": row_decision["aggregated_models"],
        # ExcludedModels 报告的是**为什么**这个模型没投票：优先用记录里的 reason
        # （人可读，例如 "analysis failed" / "model_pipeline_skipped"），
        # 决策层给出的策略级排除（not_in_policy_allowlist 等）作为补充。
        "ExcludedModels": {
            **dict(row_decision["excluded_models"]),
            **{item["model"]: item.get("reason", item.get("status"))
               for item in per_model if item.get("status") != "ok"},
        },
        "PolicyFingerprint": policy.fingerprint,
        "SelectedModels": list(policy.model_names),
        "EffectiveWeights": row_decision["effective_weights"],
        "MissingModelPolicy": document["missing_model_policy"],
        "DecisionCoverage": row_decision["coverage"],
        "DecisionDegraded": row_decision["degraded"],
        "CalibrationProfileStatus": row_decision["calibration_profile_status"],
        "Calibrator": document["calibrator"],
        "DriftStatus": drift_ev["drift_status"],
        "RawEnsembleScore": float(decision.raw_scores[0]),
    }
    evidence = {
        "predictions": ens_pred_arr,
        "scores": ens_score_arr,
        "per_model_scores": scores_arr,
        "per_model_preds": preds_arr,
        "model_stats": model_stats,
        **drift_ev,
    }
    result = formatter(evidence, identifiers, pack_info, model_names)
    result["ScanResult"]["PerModelDetails"] = per_model
    return result
