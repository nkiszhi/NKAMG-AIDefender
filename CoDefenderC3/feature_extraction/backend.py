"""Candidate D/E-only backend dispatcher. Never used by main MalGraph."""
import os
from importlib.metadata import version


def current_backend():
    backend = os.environ.get("CODEFENDER_DISASM_BACKEND", "smda").strip().lower()
    if backend not in {"bn", "smda"}:
        raise ValueError(f"unsupported disassembly backend: {backend}")
    return backend


def backend_version(backend):
    if backend == "smda":
        from .backend_smda import _smda_import
        _smda_import()
        try:
            return version("smda")
        except Exception:
            import smda
            value = str(getattr(smda, "__version__", "unknown"))
            if value == "unknown":
                raise ValueError("cannot identify SMDA version")
            return value
    if backend == "bn":
        from .bn_runtime import ensure_binaryninja
        return str(ensure_binaryninja().core_version())
    raise ValueError(f"unsupported backend: {backend}")


def analysis_budget():
    """单样本分析预算（秒）——训练侧与服务侧必须用同一个值。

    服务端用 CODEFENDER_ANALYSIS_TIMEOUT（配 3600 上限），线上 ini 取 600。
    训练侧以前固定 180，于是"线上能算出 D/E、训练时被当成失败样本丢掉"的样本
    永远学不到 —— 训练集被系统性削掉了最难的那部分。
    两侧现在共用这一个定义。
    """
    cap = max(1, int(os.environ.get("CODEFENDER_ANALYSIS_TIMEOUT_MAX", "3600")))
    value = int(os.environ.get("CODEFENDER_ANALYSIS_TIMEOUT", "600"))
    return max(1, min(cap, value))


def analysis_config(backend):
    if backend == "smda":
        return {"backend": "intel", "addr_mode": "auto", "with_calls": False,
                "timeout": analysis_budget()}
    return {"analysis.mode": "basic", "analysis.linearSweep.autorun": True,
            "analysis.limits.maxFunctionSize": 262144, "with_calls": False}


def build_ir_for_features(path, backend=None):
    from dataclasses import replace
    backend = backend or current_backend()
    expected_version = backend_version(backend)
    if backend == "smda":
        from .backend_smda import build_ir
        ir = build_ir(path, with_calls=False)
    elif backend == "bn":
        from .backend_bn import build_ir_from_path
        ir = build_ir_from_path(path, analysis="basic", with_calls=False)
    else:
        raise ValueError(f"unsupported backend: {backend}")
    ir = replace(ir, backend=backend, backend_version=expected_version)
    ir.validate()
    return ir
