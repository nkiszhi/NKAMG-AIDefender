"""
FastAPI service for single-sample inference.

Run shared deployment (keeps main Web on container port 8000):
    python -m engine.serve

Standalone production contract (do NOT point unchanged Web at this):
    uvicorn engine.app:app --host 127.0.0.1 --port 18001

Main endpoint:
    POST /predict-single
    form-data:
      - file: uploaded PE sample
      - include_de: whether to extract D/E features via the selected SMDA/BN backend
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import time
import traceback
import uuid
import zipfile
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from threading import Event, Lock
from concurrent.futures import ProcessPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from fastapi import Body, FastAPI, File, HTTPException, Query, Request, UploadFile
from starlette.responses import JSONResponse

from engine.startup import configure_disassembly_backend

# Covers direct uvicorn production, development and Web-compatible entrypoints.
DISASM_BACKEND = configure_disassembly_backend()

import config
from feature_extraction.extract_feature import BinjaExtractor
from feature_extraction.unified import FeatureType, extract_feature
from models.ensemble import MultiModelEnsemble, _input_dtype
from engine.inference import compute_identifiers, _is_valid_pe
from engine.view_masking import apply_view_mask
from engine.web_result_formatter import format_scan_result
from engine.naming import name_for_hash_hit

# nkrepo 哈希库（SHA256 + MD5 预检）：scaner 目录入 sys.path 后顶层导入。
# 注意目录名用 scaner（非 scanner），避免与 scanner.py 模块同名遮蔽。
_SCANER_DIR = os.path.join(config.ROOT, "scaner")
if _SCANER_DIR not in sys.path:
    sys.path.insert(0, _SCANER_DIR)
import scanner as nkrepo_scanner  # noqa: E402  # 生产签名层共用这套扫描器（分片路由/归一化）
import staticinfo as nkrepo_staticinfo  # noqa: E402  # 生产签名层共用这套模糊哈希计算

try:
    import torch
except Exception:  # pragma: no cover
    torch = None


# ── 启动日志可见性 ───────────────────────────────────────────────
# uvicorn 只给 "uvicorn.*" 命名空间挂了 handler，root logger 默认无 handler；
# 于是 codefender.* 的 INFO 日志（[hashdb] … 签名库就绪 / 预检已禁用、模型加载等）
# 全部被丢弃（Python 的 lastResort 只兜 WARNING+），启动时看不到任何一行。
# 这里只给 "codefender" 命名空间挂一个 StreamHandler（不动 root / uvicorn 配置），
# 让这些启动日志在 uvicorn / supervisor / Docker 下都能看到。
_cf_logger = logging.getLogger("codefender")
if not _cf_logger.handlers:
    _cf_handler = logging.StreamHandler()
    _cf_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S"))
    _cf_logger.addHandler(_cf_handler)
    _cf_logger.setLevel(logging.INFO)
    _cf_logger.propagate = False   # 避免调用方另行 basicConfig 时重复输出


# ── 文件描述符上限 ──────────────────────────────────────────────
# 签名库分片是 WAL (journal_mode 持久写在文件头): 每个 SQLite 连接要占 2~3 个 fd
# (db / -wal / -shm)。一次 update-signatures 的 finalize 要扫过每族全部 dirty 分片
# (shard_count=256 × sha256/md5/fuzzy 三族) —— 该路径已改短连接 (见 scaner/scanner.py
# 的 _open_finalize_conn); 在线扫描的 LRU 池也已给退役连接加上限 (CODEFENDER_RETIRED_MAX,
# 见 scanner.py 的 _PoolConn / _evict_and_trim_locked)。这里再兜一层: 容器默认
# soft nofile=1024 太紧, 触顶时 SQLite 抛的是
# `OperationalError: unable to open database file`(SQLITE_CANTOPEN, 底层 EMFILE),
# 从报错完全看不出是 fd 不够。启动时把 soft 抬到 hard 允许的范围 (非 root 也能抬,
# 只要不超过 hard; 若容器 hard 被压到 <65536 则本调用失败, 需 docker run 显式
# 加 --ulimit nofile=65535:65535)。
def _raise_nofile_limit(target=65536):
    try:
        import resource
    except ImportError:            # 非 POSIX 平台
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        new_soft = target if hard == resource.RLIM_INFINITY else min(target, hard)
        if new_soft > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
            _cf_logger.info(
                "[startup] nofile 上限 %s -> %s (hard=%s)", soft, new_soft, hard)
    except Exception as exc:       # 平台/权限差异: 不因抬高失败而中断启动
        _cf_logger.warning("[startup] 抬高 nofile 上限失败(忽略): %s", exc)


_raise_nofile_limit()


RAW_LEN = 32768
INT_VIEWS = {"V1_byte", "V6_opcode_seq"}
FEATURE_DIMS = BinjaExtractor.feature_dims()
MAX_UPLOAD_BYTES = int(os.environ.get("CODEFENDER_MAX_UPLOAD_BYTES", 128 * 1024 * 1024))
MODEL_PATH = os.environ.get("CODEFENDER_MODEL_PATH", config.MODEL_PATH)

# 单样本处理超时（秒），/predict-single 超时返回 504，/predict-directory 超时跳过继续下一个
REQUEST_TIMEOUT = int(os.environ.get("CODEFENDER_REQUEST_TIMEOUT", 120))

MALGRAPH_ENABLED = True
MALGRAPH_BASE_DIR = os.path.join(config.ROOT, "models", "MalGraph_2022")
_MALGRAPH_CKPT_ENV = os.environ.get("CODEFENDER_MALGRAPH_CKPT", "").strip()
_MALGRAPH_VOCAB_ENV = os.environ.get("CODEFENDER_MALGRAPH_VOCAB", "").strip()
_MALGRAPH_MAX_VOCAB_ENV = os.environ.get("CODEFENDER_MALGRAPH_MAX_VOCAB_SIZE", "").strip()
MALGRAPH_PARAMS_FILE = os.environ.get("CODEFENDER_MALGRAPH_PARAMS_FILE", "").strip()
MALGRAPH_PARAMS_JSON = os.environ.get("CODEFENDER_MALGRAPH_PARAMS_JSON", "").strip()
MALGRAPH_DEVICE = os.environ.get("CODEFENDER_MALGRAPH_DEVICE", "cuda").strip() or "cuda"

# ── 推理设备（GPU 版镜像用）────────────────────────────────────────────
#   auto   : 有可用 CUDA 就用 GPU，否则 CPU（默认；CPU 镜像自动落到 CPU）
#   cuda   : 强制 GPU；CUDA 不可用时降级 CPU 并记警告
#   cuda:N : 指定卡号
#   cpu    : 纯 CPU —— 多进程 worker 多时用它，避免每个进程各占一份 CUDA 上下文
MODEL_DEVICE = (os.environ.get("CODEFENDER_MODEL_DEVICE", "auto").strip().lower()
                or "auto")
DEFAULT_MALGRAPH_PARAMS = {
    "gnn_type": "graphsage",
    "pool_type": "global_max_pool",
    "acfg_init_dims": 11,
    "cfg_filters": "128-128-128",
    "fcg_filters": "128-128-128",
    "number_classes": 2,
    "dropout_rate": 0.3,
    "ablation_models": "none",
}


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


DEFAULT_INCLUDE_DE = _env_bool("CODEFENDER_INCLUDE_DE", True)
MALGRAPH_ENABLED = _env_bool("CODEFENDER_ENABLE_MALGRAPH", MALGRAPH_ENABLED)

app = FastAPI(
    title="CoDefenderC3 Single-Sample API",
    version="1.0.0",
    description="Upload one PE sample and return per-model prediction results.",
)
# =============================================================================
#  生产加固模块 (items 1-7)
# =============================================================================

# 1. 探针分离：启动时间
_START_TIME = time.time()

# 2. 并发限制信号量
_SCAN_SEMAPHORE = asyncio.Semaphore(
    int(os.environ.get("CODEFENDER_MAX_CONCURRENT", 4))
)

# 3. 请求追踪中间件
@app.middleware("http")
async def _request_id_middleware(request: Request, call_next):
    req_id = str(uuid.uuid4())[:8]
    start_t = time.time()
    response = await call_next(request)
    elapsed_ms = round((time.time() - start_t) * 1000, 1)
    logging.info(
        "[%s] %s %s -> %d  %.1fms",
        req_id, request.method, request.url.path,
        response.status_code, elapsed_ms,
    )
    response.headers["X-Request-ID"] = req_id
    with _METRICS_LOCK:
        _METRICS["total_requests"] += 1
    return response

# 4. 运行时指标
_METRICS: Dict[str, Any] = {
    "total_requests": 0,
    "predict_single_ok": 0,
    "predict_single_error": 0,
    "predict_dir_ok": 0,
    "predict_dir_error": 0,
    "scan_files_total": 0,
    "scan_files_malicious": 0,
    "scan_files_benign": 0,
    "last_predict_ms": 0.0,
    "unhandled_errors": 0,
}
_METRICS_LOCK = Lock()

# 6. 全局异常处理器
@app.exception_handler(Exception)
async def _global_exception_handler(request: Request, exc: Exception):
    with _METRICS_LOCK:
        _METRICS["unhandled_errors"] += 1
    logging.error(
        "[UNHANDLED] %s %s -> %s: %s",
        request.method, request.url.path,
        type(exc).__name__, exc,
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "internal server error", "error_type": type(exc).__name__},
    )


_STATE_LOCK = Lock()
_ENSEMBLE: Optional[MultiModelEnsemble] = None
_EXTRACTOR: Optional[BinjaExtractor] = None
_MALGRAPH_RUNTIME: Optional[Dict[str, Any]] = None
_SDD_ENGINE: Optional[Any] = None


def _resolve_model_device() -> str:
    """解析推理设备。auto=有 CUDA 用 GPU；显式 cuda 但 CUDA 不可用则降级 CPU。"""
    want = MODEL_DEVICE
    if want in ("", "auto"):
        if torch is not None and torch.cuda.is_available():
            return "cuda"
        return "cpu"
    if want.startswith("cuda"):
        if torch is None or not torch.cuda.is_available():
            logging.getLogger("codefender.engine").warning(
                "[device] CODEFENDER_MODEL_DEVICE=%s 但 CUDA 不可用，降级 CPU", want)
            return "cpu"
        return want
    return want


def _move_ensemble_to_device(ens: MultiModelEnsemble) -> str:
    """把 ensemble 中的 torch 模型一次性搬到推理设备。

    推理路径用 `next(model.parameters()).device` 取设备，所以这里搬完即可自动生效；
    numpy 类模型（RF/GBDT/SVM/XGBoost）不受影响，仍在 CPU 上跑。
    """
    if torch is None:
        return "cpu"
    dev = _resolve_model_device()
    if dev == "cpu":
        logging.getLogger("codefender.engine").info("[device] 推理设备: CPU")
        return dev
    moved, failed = 0, []
    for name, m in (getattr(ens, "_models", {}) or {}).items():
        if isinstance(m, torch.nn.Module):
            try:
                m.to(torch.device(dev))
                m.eval()
                moved += 1
            except Exception as e:
                failed.append("%s:%s" % (name, e))
    log = logging.getLogger("codefender.engine")
    log.info("[device] 推理设备: %s（已迁移 %d 个 torch 模型）", dev, moved)
    if failed:
        log.warning("[device] 部分模型迁移失败: %s", failed[:5])
    return dev

def _load_ensemble() -> MultiModelEnsemble:
    global _ENSEMBLE
    if _ENSEMBLE is not None:
        return _ENSEMBLE

    with _STATE_LOCK:
        if _ENSEMBLE is not None:
            return _ENSEMBLE
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(f"model file not found: {MODEL_PATH}")
        _ENSEMBLE = MultiModelEnsemble.load(MODEL_PATH)
        try:
            _move_ensemble_to_device(_ENSEMBLE)
        except Exception as e:
            logging.getLogger("codefender.engine").warning(
                "[device] 模型迁移到 GPU 失败，继续用 CPU: %s", e)
        return _ENSEMBLE


def _get_sdd_engine():
    """Lazy-load SDDEngine (uncalibrated; score_samples returns zero drift evidence)."""
    global _SDD_ENGINE
    if _SDD_ENGINE is not None:
        return _SDD_ENGINE

    with _STATE_LOCK:
        if _SDD_ENGINE is not None:
            return _SDD_ENGINE

        from core.sdd_engine import SDDEngine
        ens = _load_ensemble()
        _SDD_ENGINE = SDDEngine(
            K=ens.K,
            perspective_groups=ens.perspective_groups(),
        )
        return _SDD_ENGINE


def _get_extractor() -> BinjaExtractor:
    global _EXTRACTOR
    if _EXTRACTOR is not None:
        return _EXTRACTOR

    with _STATE_LOCK:
        if _EXTRACTOR is None:
            _EXTRACTOR = BinjaExtractor()
        return _EXTRACTOR


def _load_malgraph_params() -> Dict[str, Any]:
    params: Dict[str, Any] = {}

    if MALGRAPH_PARAMS_FILE:
        if not os.path.exists(MALGRAPH_PARAMS_FILE):
            raise FileNotFoundError(f"MalGraph params file not found: {MALGRAPH_PARAMS_FILE}")
        with open(MALGRAPH_PARAMS_FILE, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise ValueError("MalGraph params file must be a JSON object")
        params.update(loaded)

    if MALGRAPH_PARAMS_JSON:
        loaded = json.loads(MALGRAPH_PARAMS_JSON)
        if not isinstance(loaded, dict):
            raise ValueError("CODEFENDER_MALGRAPH_PARAMS_JSON must be a JSON object")
        params.update(loaded)

    return params


def _resolve_malgraph_ckpt_path() -> str:
    if _MALGRAPH_CKPT_ENV:
        return _MALGRAPH_CKPT_ENV
    candidates = [
        os.path.join(MALGRAPH_BASE_DIR, "best_model.pt"),
        os.path.join(MALGRAPH_BASE_DIR, "saved", "best_model.pt"),
        os.path.join(MALGRAPH_BASE_DIR, "saved", "malgraph_best.pth"),
        os.path.join(MALGRAPH_BASE_DIR, "malgraph_best.pth"),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    # fallback for health message
    return candidates[0]


def _resolve_malgraph_vocab_path() -> str:
    if _MALGRAPH_VOCAB_ENV:
        return _MALGRAPH_VOCAB_ENV
    candidates = [
        os.path.join(MALGRAPH_BASE_DIR, "saved", "train_external_function_name_vocab.jsonl"),
        os.path.join(MALGRAPH_BASE_DIR, "train_external_function_name_vocab.jsonl"),
        os.path.join(MALGRAPH_BASE_DIR, "output", "train_external_function_name_vocab.jsonl"),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return candidates[0]


def _extract_state_dict(ckpt_obj: Any) -> Dict[str, Any]:
    """Return the tensor-bearing state dict from any supported checkpoint format.

    Accepted layouts (newest first):
      * ``{"model_state": {...}, "model_params": {...}, ...}``  (trained-checkpoint-v1)
      * ``{"state_dict": {...}}`` / ``{"model_state_dict": {...}}``
      * a bare state dict
    """
    if isinstance(ckpt_obj, dict):
        for key in ("model_state", "state_dict", "model_state_dict"):
            if key in ckpt_obj and isinstance(ckpt_obj[key], dict):
                state = ckpt_obj[key]
                break
        else:
            state = ckpt_obj
    else:
        raise ValueError("unsupported MalGraph checkpoint format")

    if not isinstance(state, dict) or not state:
        raise ValueError("empty/invalid MalGraph state dict")
    if not all(
        isinstance(k, str) and hasattr(v, "shape")
        for k, v in state.items()
    ):
        raise ValueError(
            "MalGraph state dict contains non-tensor entries; "
            "checkpoint layout is not a bare state dict"
        )

    # DataParallel checkpoints may prefix params with 'module.'
    if any(isinstance(k, str) and k.startswith("module.") for k in state):
        state = {
            (k[7:] if isinstance(k, str) and k.startswith("module.") else k): v
            for k, v in state.items()
        }
    return state


def _extract_checkpoint_model_params(ckpt_obj: Any) -> Dict[str, Any]:
    """Read hyper-parameters frozen into a trained checkpoint, if present.

    ``pool_type`` cannot be inferred from state-dict shapes, so relying on the
    in-checkpoint record is the only way to avoid a silent max/mean mismatch.
    Explicit CODEFENDER_MALGRAPH_PARAMS_* settings still win (applied later).
    """
    if not isinstance(ckpt_obj, dict):
        return {}
    raw = ckpt_obj.get("model_params")
    if not isinstance(raw, dict):
        return {}
    allowed = {
        "gnn_type", "pool_type", "acfg_init_dims", "cfg_filters",
        "fcg_filters", "number_classes", "dropout_rate", "ablation_models",
    }
    return {k: v for k, v in raw.items() if k in allowed}


def _infer_malgraph_params_from_state(state: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[int]]:
    params = dict(DEFAULT_MALGRAPH_PARAMS)

    key_has_lin_l = any(".lin_l.weight" in k for k in state.keys() if isinstance(k, str))
    params["gnn_type"] = "graphsage" if key_has_lin_l else "gcn"

    def _infer_filters(prefix: str, gnn_type: str) -> Tuple[Optional[int], List[int]]:
        if gnn_type == "graphsage":
            pat = re.compile(rf"^{re.escape(prefix)}\.(\d+)\.lin_l\.weight$")
            suffix = ".lin_l.weight"
        else:
            pat = re.compile(rf"^{re.escape(prefix)}\.(\d+)\.lin\.weight$")
            suffix = ".lin.weight"

        idx_to_key = {}
        for k in state.keys():
            if not isinstance(k, str):
                continue
            m = pat.match(k)
            if m:
                idx_to_key[int(m.group(1))] = k

        if not idx_to_key:
            # fallback: scan by suffix
            for k in state.keys():
                if isinstance(k, str) and k.startswith(prefix + ".") and k.endswith(suffix):
                    parts = k.split(".")
                    if len(parts) >= 4 and parts[1].isdigit():
                        idx_to_key[int(parts[1])] = k

        if not idx_to_key:
            return None, []

        init_dim = None
        outs: List[int] = []
        for i in sorted(idx_to_key.keys()):
            w = state[idx_to_key[i]]
            if not hasattr(w, "shape") or len(getattr(w, "shape", [])) < 2:
                continue
            out_dim = int(w.shape[0])
            in_dim = int(w.shape[1])
            if init_dim is None:
                init_dim = in_dim
            outs.append(out_dim)
        return init_dim, outs

    cfg_init, cfg_outs = _infer_filters("cfg_conv_layers", params["gnn_type"])
    if cfg_init is not None:
        params["acfg_init_dims"] = int(cfg_init)
    if cfg_outs:
        params["cfg_filters"] = "-".join(str(x) for x in cfg_outs)

    _, fcg_outs = _infer_filters("fcg_conv_layers", params["gnn_type"])
    if fcg_outs:
        params["fcg_filters"] = "-".join(str(x) for x in fcg_outs)

    # No parameter in state dict can reveal pooling type reliably; keep default.

    inferred_vocab_size = None
    emb = state.get("external_embedding_layer.weight")
    if hasattr(emb, "shape") and len(getattr(emb, "shape", [])) >= 2:
        inferred_vocab_size = int(emb.shape[0]) - 2

    return params, inferred_vocab_size


def _load_malgraph_runtime() -> Dict[str, Any]:
    global _MALGRAPH_RUNTIME
    if _MALGRAPH_RUNTIME is not None:
        return _MALGRAPH_RUNTIME

    if not MALGRAPH_ENABLED:
        raise RuntimeError("MalGraph disabled by CODEFENDER_ENABLE_MALGRAPH")
    if torch is None:
        raise RuntimeError("torch is not available")
    ckpt_path = _resolve_malgraph_ckpt_path()
    vocab_path = _resolve_malgraph_vocab_path()
    if not os.path.exists(ckpt_path):
        raise FileNotFoundError(f"MalGraph checkpoint not found: {ckpt_path}")
    if not os.path.exists(vocab_path):
        raise FileNotFoundError(f"MalGraph vocab file not found: {vocab_path}")

    with _STATE_LOCK:
        if _MALGRAPH_RUNTIME is not None:
            return _MALGRAPH_RUNTIME

        from models.MalGraph_2022.ParameterClasses import ModelParams
        from models.MalGraph_2022.Vocabulary import Vocab
        from models.MalGraph_2022.malgraph import HierarchicalGraphNeuralNetwork

        ckpt = torch.load(ckpt_path, map_location="cpu", weights_only=False)
        state = _extract_state_dict(ckpt)
        inferred_params, inferred_vocab_size = _infer_malgraph_params_from_state(state)
        # Checkpoint-frozen params (notably pool_type) first; explicit env wins.
        inferred_params.update(_extract_checkpoint_model_params(ckpt))
        user_params = _load_malgraph_params()
        inferred_params.update(user_params)
        params_dict = inferred_params

        if _MALGRAPH_MAX_VOCAB_ENV:
            vocab_max_size = int(_MALGRAPH_MAX_VOCAB_ENV)
        elif inferred_vocab_size is not None and inferred_vocab_size > 0:
            vocab_max_size = inferred_vocab_size
        else:
            vocab_max_size = 10000

        model_params = ModelParams(**params_dict)
        vocab = Vocab(freq_file=vocab_path, max_vocab_size=vocab_max_size)
        logger = logging.getLogger("codefender.malgraph")

        model = HierarchicalGraphNeuralNetwork(
            model_params=model_params,
            external_vocab=vocab,
            global_log=logger,
        )
        missing, unexpected = model.load_state_dict(state, strict=False)
        if missing or unexpected:
            raise RuntimeError(
                "MalGraph checkpoint mismatch: missing=%d unexpected=%d "
                "(refusing to score with partially initialised weights)"
                % (len(missing), len(unexpected))
            )

        req_dev = MALGRAPH_DEVICE.lower()
        if req_dev.startswith("cuda") and not torch.cuda.is_available():
            device = torch.device("cpu")
        else:
            device = torch.device(req_dev)
        model = model.to(device)
        model.eval()

        _MALGRAPH_RUNTIME = {
            "model": model,
            "device": device,
            "params": params_dict,
            "vocab_max_size": vocab_max_size,
            "checkpoint_path": ckpt_path,
            "vocab_path": vocab_path,
            "missing_keys": list(missing),
            "unexpected_keys": list(unexpected),
        }
        return _MALGRAPH_RUNTIME


def _predict_malgraph_single(pe_path: str, sample=None) -> Tuple[int, float, Dict[str, Any]]:
    runtime = _load_malgraph_runtime()

    from torch_geometric.data import Batch, Data
    if sample is None:
        from models.MalGraph_2022.utils import extract_cfg_and_fcg
        sample = extract_cfg_and_fcg(pe_path, vocab_dict={})
    if not sample:
        raise RuntimeError("MalGraph feature extraction failed")

    acfg_list = sample.get("acfg_list", [])
    if not acfg_list:
        raise RuntimeError("MalGraph no ACFG extracted")

    pyg_graphs = []
    for one_acfg in acfg_list:
        block_features = one_acfg.get("block_features", [])
        block_edges = one_acfg.get("block_edges", [[], []])

        x = torch.tensor(block_features, dtype=torch.float32)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        if x.numel() == 0:
            x = torch.zeros((1, 11), dtype=torch.float32)

        edge_index = torch.tensor(block_edges, dtype=torch.long)
        if edge_index.ndim != 2 or edge_index.shape[0] != 2:
            edge_index = torch.zeros((2, 0), dtype=torch.long)

        pyg_graphs.append(Data(x=x, edge_index=edge_index))

    if not pyg_graphs:
        raise RuntimeError("MalGraph no valid function graph")

    local_batch = Batch.from_data_list(pyg_graphs).to(runtime["device"])
    local_count = len(pyg_graphs)

    all_names = sample.get("function_names", [])
    external_names = all_names[local_count:] if len(all_names) >= local_count else []
    function_edges = sample.get("function_edges", [[], []])
    if not isinstance(function_edges, list) or len(function_edges) != 2:
        function_edges = [[], []]

    model = runtime["model"]
    with torch.no_grad():
        out = model(
            real_local_batch=local_batch,
            real_bt_positions=[0, local_count],
            bt_external_names=[external_names],
            bt_all_function_edges=[function_edges],
            local_device=runtime["device"],
        )

    score = float(out.reshape(-1)[0].detach().cpu().item())
    pred = int(score > 0.5)
    meta = {
        "local_functions": local_count,
        "external_functions": len(external_names),
        "fcg_edges": len(function_edges[0]) if function_edges else 0,
        "checkpoint": runtime.get("checkpoint_path", ""),
        "vocab": runtime.get("vocab_path", ""),
    }
    return pred, score, meta


def _to_numpy_1d(x: Any, dtype: np.dtype) -> np.ndarray:
    arr = np.asarray(x).reshape(-1)
    return arr.astype(dtype, copy=False)


def _coerce_row_dim(row: np.ndarray, expected_dim: Optional[int]) -> Tuple[np.ndarray, Optional[str]]:
    if expected_dim is None or expected_dim <= 0:
        return row, None
    got = int(row.shape[0])
    if got == expected_dim:
        return row, None
    if got < expected_dim:
        out = np.zeros(expected_dim, dtype=row.dtype)
        out[:got] = row
        return out, f"padded_to_expected_dim:{got}->{expected_dim}"
    return row[:expected_dim], f"truncated_to_expected_dim:{got}->{expected_dim}"


def _expected_dim_for_model(ens: MultiModelEnsemble, model_name: str) -> Optional[int]:
    # noqa: SLF001 - reading ensemble internal attributes
    contract = getattr(ens, "_input_contract", None)
    if contract is not None:
        return contract.feature_contract.view_dimension(contract.spec(model_name)["view"])
    model = ens._models.get(model_name)
    mtype = ens._model_types.get(model_name, "unknown")

    if model is not None and mtype == "numpy":
        nfi = getattr(model, "n_features_in_", None)
        if nfi is not None:
            try:
                d = int(nfi)
                if d > 0:
                    return d
            except Exception:
                pass

    kwargs = ens._actual_kwargs.get(model_name, {})  # noqa: SLF001
    if isinstance(kwargs, dict):
        in_dim = kwargs.get("input_dim")
        if in_dim is not None:
            try:
                d = int(in_dim)
                if d > 0:
                    return d
            except Exception:
                pass

    # B-fix: torch 模型 kwargs 未写 input_dim 时（如图模型），从第一个
    # nn.Linear 的 in_features 推导期望维度 —— 让 _coerce_row_dim 的
    # 截断/拒绝有据可依，而不是放行任意维度的回退特征。
    if model is not None and mtype == "pytorch":
        try:
            import torch as _torch
            first_linear = next(
                m for m in model.modules()
                if isinstance(m, _torch.nn.Linear)
            )
            d = int(first_linear.in_features)
            if d > 0:
                return d
        except Exception:
            pass
    return None


def _infer_expected_view_dims(ens: MultiModelEnsemble) -> Dict[str, int]:
    """推断每个视角的期望输入维度。

    优先级（2026-10-29 修正）：
      ① V1_byte → RAW_LEN：字节视图长度由视图构造器固定（np.zeros(RAW_LEN)），
         与模型内部结构无关。此前用「第一个 nn.Linear 的 in_features」推断，
         MalConv 的 fc1.in_features = 128（其实是卷积核数）→ 视图被截成 128
         字节，kernel=500 的卷积直接报错。
      ② 有显式特征定义的视角 → 特征维度之和（即训练时的维度）。
         同理，IMCFN 的 classifier.in_features = 25088、InceptionV3 的 fc = 2048
         都不是图像视图的输入维度，会把 V8_color 截成 25088 → reshape 失败。
      ③ 其余视角（EMBER 切片）→ 才从模型内部推断。
    """
    contract = getattr(ens, "_input_contract", None)
    if contract is not None:
        return {v: contract.feature_contract.view_dimension(v) for v in ens.view_groups}
    dims: Dict[str, int] = {}

    for vname, model_names in ens.view_groups.items():
        if vname == "V1_byte":
            dims[vname] = RAW_LEN
            continue

        cfg = config.VIEW_GROUPS.get(vname, {})
        binja_ids = list(cfg.get("binja_features", []))
        if binja_ids:
            fallback = 0
            for fid in binja_ids:
                fallback += int(FEATURE_DIMS.get(fid, 0))
            if fallback > 0:
                dims[vname] = fallback
                continue

        cand: List[int] = []
        for mname in model_names:
            d = _expected_dim_for_model(ens, mname)
            if d is not None and d > 0:
                cand.append(d)
        if cand:
            dims[vname] = Counter(cand).most_common(1)[0][0]

    return dims


def _build_ember_view(
    ember_full: np.ndarray,
    ember_ranges: Dict[str, Tuple[int, int]],
    range_names: List[str],
) -> Optional[np.ndarray]:
    names = list(ember_ranges.keys()) if range_names == ["__ALL__"] else range_names
    parts: List[np.ndarray] = []
    dim = ember_full.shape[0]
    for rn in names:
        if rn not in ember_ranges:
            continue
        lo, hi = ember_ranges[rn]
        if lo < dim:
            parts.append(ember_full[lo:min(hi, dim)])
    if not parts:
        return None
    return np.concatenate(parts).astype(np.float32, copy=False)


def _extract_views_for_single_sample(
    pe_path: str,
    required_views: List[str],
    include_de: bool,
    expected_view_dims: Optional[Dict[str, int]] = None,
    extracted_features=None,
    input_contract=None,
) -> Tuple[Dict[str, np.ndarray], Dict[str, Dict[str, Any]]]:
    if input_contract is not None:
        views = input_contract.transform_features(extracted_features, required_views)
        return views, {v: {"status": "ok", "source": "contract_bound_features",
                          "input_fingerprint": input_contract.fingerprint} for v in views}
    ext = _get_extractor()
    feats = {}
    view_meta: Dict[str, Dict[str, Any]] = {}

    try:
        feats.update(ext.extract_fast(pe_path) if extracted_features is None else extracted_features)
    except Exception as e:
        raise RuntimeError(f"extract_fast failed: {e}") from e

    de_status = "skipped"
    if include_de and extracted_features is None:
        try:
            feats.update(ext.extract_de_only(pe_path))
            de_status = "ok"
        except Exception as e:
            de_status = f"failed: {e}"

    with open(pe_path, "rb") as f:
        raw_bytes = f.read(RAW_LEN)

    ember_full: Optional[np.ndarray] = None
    ember_ranges: Optional[Dict[str, Tuple[int, int]]] = None

    def ensure_ember_full() -> np.ndarray:
        nonlocal ember_full, ember_ranges
        if ember_full is None:
            tensor = extract_feature(pe_path, FeatureType.EMBER_FULL)
            if hasattr(tensor, "detach"):
                ember_full = tensor.detach().cpu().numpy().astype(np.float32, copy=False).reshape(-1)
            else:
                ember_full = np.asarray(tensor, dtype=np.float32).reshape(-1)
            ember_ranges = config.get_ember_ranges(len(ember_full))
        return ember_full

    views: Dict[str, np.ndarray] = {}

    for vn in required_views:
        cfg = config.VIEW_GROUPS.get(vn, {})
        binja_ids = list(cfg.get("binja_features", []))
        expected_dim = (expected_view_dims or {}).get(vn)
        row: Optional[np.ndarray] = None
        source = ""
        reason = ""
        de_blocked = False

        if vn == "V1_byte":
            row_i = np.zeros(RAW_LEN, dtype=np.int32)
            if "B01" in feats:
                src = _to_numpy_1d(feats["B01"], np.int32)[:RAW_LEN]
                row_i[: len(src)] = src
            else:
                raw_arr = np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.int32, copy=False)
                row_i[: len(raw_arr)] = raw_arr
            row = row_i
            source = "binja:B01/raw_fallback"
        elif binja_ids:
            available_ids = [fid for fid in binja_ids if fid in feats]
            missing_ids = [fid for fid in binja_ids if fid not in feats]
            if available_ids:
                dtype = np.int32 if vn in INT_VIEWS else np.float32
                parts = [_to_numpy_1d(feats[fid], dtype) for fid in available_ids]
                parts, masked_ids = apply_view_mask(vn, available_ids, parts)
                row = np.concatenate(parts)
                source = f"binja:{','.join(available_ids)}"
                if missing_ids:
                    reason = f"partial_binja_features_missing:{','.join(missing_ids)}"
                if masked_ids:
                    source += f"+masked({','.join(masked_ids)})"
                    reason = (f"{reason}; " if reason else "") + f"masked_hashed_features:{','.join(masked_ids)}"
            else:
                reason = f"missing_binja_features:{','.join(missing_ids)}"
                if (not include_de or extracted_features is not None) and any(fid.startswith(("D", "E")) for fid in missing_ids):
                    reason += "; hint=include_de=true"
                    # B-fix: include_de=false 时 D/E 视角整体缺失 → 禁止任何回退
                    # （否则 EMBER 切片会伪造维度不符的特征行，喂给模型必然报错
                    #   或产出垃圾分数）。标记 de_blocked，下方回退分支直接跳过。
                    de_blocked = True

        if row is None and "ember_ranges" in cfg and not de_blocked:
            try:
                full = ensure_ember_full()
                ranges = ember_ranges or config.get_ember_ranges(len(full))
                range_names = cfg.get("ember_ranges", [])
                ember_row = _build_ember_view(full, ranges, range_names)
                if ember_row is not None:
                    # For mixed views (both binja+ember defined), only use ember
                    # fallback when model-expected dim matches the ember slice dim.
                    if binja_ids and expected_dim is not None and ember_row.shape[0] != expected_dim:
                        if not reason:
                            reason = (
                                "ember_fallback_dim_mismatch:"
                                f"{ember_row.shape[0]}!=expected_{expected_dim}"
                            )
                    else:
                        row = ember_row
                        source = f"ember:{','.join(range_names)}"
                elif not reason:
                    reason = "empty_ember_slice"
            except Exception as e:
                if not reason:
                    reason = f"ember_extract_failed:{e}"

        if row is None and not reason:
            reason = "no_feature_path_for_view"

        if row is not None:
            row, dim_note = _coerce_row_dim(row.reshape(-1), expected_dim)
            if dim_note:
                reason = f"{reason}; {dim_note}" if reason else dim_note
            views[vn] = row.reshape(1, -1)
            meta = {
                "status": "ok",
                "source": source,
                "shape": list(views[vn].shape),
            }
            if expected_dim is not None:
                meta["expected_dim"] = expected_dim
            if reason:
                meta["note"] = reason
            view_meta[vn] = meta
        else:
            view_meta[vn] = {
                "status": "missing",
                "reason": reason,
            }

    view_meta["_de_feature_extraction"] = {"status": de_status}
    return views, view_meta


def _extract_single_sample_wrapper(args):
    """
    Module-level wrapper function for ProcessPoolExecutor to extract features for a single sample.
    This must be at module level (not nested) for pickling by ProcessPoolExecutor.
    """
    idx, pe_path, required_views, include_de, expected_view_dims = args
    try:
        views, view_meta = _extract_views_for_single_sample(
            pe_path=pe_path,
            required_views=required_views,
            include_de=include_de,
            expected_view_dims=expected_view_dims,
        )
        return idx, views, view_meta, None
    except Exception as e:
        # Return error information for failed samples
        return idx, None, None, str(e)


def _extract_views_for_batch(
    pe_paths: List[str],
    required_views: List[str],
    include_de: bool,
    expected_view_dims: Optional[Dict[str, int]] = None,
) -> Dict[int, Tuple[Dict[str, np.ndarray], Dict[str, Dict[str, Any]]]]:
    """
    Extract features from multiple PE samples in parallel using ProcessPoolExecutor.
    
    Args:
        pe_paths: List of PE file paths to process
        required_views: List of view names to extract
        include_de: Whether to extract D/E features (BinaryNinja disassembly/graph)
        expected_view_dims: Optional dict mapping view names to expected dimensions
    
    Returns:
        Dict mapping sample indices to tuples of (views_dict, view_meta_dict).
        Failed samples are excluded from the result.
    """
    if not pe_paths:
        return {}
    
    # Determine optimal worker count
    max_workers = min(len(pe_paths), os.cpu_count() or 32)
    
    results: Dict[int, Tuple[Dict[str, np.ndarray], Dict[str, Dict[str, Any]]]] = {}
    
    # Use ProcessPoolExecutor for parallel feature extraction
    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        # Create tasks with indices and all required parameters
        tasks = [(i, path, required_views, include_de, expected_view_dims) 
                 for i, path in enumerate(pe_paths)]
        
        # Execute parallel extraction
        for idx, views, view_meta, error in executor.map(_extract_single_sample_wrapper, tasks):
            if error is None:
                # Successful extraction
                results[idx] = (views, view_meta)
            else:
                # Failed extraction - log but continue with other samples
                logging.warning(
                    "[batch_feature_extraction] Sample %d (%s) failed: %s",
                    idx,
                    pe_paths[idx] if idx < len(pe_paths) else "unknown",
                    error,
                )
    
    return results


def _predict_per_model(
    ens: MultiModelEnsemble,
    views: Dict[str, np.ndarray],
    view_meta: Optional[Dict[str, Dict[str, Any]]] = None,
    pe_path: Optional[str] = None,
    include_de: bool = True,
    selected_models=None,
    malgraph_sample=None,
    on_result=None,
) -> List[Dict[str, Any]]:
    # The same real-row inference/status adapter serves single and batch scans.
    from engine import prediction_policy
    callbacks = (lambda idx,item: on_result(dict(item))) if on_result else None
    values = prediction_policy._predict_per_model_batch(
        sys.modules[__name__], ens, {0:(views,view_meta or {})}, [pe_path], include_de,
        malgraph_samples={0:malgraph_sample} if malgraph_sample is not None else None,
        on_result=callbacks, selected_models=selected_models,
    )
    return values[0]



# =============================================================================
#  5. MD5 校验工具函数
# =============================================================================

def _file_md5(path: str) -> str:
    """计算文件 MD5 哈希，用于模型完整性校验。"""
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# =============================================================================
#  7. 临时文件安全清理
# =============================================================================

@contextmanager
def _tmp_upload(suffix: str = ".bin"):
    """安全临时文件上下文管理器，确保异常路径下也能清理。"""
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    try:
        yield path
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# =============================================================================
#  生产签名层（黑名单 + 白名单）
#  ---------------------------------------------------------------------------
#  旧的 nkrepo 哈希库（SHA256/MD5/fuzzy 三族，落在 CODEFENDER_HASH_DB_DIR 下）
#  已整体退役：运行期唯一的签名来源是生产签名卷（engine/signature_runtime.py），
#  CODEFENDER_HASH_DB_DIR 现在只作首次初始化的种子目录。
# =============================================================================

def _engine_mode() -> str:
    """当前检测链路形态 —— 一句话回答"预检到底生效没有"。

    model_only    : 没有可用的生产签名卷（开发入口 / 卷缺失已降级 / 预检被关闭）
    hash_db+model : 生产签名卷就绪，黑白库预检生效
    """
    from engine import signature_runtime
    return signature_runtime.state()["mode"]


def _hash_db_state() -> Dict[str, Any]:
    """签名层运行时状态（/health、/metrics、/admin/config 共用同一口径）。"""
    from engine import signature_runtime
    return signature_runtime.state()


def _log_engine_context(log) -> None:
    """启动横幅：档位 / 覆盖文件是否生效 / 签名层要求。

    这三个值决定"当前进程到底跑什么形态"，是排查"配置没生效"的第一现场。
    """
    log.info("[startup] 环境档位=%s 运行时覆盖文件=%s%s",
             config.ENV_PROFILE,
             "启用" if config.RUNTIME_CFG_FILE_ENABLED else "禁用",
             (f"（{config.RUNTIME_CFG_DISABLED_REASON}）"
              if config.RUNTIME_CFG_DISABLED_REASON else ""))
    if getattr(config, "RUNTIME_CFG_SKIPPED", False):
        log.warning("[startup] ⚠ 发现 %s，但当前档位不加载它 → 已忽略（生产档位特征，"
                    "避免开发期开关被带进容器）。要生效请用环境变量。",
                    config.RUNTIME_CFG_FILE)
    if getattr(config, "RUNTIME_CFG_APPLIED", None):
        log.warning("[startup] ⚠ 已按 %s 覆盖配置: %s（开发档位特征；生产请改用环境变量）",
                    config.RUNTIME_CFG_FILE, config.RUNTIME_CFG_APPLIED)
    if getattr(config, "RUNTIME_CFG_ERROR", ""):
        log.error("[startup] runtime_config.json 解析失败，该文件已被整份忽略: %s",
                  config.RUNTIME_CFG_ERROR)
    log.info("[startup] 签名层要求=%s", "硬要求（生产签名卷缺失或损坏即拒绝启动）"
             if config.REQUIRE_HASH_DB else "允许降级为无签名预检（纯模型）")


_log_engine_context(logging.getLogger("codefender.engine"))


def _build_hash_hit_result(md5_hex: str, sha256_hex: str, crc32: str,
                           file_name: str, file_size: int, hit: dict, source: str) -> Dict[str, Any]:
    """组装哈希命中结果：结构与 format_scan_result 完全同构，仅扩展 Source / HashMatch。"""
    return {
        "MD5": md5_hex, "SHA256": sha256_hex, "CRC32": crc32,
        "FileName": file_name, "FileSize": file_size,
        "Status": 1, "StatusLabel": name_for_hash_hit(source, hit.get("fuzzy_type")),
        "IsMalicious": True, "Score": 1.0,
        "Source": source,
        "ScanResult": {
            "Packed": {"IsPacked": False, "PackerName": "", "IsArchive": False, "ArchiveName": ""},
            "PerModelScores": {}, "PerModelPreds": {},
            "DriftEvidence": {"surface": 0.0, "structure": 0.0, "global": 0.0},
            "SampleDriftType": "normal", "AnomalyScore": 0.0, "IsDriftCandidate": False,
            # Do not expose stored name/size. fuzzy_type identifies the actual
            # match; its associated sha256 does not imply an exact SHA256 hit.
            # TLSH/SSDeep names are Suspicious; numeric hash-hit fields stay unchanged.
            "HashMatch": {k: v for k, v in hit.items() if k not in ("name", "size")},
        },
    }


# =============================================================================
#  Endpoints: 探针 / 指标
# =============================================================================

# 1. 存活探针（不碰模型）
@app.get("/livez")
def livez() -> Dict[str, Any]:
    """存活探针：只检查进程是否存活，不接触模型。"""
    uptime_sec = int(time.time() - _START_TIME)
    return {
        "alive": True,
        "uptime_sec": uptime_sec,
        "uptime_human": datetime.utcfromtimestamp(uptime_sec).strftime("%H:%M:%S"),
    }


# 1. 就绪探针（检查模型是否已加载）
@app.get("/readyz")
def readyz():
    """就绪探针：检查模型是否已加载并可服务。"""
    if _ENSEMBLE is None:
        return JSONResponse(
            status_code=503,
            content={
                "ready": False,
                "reason": "model not loaded",
                "model_path": MODEL_PATH,
            },
        )
    return {
        "ready": True,
        "model_count": _ENSEMBLE.K,
        "view_count": _ENSEMBLE.V,
    }


# 4. 运行时指标端点
@app.get("/metrics")
def metrics() -> Dict[str, Any]:
    """Prometheus 兼容的运行时指标端点。"""
    with _METRICS_LOCK:
        m = dict(_METRICS)
    m["uptime_sec"] = int(time.time() - _START_TIME)
    m["models_loaded"] = bool(_ENSEMBLE)
    if _ENSEMBLE:
        m["model_count"] = _ENSEMBLE.K
    # 签名层状态（与 /health 同口径）
    _hdb = _hash_db_state()
    m["hash_db_enabled"] = _hdb["enabled"]
    m["hash_db_mode"] = _hdb["mode"]
    m["signature_volume"] = _hdb["volume"]
    m["allowlist_enabled"] = _hdb["allowlist_enabled"]
    m["black_version"] = _hdb["black_version"]
    m["white_version"] = _hdb["white_version"]
    return m


@app.get("/health")
def health() -> Dict[str, Any]:
    try:
        ens = _load_ensemble()
        # 5. 模型 MD5 完整性校验
        model_md5 = ""
        if os.path.exists(MODEL_PATH):
            try:
                model_md5 = _file_md5(MODEL_PATH)
            except OSError:
                model_md5 = "read_error"

        hdb = _hash_db_state()
        base = {
            "status": "ok",
            # pid / started_at：判断"配置改完没生效"的第一现场证据 —— 重启后这两个
            # 值必须变化。若不变，说明你改的配置根本没进到这个进程（端口被旧进程占着、
            # 或者重启的是别的东西）。
            "pid": os.getpid(),
            "started_at": datetime.fromtimestamp(_START_TIME).strftime("%Y-%m-%d %H:%M:%S"),
            # env=dev 是本机开发档位（可读写 runtime_config.json），prod 是容器/生产档位
            # （覆盖文件被忽略）。engine_mode 一眼回答"预检到底生效没有"。
            "env": config.ENV_PROFILE,
            "engine_mode": hdb["mode"],
            "disasm_backend": DISASM_BACKEND,
            "runtime_cfg_file": config.RUNTIME_CFG_FILE,
            "runtime_cfg_file_enabled": config.RUNTIME_CFG_FILE_ENABLED,
            "runtime_cfg_disabled_reason": config.RUNTIME_CFG_DISABLED_REASON,
            "runtime_cfg_applied": list(getattr(config, "RUNTIME_CFG_APPLIED", [])),
            "runtime_cfg_error": getattr(config, "RUNTIME_CFG_ERROR", ""),
            "require_hash_db": bool(config.REQUIRE_HASH_DB),
            "model_path": MODEL_PATH,
            "model_md5": model_md5,
            "model_count": ens.K,
            "view_count": ens.V,
            "views": list(ens.view_groups.keys()),
            "malgraph": {
                "enabled": MALGRAPH_ENABLED,
                "checkpoint": _resolve_malgraph_ckpt_path(),
                "vocab": _resolve_malgraph_vocab_path(),
            },
            # 过滤引擎（四级哈希签名库预检）实际状态：不接受日志即可确认开关是否生效
            # enabled=False → 三库恒为 None 且 count 全为 null，所有样本走模型。
            "hash_db": hdb,
        }
        if MALGRAPH_ENABLED:
            try:
                rt = _load_malgraph_runtime()
                base["malgraph"]["status"] = "ready"
                base["malgraph"]["device"] = str(rt["device"])
                base["malgraph"]["params"] = rt.get("params", {})
                base["malgraph"]["vocab_max_size"] = rt.get("vocab_max_size")
                base["malgraph"]["missing_keys"] = rt.get("missing_keys", [])
                base["malgraph"]["unexpected_keys"] = rt.get("unexpected_keys", [])
            except Exception as e:
                base["malgraph"]["status"] = "not_ready"
                base["malgraph"]["reason"] = str(e)
        return base
    except Exception as e:
        return {
            "status": "error",
            "model_path": MODEL_PATH,
            "reason": str(e),
        }


# ──────────────────────────────────────────────────────────────────
# 病毒库信息查询
# ──────────────────────────────────────────────────────────────────

@app.get("/model-info")
def model_info() -> Dict[str, Any]:
    """返回当前病毒库/集成模型的完整档案信息。"""
    result: Dict[str, Any] = {}
    try:
        st = os.stat(MODEL_PATH)
        model_md5 = ""
        try:
            model_md5 = _file_md5(MODEL_PATH)
        except OSError:
            model_md5 = "read_error"
        result["file"] = {
            "path": MODEL_PATH,
            "size_bytes": st.st_size,
            "size_mb": round(st.st_size / (1024 * 1024), 2),
            "last_modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
            "md5": model_md5,
        }
    except OSError:
        result["file"] = {"path": MODEL_PATH, "status": "not_found"}
    if _ENSEMBLE is None:
        result["status"] = "not_loaded"
        return result
    ens = _ENSEMBLE
    result["status"] = "loaded"
    try:
        result["ensemble"] = {"model_count": ens.K, "view_count": ens.V}
        models: List[Dict[str, Any]] = []
        for mname in ens._model_names:
            mtype = ens._model_types.get(mname, "unknown")
            model_obj = ens._models.get(mname)
            models.append({"name": mname, "type": mtype, "loaded": model_obj is not None})
        result["models"] = models
        views: Dict[str, Any] = {}
        for vname, mnames in ens.view_groups.items():
            vg_cfg = config.VIEW_GROUPS.get(vname, {})
            views[vname] = {
                "label": vg_cfg.get("label", vname),
                "attck": vg_cfg.get("attck", ""),
                "models": mnames,
                "indices": ens._view_indices.get(vname, []),
            }
        result["views"] = views
        result["sdd"] = {"initialized": _SDD_ENGINE is not None}
        result["malgraph"] = {"enabled": MALGRAPH_ENABLED}
        if MALGRAPH_ENABLED:
            result["malgraph"]["checkpoint"] = _resolve_malgraph_ckpt_path()
            result["malgraph"]["vocab"] = _resolve_malgraph_vocab_path()
            result["malgraph"]["loaded"] = _MALGRAPH_RUNTIME is not None
    except Exception:
        logging.error("model-info build failed:\n%s", traceback.format_exc())
        raise HTTPException(
            status_code=500,
            detail=f"Failed to build model info: {traceback.format_exc()}",
        )
    return result


# ──────────────────────────────────────────────────────────────────
# 病毒库热更新
# ──────────────────────────────────────────────────────────────────

@app.post("/reload-model")
def reload_model(
    model_path: Optional[str] = Query(
        default=None,
        description="新模型文件绝对路径。不传则重新加载当前 MODEL_PATH。",
    ),
) -> Dict[str, Any]:
    """热更新集成模型。不传参则原地重载；传参则切换到新路径。"""
    global _ENSEMBLE, _SDD_ENGINE, _MALGRAPH_RUNTIME, MODEL_PATH
    target_path = model_path or MODEL_PATH
    if not os.path.isfile(target_path):
        raise HTTPException(400, detail=f"model file not found: {target_path}")
    old_ens = _ENSEMBLE
    old_info: Dict[str, Any] = {"model_path": MODEL_PATH}
    if old_ens is not None:
        old_info["model_count"] = old_ens.K
        old_info["view_count"] = old_ens.V
        try:
            old_info["file_size"] = os.path.getsize(MODEL_PATH)
        except OSError:
            old_info["file_size"] = 0
    else:
        old_info["model_count"] = 0
        old_info["view_count"] = 0
        old_info["file_size"] = 0
    try:
        new_ens = MultiModelEnsemble.load(target_path)
    except Exception:
        logging.error('reload-model 加载新模型失败:\n%s', traceback.format_exc())
        raise HTTPException(
            status_code=500,
            detail=f"Failed to load model: {traceback.format_exc()}",
        )
    with _STATE_LOCK:
        _ENSEMBLE = new_ens
        _SDD_ENGINE = None
        _MALGRAPH_RUNTIME = None
        if model_path:
            os.environ["CODEFENDER_MODEL_PATH"] = target_path
            MODEL_PATH = target_path
    new_info: Dict[str, Any] = {
        "model_path": target_path,
        "model_count": new_ens.K,
        "view_count": new_ens.V,
        "models": [
            {"name": m, "type": new_ens._model_types.get(m, "?")}
            for m in new_ens._model_names
        ],
    }
    try:
        new_info["file_size"] = os.path.getsize(target_path)
    except OSError:
        new_info["file_size"] = 0
    return {"status": "reloaded", "previous": old_info, "current": new_info}


# ──────────────────────────────────────────────────────────────────
# 运行时配置（免重启改配置）
# ──────────────────────────────────────────────────────────────────
# 背景：config.py 的常量在 import 时从 env 读一次。环境变量类的问题（CMD 语法、
# 容器 env 固化、supervisord 自管环境）会让人误以为"改配置不生效"。这里给出一条
# 与 env 完全解耦的旁路：直接改 config 模块属性 + 重建受影响的运行期对象。
#
# 与 /update-signatures、/reload-model 一致，本端点不做鉴权，生产请置于内网/网关之后。

# 签名库的版本切换只经 /update-signatures 原子发布，运行期没有可热切换的对象。
_CONFIG_HOT_KEYS: set = set()
_CONFIG_META_KEYS = {"PERSIST", "RESET", "RELOAD_FILE", "RELOAD_FROM_ENV"}


def _admin_config_payload() -> Dict[str, Any]:
    return {
        "pid": os.getpid(),
        "started_at": datetime.fromtimestamp(_START_TIME).strftime("%Y-%m-%d %H:%M:%S"),
        # 档位：dev 才能读写覆盖文件；prod（容器）忽略它 → 开发期开关进不了生产
        "env_profile": config.ENV_PROFILE,
        "engine_mode": _engine_mode(),
        "config_file": config.RUNTIME_CFG_FILE,
        "config_file_exists": os.path.isfile(config.RUNTIME_CFG_FILE),
        "config_file_enabled": config.RUNTIME_CFG_FILE_ENABLED,
        "config_file_disabled_reason": config.RUNTIME_CFG_DISABLED_REASON,
        "config_file_error": getattr(config, "RUNTIME_CFG_ERROR", ""),
        "config_file_applied": list(getattr(config, "RUNTIME_CFG_APPLIED", [])),
        "require_hash_db": bool(config.REQUIRE_HASH_DB),
        "items": config.runtime_cfg_state(),
        "hash_db": _hash_db_state(),
        "note": ("hot_reload=true 的项改完立即生效；false 的项只影响下次启动，"
                 "需重启进程（如数据集构建期开关）。"
                 "config_file_enabled=false 时覆盖文件被忽略且 persist 会被拒绝"
                 "（生产档位特征，重启即恢复全引擎）。"),
    }


@app.get("/admin/config")
def admin_config_get() -> Dict[str, Any]:
    """查看每个可覆盖配置项的当前值、来源（env/default/runtime）与生效方式。"""
    return _admin_config_payload()


@app.post("/admin/config")
def admin_config_set(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
    """运行时改配置（默认免重启）。请求体示例：

        {"hash_db_enabled": false}                       # 关闭过滤引擎 → 纯模型
        {"hash_db_enabled": true, "fuzzy_db_enabled": true}
        {"persist": true, "hash_db_enabled": false}      # 同时落盘，重启后仍生效
        {"reset": ["HASH_DB_ENABLED"]}                   # 回到 env/默认基线
        {"reload_file": true}                            # 重新读取 runtime_config.json

    键大小写不敏感，也接受 {"overrides": {...}} 包装形式。

    档位差异（开发 vs 生产）：
      · 内存内覆盖（默认）→ 两种档位都可用；重启进程即恢复，不留痕。
      · persist=true 落盘   → 仅本机开发档位允许；生产档位返回 409（见 config 档位隔离）。
    """
    log = logging.getLogger("codefender.engine")
    # 直接函数调用（探针/单测）时 FastAPI 的默认值是 Body 标记对象而非 dict，容错
    p = payload if isinstance(payload, dict) else {}
    nested = p.get("overrides") if isinstance(p.get("overrides"), dict) else None

    meta = {str(k).upper(): v for k, v in p.items()
            if str(k).upper() in _CONFIG_META_KEYS}
    raw: Dict[str, Any] = {}
    for src in (p, nested or {}):
        for k, v in src.items():
            ku = str(k).upper()
            if ku in _CONFIG_META_KEYS or ku == "OVERRIDES":
                continue
            raw[ku] = v

    bad = [k for k in raw if k not in config.RUNTIME_SPEC]
    if bad:
        raise HTTPException(400, detail=(
            f"不支持的配置项 {bad}；可用: {sorted(config.RUNTIME_SPEC)}"))

    persist = bool(meta.get("PERSIST", False))
    reset = meta.get("RESET") or []
    if isinstance(reset, (str, bytes)):
        reset = [reset]
    reset = [str(r).upper() for r in reset]
    bad_r = [k for k in reset if k not in config.RUNTIME_SPEC]
    if bad_r:
        raise HTTPException(400, detail=f"不支持的配置项 {bad_r}")

    # 档位闸门：生产档位不落盘、也不读覆盖文件。
    # 在动手之前就拒绝 → 整请求原子失败，不会出现"内存改了、盘没写"的中间态。
    if not config.RUNTIME_CFG_FILE_ENABLED:
        _why = (f"当前档位({config.ENV_PROFILE})的运行时覆盖文件被禁用："
                f"{config.RUNTIME_CFG_DISABLED_REASON}")
        _how = ("  · 只做临时切换（重启即恢复、不留痕）：去掉 persist，改用纯内存覆盖\n"
                "  · 要长期固化：改 codefender.ini 的 environment= 行后重启\n"
                "  · 本机开发要用覆盖文件：CODEFENDER_ENV=dev（或 dev_model_only 脚本）")
        if persist:
            raise HTTPException(409, detail=f"{_why}\n{_how}")
        if meta.get("RELOAD_FILE"):
            raise HTTPException(409, detail=f"{_why}\n{_how}")

    try:
        # 1) 覆盖文件重载（可选）：文件 → 模块属性
        file_applied: Dict[str, Any] = {}
        if meta.get("RELOAD_FILE"):
            file_applied, err = config.load_runtime_cfg_file(origin="file")
            if err:
                raise HTTPException(400, detail=f"runtime_config.json 读取失败: {err}")
            config.RUNTIME_CFG_APPLIED = sorted(file_applied)
            config.RUNTIME_CFG_ERROR = ""

        # 2) 显式覆盖 / 复位（API 优先级最高）
        restored = config.reset_runtime_overrides(reset) if reset else {}
        applied = config.apply_runtime_overrides(raw, origin="api", persist=persist) \
            if raw else {}

        # 3) 受影响的运行期对象重建：过滤引擎三库是唯一需要在进程内重建的重对象
        touched = set(applied) | set(restored) | set(file_applied)
        hdb = _hash_db_state()

        only_cold = sorted(k for k in (touched & set(config.RUNTIME_SPEC))
                           if not config.RUNTIME_SPEC[k][2])
        resp = _admin_config_payload()
        resp.update({
            "status": "ok",
            "applied": applied,
            "reset": restored,
            "reloaded_from_file": file_applied,
            "persisted_to": config.RUNTIME_CFG_FILE if persist else None,
            "hash_db": hdb,
            "cold_keys_pending_restart": only_cold,
        })
        log.info("[admin/config] applied=%s reset=%s persist=%s → hash_db=%s",
                 applied, list(restored), persist, hdb)
        return resp
    except HTTPException:
        raise
    except Exception as e:
        log.error("admin/config 失败:\n%s", traceback.format_exc())
        raise HTTPException(500, detail=f"config update failed: {e}")


# ──────────────────────────────────────────────────────────────────
# 单文件推理核心函数（供 /predict-single 和 /predict-directory 共用）
# ──────────────────────────────────────────────────────────────────

def _scan_single_pe(
    pe_path: str,
    file_name: str,
    file_size: int,
    ens: MultiModelEnsemble,
    expected_view_dims: Dict[str, int],
    include_de: bool = True,
    per_model_override=None,
) -> Dict[str, Any]:
    """对单个 PE 文件执行完整推理链路，返回 format_scan_result 格式的 dict。"""
    # PE文件格式验证
    if not _is_valid_pe(pe_path):
        raise ValueError("文件结构不对，或者文件格式损坏")

    if per_model_override is None:
        views, view_meta = _extract_views_for_single_sample(
            pe_path=pe_path, required_views=list(ens.view_groups.keys()),
            include_de=include_de, expected_view_dims=expected_view_dims,
            **({"input_contract": ens._input_contract} if getattr(ens, "_input_contract", None) is not None else {}),
        )
        per_model = _predict_per_model(
            ens, views, view_meta=view_meta, pe_path=pe_path, include_de=include_de,
        )
    else:
        per_model = per_model_override
    from engine.prediction_policy import _format_model_result
    return _format_model_result(sys.modules[__name__], pe_path, file_name, file_size,
                                ens, per_model, format_scan_result)


# 7. 同步包装器：使用 _tmp_upload 安全创建临时文件
def _scan_single_pe_wrapper(
    content: bytes,
    suffix: str,
    file_name: str,
    file_size: int,
    ens: MultiModelEnsemble,
    expected_view_dims: Dict[str, int],
    include_de: bool,
) -> Dict[str, Any]:
    """同步包装器：使用 _tmp_upload 安全创建临时文件后调用 _scan_single_pe。"""
    with _tmp_upload(suffix=suffix) as temp_path:
        with open(temp_path, "wb") as f:
            f.write(content)
        return _scan_single_pe(
            pe_path=temp_path,
            file_name=file_name,
            file_size=file_size,
            ens=ens,
            expected_view_dims=expected_view_dims,
            include_de=include_de,
        )




# ──────────────────────────────────────────────────────────────────
# 目录批量扫描
# ──────────────────────────────────────────────────────────────────

_PE_EXTENSIONS = {".exe", ".dll", ".sys", ".ocx", ".scr", ".bat", ".cmd",
                   ".msi", ".ps1", ".vbs", ".js", ".wsf", ".hta", ".cpl",
                   ".com", ".src", ".pif", ".drv", ".bin"}
MAX_BATCH_FILES = int(os.environ.get("CODEFENDER_MAX_BATCH_FILES", 500))


def _build_batch_views(
    sample_views: Dict[int, Tuple[Dict[str, np.ndarray], Dict[str, Dict[str, Any]]]],
    view_names: List[str],
) -> Tuple[Dict[str, np.ndarray], Dict[int, Dict[str, Dict[str, Any]]]]:
    """
    Build batch view matrices from per-sample views.
    
    Args:
        sample_views: Dict mapping sample indices to (views_dict, view_meta_dict)
        view_names: List of view names to build batch matrices for
    
    Returns:
        Tuple of (batch_views, per_sample_meta) where:
        - batch_views: Dict mapping view names to (N, dim) numpy arrays
        - per_sample_meta: Dict mapping sample indices to their view metadata
    """
    if not sample_views:
        return {}, {}
    
    batch_views: Dict[str, np.ndarray] = {}
    per_sample_meta: Dict[int, Dict[str, Dict[str, Any]]] = {}
    
    # Get sorted sample indices
    sorted_indices = sorted(sample_views.keys())
    
    # Extract metadata for all samples (do once, not per view)
    for idx in sorted_indices:
        _, view_meta = sample_views[idx]
        per_sample_meta[idx] = view_meta
    
    # First pass: determine dimension for each view from available samples
    view_dims: Dict[str, int] = {}
    for vname in view_names:
        for idx in sorted_indices:
            views, _ = sample_views[idx]
            if vname in views:
                view_dims[vname] = views[vname].reshape(-1).shape[0]
                break
        # B-fix: 整批都没有该视角（如 include_de=false 时的 D/E 视角）→
        # 不再落 2381 全零兜底矩阵喂模型，直接跳过构建。该视角对应的
        # 模型在 predict_all 中因视角缺席而整轮不参与，由聚合掩码排除。
        if vname not in view_dims and vname == "V1_byte":
            view_dims[vname] = RAW_LEN
    
    # Second pass: build batch matrix for each view
    for vname in view_names:
        if vname not in view_dims:
            continue  # 整批缺席的视角：不构建假矩阵，对应模型由聚合掩码排除
        view_rows: List[np.ndarray] = []
        expected_dim = view_dims[vname]
        
        for idx in sorted_indices:
            views, _ = sample_views[idx]
            
            if vname in views:
                # View exists for this sample
                row = views[vname].reshape(-1)
                # Ensure consistent dimension
                if row.shape[0] != expected_dim:
                    if row.shape[0] < expected_dim:
                        # Pad
                        padded = np.zeros(expected_dim, dtype=np.float32)
                        padded[:row.shape[0]] = row
                        view_rows.append(padded)
                    else:
                        # Truncate
                        view_rows.append(row[:expected_dim])
                else:
                    view_rows.append(row)
            else:
                # View missing - use zero-filled placeholder
                view_rows.append(np.zeros(expected_dim, dtype=np.float32))
        
        if view_rows:
            # Stack into (N, dim) batch matrix
            batch_views[vname] = np.vstack(view_rows).astype(np.float32)
    
    return batch_views, per_sample_meta


def _format_batch_results(
    pe_paths: List[str],
    batch_predictions: np.ndarray,
    batch_scores: np.ndarray,
    per_model_predictions: np.ndarray,
    per_model_scores: np.ndarray,
    model_names: List[str],
    per_sample_meta: Dict[int, Dict[str, Dict[str, Any]]],
    valid_indices: List[int],
) -> List[Dict[str, Any]]:
    """
    Format batch inference results into per-sample result dictionaries.
    
    Args:
        pe_paths: List of all PE file paths
        batch_predictions: (N,) or (N, 1) ensemble predictions
        batch_scores: (N,) or (N, 1) ensemble scores
        per_model_predictions: (N, K) per-model predictions
        per_model_scores: (N, K) per-model scores
        model_names: List of model names (length K)
        per_sample_meta: Dict mapping sample indices to view metadata
        valid_indices: List of sample indices that were successfully processed
    
    Returns:
        List of formatted result dictionaries
    """
    results: List[Dict[str, Any]] = []
    
    # Ensure predictions and scores are at least 1D
    batch_predictions = np.atleast_1d(batch_predictions).flatten()
    batch_scores = np.atleast_1d(batch_scores).flatten()
    
    for batch_idx, sample_idx in enumerate(valid_indices):
        fpath = pe_paths[sample_idx]
        fname = os.path.basename(fpath)
        
        try:
            file_size = os.path.getsize(fpath)
            
            # Extract this sample's predictions and scores (handle 1D arrays)
            ens_pred = int(batch_predictions[batch_idx])
            ens_score = float(batch_scores[batch_idx])
            sample_per_model_preds = per_model_predictions[batch_idx, :].reshape(1, -1)
            sample_per_model_scores = per_model_scores[batch_idx, :].reshape(1, -1)
            
            # Get identifiers and packer info
            identifiers = compute_identifiers(fpath)
            identifiers["FileName"] = fname
            identifiers["FileSize"] = file_size
            
            from engine.packer_detector import detect_packer
            pack_info = detect_packer(fpath)
            
            # SDD drift evidence (placeholder for batch - would need batch SDD implementation)
            drift_evidence = np.zeros(3)
            sample_drift_type = "normal"
            anomaly_score = 0.0
            is_drift_candidate = False
            
            # Model voting stats
            total_models = len(model_names)
            malicious_votes = int(np.sum(sample_per_model_preds > 0.5))
            benign_votes = total_models - malicious_votes
            agreement_rate = malicious_votes / total_models if total_models > 0 else 0.0
            
            model_stats = {
                "TotalModels": total_models,
                "OkModels": total_models,
                "SkippedModels": 0,
                "ErrorModels": 0,
                "MaliciousVotes": malicious_votes,
                "BenignVotes": benign_votes,
                "AgreementRate": round(agreement_rate, 4),
                "EnsembleScore": round(ens_score, 6),
                "EnsemblePred": ens_pred,
                "ScoreRange": [
                    round(float(np.min(sample_per_model_scores)), 4),
                    round(float(np.max(sample_per_model_scores)), 4)
                ],
            }
            
            # Build evidence dict
            evidence = {
                "predictions": np.array([[ens_pred]]),
                "scores": np.array([[ens_score]]),
                "per_model_scores": sample_per_model_scores,
                "per_model_preds": sample_per_model_preds,
                "drift_evidence": drift_evidence,
                "sample_drift_type": sample_drift_type,
                "anomaly_score": anomaly_score,
                "is_drift_candidate": is_drift_candidate,
                "model_stats": model_stats,
            }
            
            result = format_scan_result(
                evidence=evidence,
                identifiers=identifiers,
                pack_info=pack_info,
                model_names=model_names,
            )
            result["FilePath"] = fpath
            results.append(result)
            
        except Exception as e:
            results.append({
                "FileName": fname,
                "FilePath": fpath,
                "Status": -1,
                "StatusLabel": "Error",
                "IsMalicious": False,
                "Error": f"format_result_failed: {e}",
            })
    
    return results


async def _batch_scan_samples(pe_paths, ens, expected_view_dims, include_de=False):
    """Compatibility wrapper over the same status-aware real-row HTTP pipeline."""
    from engine.contract_pipeline import scan_paths
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None, lambda: scan_paths(sys.modules[__name__], pe_paths, ens,
                                 expected_view_dims, include_de, format_scan_result))



# This fragment is installed into engine/app.py by patch_runtime.py.
# It deliberately uses the base image's existing feature/model functions.
from engine.scan_runtime import ScanRuntime, ScanBusy, ScanTimeout
from engine.staged_scan import run_staged, runtime_limits
from starlette.responses import StreamingResponse

_REQUEST_TIMEOUT, _HARD_TIMEOUT = runtime_limits()
_SCAN_RUNTIME = ScanRuntime(
    concurrency=int(os.environ.get('CODEFENDER_MAX_CONCURRENT', '1')),
    timeout=_REQUEST_TIMEOUT,
    hard_timeout=_HARD_TIMEOUT,
)


def _scan_uploaded_sync(content, filename, include_de, on_progress=None):
    # Signature precheck comes from the shared production store (black list first,
    # then the SHA-256 allowlist). No store means no precheck at all.
    from engine import signature_runtime
    store = signature_runtime.get_store(sys.modules[__name__])
    if store is not None and store.enabled:
        with store.lookup(sys.modules[__name__]) as lookup:
            hit = lookup.upload(content, filename)
        if hit is not None:
            return hit
    ens = _load_ensemble()
    expected = _infer_expected_view_dims(ens)
    # The worker owns its temporary file for its full lifetime. A timed-out
    # HTTP caller must neither delete the file nor release its scan slot.
    with tempfile.TemporaryDirectory(prefix='aidefender-scan-') as directory:
        path = os.path.join(directory, 'sample.bin')
        with open(path, 'wb') as handle:
            handle.write(content)
        return run_staged(globals(), path, filename, len(content), ens, expected, include_de, on_progress)


async def _run_guarded(operation, *args, **kwargs):
    try:
        return await _SCAN_RUNTIME.run(operation, *args, **kwargs)
    except ScanBusy as error:
        raise HTTPException(429, detail=str(error), headers={'Retry-After': '3'}) from error
    except ScanTimeout as error:
        raise HTTPException(504, detail=str(error)) from error


# Retain stream producers until inference truly finishes, even after the
# reader disconnects. Mirrors engine/dev/streaming.py:67-70 (soft-stop).
_WEB_STREAM_PRODUCERS = set()

_WARMUP_TASK = None


@app.on_event('startup')
async def _warm_runtime_models():
    # /readyz never loads models. All listeners await one shared warmup task.
    global _WARMUP_TASK
    if _WARMUP_TASK is None:
        _WARMUP_TASK = asyncio.create_task(_SCAN_RUNTIME.run(_load_ensemble))
    await asyncio.shield(_WARMUP_TASK)


@app.post('/predict-single')
async def predict_single(
    file: UploadFile = File(...),
    include_de: bool = Query(default=DEFAULT_INCLUDE_DE),
) -> Dict[str, Any]:
    if not file.filename:
        raise HTTPException(400, detail='empty filename')
    if _SCAN_RUNTIME.active >= _SCAN_RUNTIME.concurrency:
        raise HTTPException(429, detail='model service is busy; retry later', headers={'Retry-After': '3'})
    try:
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if not content:
            raise HTTPException(400, detail='empty file content')
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, detail='file too large')
        from engine.degraded_runtime import run_upload_degraded
        return await _run_guarded(run_upload_degraded, _scan_uploaded_sync,
                                  content, file.filename, include_de)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from error
    finally:
        await file.close()


@app.post('/predict-single-detail')
async def predict_single_detail(
    file: UploadFile = File(...),
    include_de: bool = Query(default=DEFAULT_INCLUDE_DE),
) -> Dict[str, Any]:
    """Development /predict-single contract on the Web listener.

    Pure model path (no signature precheck) + dev result formatter + dev
    projection. Keeps PerModelScores/Score/Status/DriftEvidence/ModelStats;
    drops only PerModelPreds, PerModelDetails and ModelStats.AggregatedModels.
    Mirrors create_app(development=True) in engine/contract_app.py:88-107.
    """
    from engine.degraded_runtime import scan_upload_degraded as scan_upload
    from engine.dev.projection import project_single as project_development_single
    from engine.dev.result_formatter import format_scan_result as development_formatter

    try:
        if not file.filename:
            raise HTTPException(400, detail='empty filename')
        if _SCAN_RUNTIME.active >= _SCAN_RUNTIME.concurrency:
            raise HTTPException(429, detail='model service is busy; retry later',
                                headers={'Retry-After': '3'})
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if not content:
            raise HTTPException(400, detail='empty file content')
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, detail='file too large')
        result = await _run_guarded(
            scan_upload, sys.modules[__name__], content, file.filename,
            include_de, development_formatter, precheck='none',
        )
        return project_development_single(result)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from error
    finally:
        await file.close()


@app.post('/predict-stream')
async def predict_stream(file: UploadFile = File(...), include_de: bool = Query(default=DEFAULT_INCLUDE_DE)):
    if _SCAN_RUNTIME.active >= _SCAN_RUNTIME.concurrency:
        await file.close()
        raise HTTPException(429, detail='model service is busy; retry later', headers={'Retry-After': '3'})
    try:
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if not content or not file.filename:
            raise HTTPException(400, detail='empty file')
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, detail='file too large')
        filename = file.filename
    finally:
        await file.close()
    loop = asyncio.get_running_loop()
    events = asyncio.Queue()
    disconnected = Event()

    def enqueue(event):
        if not disconnected.is_set():
            events.put_nowait(event)

    def progress(payload):
        if not disconnected.is_set():
            loop.call_soon_threadsafe(enqueue, {'event': 'progress', 'data': payload})

    async def produce():
        try:
            from engine.degraded_runtime import run_upload_degraded
            result = await _run_guarded(run_upload_degraded, _scan_uploaded_sync,
                                        content, filename, include_de, progress)
            enqueue({'event': 'result', 'data': result})
        except Exception as error:
            enqueue({'event': 'error', 'detail': str(getattr(error, 'detail', error))})

    async def stream():
        # Soft stop: keep producer alive until inference truly ends, even if
        # the reader disconnects. ScanRuntime's shielded job releases the slot
        # only when it finishes; cancelling the reader must not cancel that job.
        producer = asyncio.create_task(produce())
        _WEB_STREAM_PRODUCERS.add(producer)
        producer.add_done_callback(_WEB_STREAM_PRODUCERS.discard)
        try:
            while True:
                try:
                    event = await asyncio.wait_for(events.get(), timeout=5)
                except asyncio.TimeoutError:
                    yield json.dumps({'event': 'heartbeat'}) + '\n'
                    continue
                yield json.dumps(event, ensure_ascii=False) + '\n'
                if event['event'] in ('result', 'error'):
                    break
        finally:
            disconnected.set()

    return StreamingResponse(stream(), media_type='application/x-ndjson',
                             headers={'X-Accel-Buffering': 'no', 'Cache-Control': 'no-cache'})


def _directory_in_thread(directory, recursive, include_de):
    # Shared real-row pipeline runs inside main's guarded worker, never on the
    # HTTP event loop. The formatter and hash naming retain main's Web contract.
    from engine.contract_pipeline import scan_directory
    from engine import signature_runtime
    store = signature_runtime.get_store(sys.modules[__name__])
    kwargs = ({"precheck": "signatures", "signatures": store}
              if (store is not None and store.enabled) else {"precheck": "none"})
    return scan_directory(sys.modules[__name__], directory, recursive, include_de,
                          format_scan_result, names=False, **kwargs)


@app.post('/predict-directory')
async def predict_directory(
    directory: str = Query(..., description='服务器端目录绝对路径'),
    recursive: bool = Query(default=True),
    include_de: bool = Query(default=DEFAULT_INCLUDE_DE),
) -> Dict[str, Any]:
    from engine.degraded_runtime import scan_directory_degraded
    from engine import signature_runtime
    store = signature_runtime.get_store(sys.modules[__name__])
    kwargs = ({'precheck': 'signatures', 'signatures': store}
              if (store is not None and store.enabled) else {'precheck': 'none'})
    return await _run_guarded(
        scan_directory_degraded, sys.modules[__name__], directory, recursive,
        include_de, format_scan_result, names=False, **kwargs,
    )


# Preserve main's full Web protocol on its original listener. Production
# exposes the test_lm projection on a different listener, never on Web's port.
web_app = app
web_app.state.inference_core = sys.modules[__name__]
web_app.state.web_stream_producers = _WEB_STREAM_PRODUCERS
from engine.contract_app import create_app
from engine.signature_routes import register_signature_routes
from engine import signature_runtime

# The Web-compatible listener shares the production signature store: one
# volume, one version pointer, one ZIP-based daily update on both listeners.
register_signature_routes(web_app, lambda: signature_runtime.get_store(sys.modules[__name__]))
app = create_app(sys.modules[__name__], development=False, production=True)
