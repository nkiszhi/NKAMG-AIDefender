"""Process-scoped production signature store.

The production listener (engine.app:app) and the legacy-compatible listener
(engine.web_compat:app) run inside one process and must share a single store:
one volume, one writer lock, one version pointer. The development listener
(engine.dev.app:app) never acquires it.

Importing this module must not touch the filesystem: constructing the store
only records paths. Everything that opens files happens in acquire().
"""
from __future__ import annotations

import logging
import os
import threading
from pathlib import Path


LOG = logging.getLogger("codefender.engine")
DEFAULT_VOLUME = Path(__file__).absolute().parents[1] / "signatures"

_LOCK = threading.RLock()
_STORE = None
_REFS = 0


def volume_path() -> Path:
    """Configured production signature volume (purely lexical, no filesystem access)."""
    return Path(os.path.abspath(os.environ.get(
        "CODEFENDER_PRODUCTION_SIGNATURE_DIR", DEFAULT_VOLUME)))


def required() -> bool:
    """Strict mode: a missing volume must stop the process instead of degrading."""
    import config
    return bool(config.REQUIRE_HASH_DB)


def get_store(core):
    """Return the shared store for the configured volume.

    Never opens files and never fails on a missing volume; the separation
    check happens in acquire(). When the configured volume changes (tests,
    re-provisioning) the previous store is dropped so every listener follows.
    """
    global _STORE
    with _LOCK:
        volume = volume_path()
        if _STORE is not None and _STORE.root == volume:
            return _STORE
        if _STORE is not None:
            LOG.info("[signature] 生产签名卷路径变更，丢弃旧 store: %s", _STORE.root)
            _STORE.close()
        from engine.signature_update import SignatureStore
        _STORE = SignatureStore(volume, core.nkrepo_scanner)
        LOG.info("[signature] 生产签名卷: %s（%s ）",
                 volume, core.config.HASH_DB_DIR)
        return _STORE


def _check_separation(core) -> None:
    volume = volume_path()
    seed = Path(os.path.abspath(str(core.config.HASH_DB_DIR)))
    if volume == seed or volume in seed.parents or seed in volume.parents:
        raise RuntimeError(
            "production signature volume must be separate from CODEFENDER_HASH_DB_DIR: "
            "volume=%s seed=%s" % (volume, seed))


def acquire(core):
    """Start the shared store (idempotent) and take a reference to it.

    Returns the store, or None when signature precheck is disabled entirely.
    Raises when the volume is missing and strict mode is on, or when the volume
    exists but is damaged — damage is never silently downgraded.
    """
    global _REFS
    import config
    from engine.signature_update import VolumeMissing
    if not core.config.HASH_DB_ENABLED:
        return None
    store = get_store(core)
    with _LOCK:
        _REFS += 1
    try:
        _check_separation(core)
        store.start(require_allowlist=config.REQUIRE_ALLOWLIST)
    except VolumeMissing as exc:
        with _LOCK:
            _REFS -= 1
        if required():
            raise RuntimeError(
                "%s\n  · 首次部署请先初始化生产签名卷：python -m engine.signature_seed "
                "--volume %s --blacklist <黑名单种子目录> --allowlist <白名单 sqlite> "
                "--ownership-csv <构建黑名单用的原始 CSV>" % (exc, volume_path())) from exc
        store.degrade(str(exc))
        LOG.error("[signature] ⚠ 生产签名卷不可用，已降级为无签名预检（纯模型）：%s", exc)
    except BaseException:
        with _LOCK:
            _REFS -= 1
        raise
    return store


def release() -> None:
    """Drop one reference; the store is closed when the last user is gone."""
    global _REFS
    with _LOCK:
        _REFS = max(0, _REFS - 1)
        if _REFS:
            return
        store = _STORE
    if store is not None:
        store.close()


def reset() -> None:
    """Drop the shared store and every reference (tests and shutdown)."""
    global _STORE, _REFS
    with _LOCK:
        store = _STORE
        _STORE = None
        _REFS = 0
    if store is not None:
        store.close()


def state() -> dict:
    """Runtime view of the signature layer (/metrics, /admin/config)."""
    import config
    store = _STORE
    info = {
        "enabled": bool(config.HASH_DB_ENABLED),
        "fuzzy_enabled": bool(config.FUZZY_DB_ENABLED),
        "mode": "model_only",
        "volume": str(volume_path()),
        "seed_dir": str(config.HASH_DB_DIR),
        "allowlist_enabled": False,
        "black_version": None,
        "white_version": None,
        "pending_jobs": 0,
        "degraded_reason": "",
        "compaction": {"running": False, "converted": 0, "skipped": 0, "failed": 0,
                       "pending": 0, "finished": False},
    }
    if store is None:
        return info
    info["mode"] = "hash_db+model" if store.enabled else "model_only"
    info["allowlist_enabled"] = bool(store.enabled and not store.bad_white)
    info["degraded_reason"] = store.degraded_reason or ""
    if store.enabled:
        try:
            info["black_version"], info["white_version"] = store.active_versions()
        except Exception:
            pass
        info["pending_jobs"] = store.pending_jobs()
        try:
            info["compaction"] = store.compaction_status()
        except Exception:
            pass
    return info