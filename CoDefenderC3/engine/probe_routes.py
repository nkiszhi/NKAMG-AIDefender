"""HTTP probe contracts, independent of the model-input implementation revision."""
import logging
import os
from datetime import datetime
from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: Literal["ok", "error"]
    started_at: str
    model_path: str
    model_md5: str
    model_count: int
    malgraph: Literal[True] | None = None


class ModelFileInfo(BaseModel):
    path: str
    size_bytes: int | None
    size_mb: float | None
    last_modified: str | None
    md5: str | None


class ModelEnsembleInfo(BaseModel):
    model_count: int
    view_count: int


class ModelInfoResponse(BaseModel):
    file: ModelFileInfo
    status: Literal["loaded", "not_loaded"]
    ensemble: ModelEnsembleInfo | None
    malgraph: Literal[True] | None = None


def install_probe_routes(core):
    """Replace legacy Web routes before production and development share them."""
    web = core.web_app
    if getattr(web.state, "probe_routes_installed", False):
        return
    router = APIRouter()

    def malgraph_fields(ensemble):
        if not core.MALGRAPH_ENABLED:
            return {}
        runtime = core._MALGRAPH_RUNTIME
        if runtime is None and "MalGraph" in getattr(ensemble, "_model_names", ()):
            # The standalone model normally loads on first use. Validate it only
            # when the active ensemble has a MalGraph slot; the loader caches success.
            try:
                runtime = core._load_malgraph_runtime()
            except Exception:
                logging.getLogger("codefender.engine").debug("MalGraph is unavailable", exc_info=True)
        return {"malgraph": True} if runtime is not None and runtime.get("model") is not None else {}

    @router.get("/health", response_model=HealthResponse, response_model_exclude_unset=True)
    def health():
        """返回模型健康状态、进程启动时间和当前模型文件标识。"""
        model_path = core.MODEL_PATH
        model_md5 = ""
        status = "ok"
        ensemble = None
        try:
            ensemble = core._load_ensemble()
            if os.path.exists(model_path):
                try:
                    model_md5 = core._file_md5(model_path)
                except OSError:
                    model_md5 = "read_error"
        except Exception:
            status = "error"
            logging.getLogger("codefender.engine").exception("Health check failed")
        return HealthResponse(
            status=status,
            started_at=datetime.fromtimestamp(core._START_TIME).strftime("%Y-%m-%d %H:%M:%S"),
            model_path=model_path,
            model_md5=model_md5,
            model_count=ensemble.K if ensemble is not None else 0,
            **malgraph_fields(ensemble),
        )

    @router.get("/model-info", response_model=ModelInfoResponse, response_model_exclude_unset=True)
    def model_info():
        """返回当前模型文件与集成模型摘要。"""
        path = core.MODEL_PATH
        try:
            stat = os.stat(path)
        except OSError:
            file = ModelFileInfo(path=path, size_bytes=None, size_mb=None, last_modified=None, md5=None)
        else:
            try:
                digest = core._file_md5(path)
            except OSError:
                digest = "read_error"
            file = ModelFileInfo(
                path=path,
                size_bytes=stat.st_size,
                size_mb=round(stat.st_size / (1024 * 1024), 2),
                last_modified=datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
                md5=digest,
            )
        ensemble = core._ENSEMBLE
        return ModelInfoResponse(
            file=file,
            status="loaded" if ensemble is not None else "not_loaded",
            ensemble=ModelEnsembleInfo(model_count=ensemble.K, view_count=ensemble.V) if ensemble is not None else None,
            **malgraph_fields(ensemble),
        )

    @router.get("/admin/config")
    def admin_config_get():
        """查看运行时配置、反汇编后端和独立 MalGraph 的实际设备。"""
        payload = core.admin_config_get()
        runtime = core._MALGRAPH_RUNTIME
        payload["disasm_backend"] = core.DISASM_BACKEND
        payload["malgraph_device"] = str(runtime["device"]) if runtime is not None else None
        return payload

    replacements = {route.path: route for route in router.routes}
    for index, route in enumerate(web.router.routes):
        if route.path in replacements and "GET" in (getattr(route, "methods", None) or ()):
            web.router.routes[index] = replacements[route.path]
    web.state.probe_routes_installed = True
