"""Separate HTTP contracts over a single main inference/runtime instance.

The entry module decides the environment:

* engine/app.py          -> production contract (production listener, 18001)
* engine/dev/app.py      -> development contract (diagnostics, 18002)
* engine/web_compat.py   -> the legacy Web contract (8000), built in engine/app.py

The production and the legacy Web listener share one production signature
store (see engine/signature_runtime.py); the development listener never
acquires it and never performs signature precheck.
"""
import asyncio

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from engine.degraded_runtime import scan_directory_degraded, scan_upload_degraded
from engine.probe_routes import install_probe_routes
from engine.projection import project_directory, project_single
from engine.dev.projection import (
    project_directory as project_development_directory,
    project_single as project_development_single,
)


def create_app(core, *, development=False, production=None):
    from engine.production_result_formatter import format_scan_result as production_formatter
    from engine.dev.result_formatter import format_scan_result as development_formatter
    formatter = development_formatter if development else production_formatter
    app = FastAPI(title="CoDefender development" if development else "CoDefender production")
    app.state.inference_core = core
    # Entry-driven environment: engine/app.py builds the production contract,
    # engine/dev/app.py builds the development one. No environment variable
    # decides this — a mis-set variable must never silently pick the other side.
    if production is None:
        production = not development
    if production:
        from engine import signature_runtime
        from engine.signature_routes import register_signature_routes
        register_signature_routes(app, lambda: signature_runtime.get_store(core))
    app.middleware("http")(core._request_id_middleware)
    app.add_exception_handler(Exception, core._global_exception_handler)
    # Replace legacy probes without changing the model-input revision pinned to engine/app.py.
    install_probe_routes(core)
    # The production listener owns its own /predict-single and /predict-directory
    # (compact projection) and installs the development /predict-stream below
    # (pure model, no signature precheck). The probes replaced above and the
    # remaining Web routes such as /predict-single-detail are copied verbatim so
    # every endpoint appears in /docs and future Web routes are picked up
    # without editing this list again.
    # /update-signatures is deliberately not copied: production registers its
    # own ZIP-based implementation above.
    if production:
        _web_owned = {"/predict-single", "/predict-directory", "/predict-stream",
                      "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
        for route in core.web_app.routes:
            path = getattr(route, "path", "")
            if path in _web_owned or path.startswith("/update-signatures"):
                continue
            app.router.routes.append(route)
    else:
        # Development registers its own stream below; share only probes/admin
        # from the Web app to avoid a duplicate /predict-stream registration.
        for route in core.web_app.routes:
            if route.path in {"/livez", "/readyz", "/health", "/metrics", "/model-info",
                              "/reload-model", "/admin/config"}:
                app.router.routes.append(route)

    def precheck_kwargs():
        """Signature precheck runs only against a ready production volume.

        The development contract never prechecks — it is a pure model contract.
        The store is resolved per request so a re-provisioned volume is picked
        up without rebuilding the application.
        """
        if not production:
            return {"precheck": "none"}
        from engine import signature_runtime
        store = signature_runtime.get_store(core)
        if store is None or not store.enabled:
            return {"precheck": "none"}
        return {"precheck": "signatures", "signatures": store}

    if not production:
        app.router.add_event_handler("startup", core._warm_runtime_models)
    else:
        @app.on_event("startup")
        async def start_production_signatures():
            # Acquire the shared store once per process; the Web-compatible
            # listener takes its own reference on the same instance.
            from engine import signature_runtime
            await asyncio.to_thread(signature_runtime.acquire, core)
            try:
                await core._warm_runtime_models()
            except BaseException:
                await asyncio.to_thread(signature_runtime.release)
                raise

        @app.on_event("shutdown")
        async def stop_production_signatures():
            from engine import signature_runtime
            await asyncio.to_thread(signature_runtime.release)

    @app.post("/predict-single")
    async def predict_single(file: UploadFile = File(...),
                             include_de: bool = Query(default=core.DEFAULT_INCLUDE_DE)):
        try:
            if not file.filename:
                raise HTTPException(400, detail="empty filename")
            if core._SCAN_RUNTIME.active >= core._SCAN_RUNTIME.concurrency:
                raise HTTPException(429, detail="model service is busy; retry later", headers={"Retry-After": "3"})
            content = await file.read(core.MAX_UPLOAD_BYTES + 1)
            if not content:
                raise HTTPException(400, detail="empty file content")
            if len(content) > core.MAX_UPLOAD_BYTES:
                raise HTTPException(413, detail="file too large")
            result = await core._run_guarded(scan_upload_degraded, core, content, file.filename,
                                             include_de, formatter, **precheck_kwargs())
            return project_development_single(result) if development else project_single(result)
        except ValueError as exc:
            raise HTTPException(400, detail=str(exc)) from exc
        finally:
            await file.close()

    @app.post("/predict-directory")
    async def predict_directory(directory: str = Query(..., description="服务器端目录绝对路径"),
                                recursive: bool = Query(default=True),
                                include_de: bool = Query(default=core.DEFAULT_INCLUDE_DE)):
        result = await core._run_guarded(scan_directory_degraded, core, directory, recursive,
                                         include_de, formatter, **precheck_kwargs())
        return project_development_directory(result) if development else project_directory(result)

    # /predict-stream is always the development implementation: pure model path
    # with no signature precheck, incremental per-model progress events and
    # disconnect-safe producers. On the production listener this replaces the
    # Web listener's signature-prechecking stream (excluded from the copy).
    from engine.dev.streaming import register_stream
    register_stream(app, core, development_formatter)

    return app
