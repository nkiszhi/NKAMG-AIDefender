import asyncio
import logging
import ctypes
import requests
import ast
import json
import uuid
import re
import time as monotonic_time
import tempfile
import shutil
import pyzipper
from contextlib import asynccontextmanager
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Annotated, Literal
from zoneinfo import ZoneInfo
from pydantic import BaseModel, Field

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse, StreamingResponse
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.codefender_client import DEFAULT_MODEL_NAMES, ModelServiceBusy, scan_file, _endpoint_pool
from app import model_runtime
from app.config import settings
from app.platform_auth import router as platform_auth_router, require_capability, service as platform_service, check_origin
from app.platform_sessions import COOKIE_NAME, SessionService
from app.api_access import ApiKeyService
from app.api_quota import QuotaExceeded
from app.apt_samples import AptSampleStore
from app.http_guard import PublicAPIGuard, BrowserUploadLimit
from app.upload_form import single_file_form
from app.file_info import save_upload, UploadStorageFull
from app.sample_repository import SampleRepository, identify_hash
from app.stored_results import saved_model_payload
from app.aidpe_result_store import ResultOutbox, PrimaryResultWriter, archive_detected_sample, sha256_file
from app.stats_repository import StatsRepository
from app.batch_model import BatchDeferred, BatchInputFailure, BatchUnknown, scan_batch_item, scan_batch_upload
from app.detection_queue import DetectionTaskStore, ProcessLease, QueueFull, ExpiredRequest
from app.detection_notifications import NotificationDelivery, delivery_enabled
from app.batch_routes import create_batch_router
from app.secure_transport_middleware import SecureTransportMiddleware
from app.secure_transport import load_private_key, public_key_pem


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("aidefender")


class DGAPredictRequest(BaseModel):
    input: str = Field(min_length=1, max_length=2048)


class HashSearchRequest(BaseModel):
    value: str = Field(min_length=1, max_length=128)


class WebTaskQuery(BaseModel):
    task_id: str = Field(min_length=32, max_length=32, pattern=r'^[a-f0-9]{32}$')


class AccountTaskListQuery(BaseModel):
    limit: int = Field(default=50, ge=1, le=100)
    before_id: int | None = Field(default=None, gt=0)
    q: str = Field(default='', max_length=512)
    status: Literal['', 'queued', 'running', 'completed', 'failed', 'cancelled'] = ''
    date_from: date | None = None
    date_to: date | None = None


class ApiTaskQuery(BaseModel):
    task_id: str = Field(min_length=32, max_length=32, pattern=r'^[a-f0-9]{32}$')
    wait_seconds: int = Field(default=0, ge=0, le=3600)
    include_details: bool = False


sample_repository = SampleRepository(settings)
stats_repository = StatsRepository(settings)
aidpe_outbox = ResultOutbox(settings.aidpe_outbox_path)
aidpe_writer = PrimaryResultWriter(settings)
task_store = DetectionTaskStore(
    Path(__file__).resolve().parent / "data" / "detection_tasks.sqlite3",
    settings.task_ttl_seconds,
)
apt_sample_store = AptSampleStore(
    settings.apt_sample_root, task_store.path,
    settings.apt_daily_file_limit, settings.apt_daily_byte_limit,
)
task_wakeup = asyncio.Event()
process_lease = ProcessLease(task_store.path.with_suffix('.lock'))
STATS_SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "dashboard_stats.json"


def _load_stats_snapshot() -> dict:
    try:
        return json.loads(STATS_SNAPSHOT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False, "reason": "统计数据尚未刷新", "updated_at": None}


stats_cache = _load_stats_snapshot()


def _save_stats_snapshot(payload: dict) -> None:
    STATS_SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp_path = STATS_SNAPSHOT_PATH.with_suffix(".tmp")
    temp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temp_path.replace(STATS_SNAPSHOT_PATH)


def _model_catalog() -> list[dict]:
    registry_path = Path(__file__).resolve().parents[2] / "CoDefenderC3" / "config.py"
    try:
        module = ast.parse(registry_path.read_text(encoding="utf-8"))
        registry_node = next(
            node.value for node in module.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "VIEW_GROUPS" for target in node.targets)
        )
        view_groups = ast.literal_eval(registry_node)
    except (OSError, StopIteration, SyntaxError, ValueError) as error:
        logger.warning("读取模型视角注册表失败: %s", error)
        return [{"name": name, "view": "多视角", "source": "CoDefenderC3", "role": "参与恶意文件检测", "optimization": "参见项目模型资料"} for name in DEFAULT_MODEL_NAMES]

    details = {}
    for group in view_groups.values():
        view = group.get("label", "多视角")
        features = ", ".join(group.get("ember_ranges", group.get("binja_features", [])))
        for name, source, architecture in group.get("models", []):
            if name not in DEFAULT_MODEL_NAMES:
                continue
            details[name] = {
                "name": name,
                "view": view,
                "features": features or view,
                "source": source,
                "role": architecture,
                "optimization": "按项目特征维度与模型输入核对；优化记录见 CoDefenderC3/docs/PAPERS.md",
            }
    return [details.get(name, {"name": name, "view": "多视角", "features": "项目特征", "source": "CoDefenderC3项目实现", "role": "参与恶意文件检测", "optimization": "参见项目模型资料"}) for name in DEFAULT_MODEL_NAMES]


async def _stats_loop() -> None:
    global stats_cache
    while True:
        try:
            refreshed = await asyncio.to_thread(stats_repository.refresh)
            if refreshed.get("available"):
                stats_cache = refreshed
                await asyncio.to_thread(_save_stats_snapshot, refreshed)
                logger.info("MySQL统计刷新完成并保存快照: %s", refreshed.get("updated_at"))
            else:
                logger.warning("MySQL统计未刷新，保留最近成功快照: %s", refreshed.get("reason"))
        except Exception:
            logger.exception("MySQL统计刷新异常")
        now = datetime.now(ZoneInfo("Asia/Shanghai"))
        next_refresh = datetime.combine(now.date(), time(8, 30), tzinfo=now.tzinfo)
        if next_refresh <= now:
            next_refresh += timedelta(days=1)
        await asyncio.sleep(max(1, (next_refresh - now).total_seconds()))


@asynccontextmanager
async def lifespan(_app):
    process_lease.acquire()
    try:
        _endpoint_pool.attach_storage(task_store)
        interrupted = await asyncio.to_thread(task_store.recover)
        if interrupted:
            for base in settings.codefender_api_bases:
                _endpoint_pool.quarantine(base, model_runtime.node_evidence(base))
        stats_task = asyncio.create_task(_stats_loop())
        aidpe_result_task = asyncio.create_task(_aidpe_result_loop())
        worker_tasks = [asyncio.create_task(_detection_worker()) for _ in range(settings.max_concurrent_scans)]
        cleanup_task = asyncio.create_task(_cleanup_loop())
        notification_task = asyncio.create_task(_notification_loop())
        try:
            yield
        finally:
            for task in worker_tasks + [stats_task, aidpe_result_task, cleanup_task, notification_task]:
                task.cancel()
            await asyncio.gather(*worker_tasks, stats_task, aidpe_result_task, cleanup_task, notification_task, return_exceptions=True)
    finally:
        process_lease.release()


async def _notification_loop():
    delivery = NotificationDelivery(task_store)
    while True:
        if not delivery_enabled():
            await asyncio.sleep(5)
            continue
        operation = asyncio.create_task(asyncio.to_thread(delivery.deliver_one))
        try:
            processed = await asyncio.shield(operation)
        except asyncio.CancelledError:
            # Keep the process lease until an in-flight SMTP attempt has settled.
            await operation
            raise
        except Exception:
            logger.error('Detection notification worker unavailable')
            processed = False
        await asyncio.sleep(0.1 if processed else 5)

app = FastAPI(
    title="NKAMG-AIDefender 多模型恶意文件检测",
    version="1.0.0",
    description="NKAMG-AIDefender 文件检测后端，接入 CoDefenderC3 模型服务",
    lifespan=lifespan,
)

app.include_router(platform_auth_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=settings.cors_origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


app.add_middleware(BrowserUploadLimit)


# Outer user middleware: reject oversized bodies before multipart spooling.
app.add_middleware(PublicAPIGuard, max_body_bytes=settings.max_upload_size + 1024 * 1024,
                   upload_timeout=settings.api_upload_timeout_seconds,
                   upload_idle_timeout=settings.api_upload_idle_timeout_seconds)

# Staged app-layer envelope. Keep disabled until a private key is provisioned
# on TXY and every supported client has the matching public key.
app.add_middleware(
    SecureTransportMiddleware,
    enabled=settings.secure_transport_enabled,
    required=settings.secure_transport_required,
    private_key_path=str(settings.secure_transport_private_key),
)


def _response_payload(info: dict, exe_result: dict, detection_mode: str) -> dict:
    return {
        "success": True,
        "original_filename": info["filename"],
        "filename": info["filename"],
        "sha256": info["sha256"],
        "md5": info["md5"],
        "file_size": info["file_size"],
        "file_type": info["file_type"],
        "is_pe": info["is_pe"],
        "pe_info": info["pe_info"],
        "query_result": info["query_result"],
        "exe_result": exe_result,
        "results": exe_result,
        "detection_mode": detection_mode,
        "detection_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _payload(info: dict, **extra) -> dict:
    payload = {
        "success": True,
        "original_filename": info["filename"],
        "filename": info["filename"],
        "sha256": info["sha256"],
        "md5": info["md5"],
        "file_size": info["file_size"],
        "file_type": info["file_type"],
        "is_pe": info["is_pe"],
        "pe_info": info["pe_info"],
        "query_result": info["query_result"],
        "detection_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    payload.update(extra)
    return payload


@app.get("/")
async def root() -> dict:
    return {"message": "NKAMG-AIDefender backend is running", "docs": "/docs"}


@app.get("/health")
async def health_check() -> dict:
    return {"status": "healthy"}


@app.get('/transport/public-key', include_in_schema=False)
async def transport_public_key() -> Response:
    if not settings.secure_transport_enabled:
        raise HTTPException(status_code=404, detail='加密传输尚未配置')
    try:
        pem = public_key_pem(load_private_key(settings.secure_transport_private_key))
    except ValueError as error:
        raise HTTPException(status_code=503, detail='加密传输密钥不可用') from error
    return Response(content=pem, media_type='application/x-pem-file',
                    headers={'Cache-Control': 'no-store'})


@app.post('/dga/predict', tags=['域名检测'], summary='通过独立DGA服务检测URL主机名')
async def dga_predict(payload: DGAPredictRequest, request: Request, response: Response) -> dict:
    identity = None
    if request.headers.get('authorization'):
        identity = await _account_identity(request)
    elif request.cookies.get(COOKIE_NAME):
        try:
            identity = await _account_identity(request)
        except HTTPException as error:
            if error.status_code != 401:
                raise
            response.delete_cookie(COOKIE_NAME, path='/')
            response.delete_cookie(COOKIE_NAME, path='/auth')
    if identity and 'detection.url' not in identity['user']['capabilities']:
        raise HTTPException(403, '当前账号没有域名检测权限')
    return await _dga_predict(payload)


async def _dga_predict(payload: DGAPredictRequest) -> dict:
    """Proxy to the loopback-only DGA service; never fetch the submitted URL."""
    try:
        response = await asyncio.to_thread(
            requests.post,
            f'{settings.dga_api_base}/v1/predict',
            json={'input': payload.input},
            timeout=(3, settings.dga_timeout_seconds),
        )
    except requests.Timeout as error:
        raise HTTPException(status_code=504, detail='域名检测等待超时，请稍后重新提交') from error
    except requests.RequestException as error:
        raise HTTPException(status_code=503, detail='DGA检测服务暂不可用') from error

    try:
        result = response.json()
    except ValueError as error:
        raise HTTPException(status_code=502, detail='DGA检测服务返回格式异常') from error
    if not isinstance(result, dict):
        raise HTTPException(status_code=502, detail='DGA检测服务返回格式异常')

    if response.status_code == 422:
        raise HTTPException(status_code=422, detail=result.get('message', '输入的域名或URL无效'))
    if response.status_code == 503 and result.get('error') == 'queue_full':
        raise HTTPException(status_code=503, detail='当前排队人数较多，请稍后重新提交')
    if response.status_code != 200:
        status = 503 if response.status_code == 503 else 502
        raise HTTPException(status_code=status, detail='DGA检测服务暂不可用')

    verdict = result.get('verdict')
    models = result.get('models')
    if (verdict not in (0, 1, 2) or not isinstance(models, list) or len(models) != 10
            or not isinstance(result.get('hostname'), str)
            or not isinstance(result.get('feature_domain'), str)):
        raise HTTPException(status_code=502, detail='DGA检测结果不完整')
    return {
        'schema_version': result.get('schema_version', '1'),
        'request_id': result.get('request_id'),
        'hostname': result['hostname'],
        'feature_domain': result['feature_domain'],
        'verdict': verdict,
        'label': ('safe', 'malicious', 'suspicious')[verdict],
        'model_version': result.get('model_version', 'unknown'),
        'duration_ms': result.get('duration_ms'),
        'queue_wait_ms': result.get('queue_wait_ms', 0),
        'models': models,
    }


@app.get("/upload-policy")
async def upload_policy() -> dict:
    return {"max_upload_size": settings.max_upload_size,
            "report_ttl_seconds": settings.task_ttl_seconds,
            "sample_retention": "until_task_finishes"}


@app.get("/models")
async def models() -> dict:
    return {"count": len(DEFAULT_MODEL_NAMES), "models": DEFAULT_MODEL_NAMES, "catalog": _model_catalog()}


@app.get("/model-health")
async def model_health() -> dict:
    async with _model_health_lock:
        if monotonic_time.monotonic() - _model_health_cache['at'] < 5:
            return _model_health_cache['data']
        payload = await _fetch_model_health()
        _model_health_cache.update(at=monotonic_time.monotonic(), data=payload)
        return payload


_model_health_lock = asyncio.Lock()
_model_health_cache = {'at': float('-inf'), 'data': {}}


async def _fetch_model_health() -> dict:
    services = await asyncio.gather(*(_fetch_endpoint_health(base) for base in settings.codefender_api_bases))
    ready = [service for service in services if service.get('ready')]
    allowed, reason = model_runtime.admission_status()
    recovering = _endpoint_pool.recovering()
    return {
        'connected': any(service.get('connected') for service in services),
        'ready': bool(ready),
        'model_count': max((service.get('model_count', 0) for service in ready), default=0),
        'ready_workers': len(ready),
        'total_workers': len(services),
        'dispatch_paused': not allowed or bool(recovering),
        'queue_message': reason or ('模型请求曾异常中断，等待节点恢复或原任务结束' if recovering else ''),
        'recovering_workers': len(recovering),
        **task_store.scheduling_status(settings.large_sample_bytes),
        'service': {'workers': services},
    }


async def _fetch_endpoint_health(base) -> dict:
    url = f"{base}/readyz"
    try:
        response = await asyncio.to_thread(requests.get, url, timeout=(2, 3))
        if response.status_code != 503:
            response.raise_for_status()
        payload = response.json()
        usable = not (base in _endpoint_pool.recovering())
        if settings.model_monitor_path:
            usable = usable and bool(model_runtime.node_evidence(base).get('ready'))
        return {"connected": True, "ready": payload.get("ready") is True and usable, "model_count": payload.get("model_count", 0), "service": payload}
    except Exception as error:
        logger.warning("模型服务健康检查失败: %s", error)
        return {"connected": False, "ready": False, "model_count": 0, "detail": "模型服务暂不可用"}


@app.get("/stats", dependencies=[Depends(require_capability("stats.platform"))])
async def stats() -> dict:
    return stats_cache


@app.get("/detection-stats")
async def detection_stats(
    identity: Annotated[dict, Depends(require_capability("stats.platform"))],
) -> dict:
    if identity["user"]["role"] != "admin":
        raise HTTPException(403, "仅管理员可以查看检测统计")
    return await asyncio.to_thread(task_store.detection_summary)


@app.get('/public/detection-stats')
async def public_detection_stats() -> dict:
    summary = await asyncio.to_thread(task_store.detection_summary)
    return {name: summary[name] for name in (
        'received_total', 'completed_total', 'malicious_total', 'benign_total', 'failed_total',
        'cancelled_total', 'unsupported_total', 'pending_total', 'unique_completed_samples', 'monthly'
    ) if name in summary}


@app.get("/public/stats")
async def public_stats() -> dict:
    snapshot = stats_cache
    if snapshot.get("available") is not True:
        return {"available": False}

    samples = snapshot.get("samples") or {}
    domains = snapshot.get("domains") or {}
    return {
        "available": True,
        "updated_at": snapshot.get("updated_at"),
        "samples": {
            key: samples[key]
            for key in ("malicious_total", "benign_total", "monthly", "category", "platform", "family", "filetype", "distribution_totals")
            if key in samples
        },
        "domains": {key: domains[key] for key in ("total", "monthly", "source", "category") if key in domains},
    }


@app.get("/samples/{sha256}")
async def sample_by_sha256(sha256: str, request: Request) -> dict:
    """Look up a PE result by its content hash for the web search bar."""
    await _query_identity(request)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256 or ""):
        raise HTTPException(status_code=422, detail="请输入有效的 SHA256")
    query_id = await asyncio.to_thread(task_store.begin_hash_query, 'sha256', sha256.lower())
    try:
        record = await asyncio.to_thread(sample_repository.find_malicious, sha256)
    except RuntimeError as error:
        await asyncio.to_thread(task_store.finish_hash_query, query_id, 'failed')
        raise HTTPException(status_code=503, detail="样本库暂不可用") from error
    except BaseException:
        await asyncio.shield(asyncio.to_thread(task_store.finish_hash_query, query_id, 'failed'))
        raise
    await asyncio.to_thread(task_store.finish_hash_query, query_id, 'hit' if record else 'miss',
                            record.get('sha256') if record else None,
                            _stored_query_verdict(record) if record else None)
    if not record:
        raise HTTPException(status_code=404, detail="样本库中未找到该 SHA256")
    public_record = SampleRepository.public_fields(record)
    identity = public_record.get("identity", {})
    is_malicious = record.get('source') == 'malicious_pe'
    models = dict(public_record.get('model_results') or {})
    ensemble = public_record.get('codefender_result')
    if ensemble:
        models['集成结果'] = ensemble
    verdict = ((ensemble or {}).get('display_result') or (ensemble or {}).get('result')) if isinstance(ensemble, dict) else None
    return {
        "success": True,
        "database_hit": is_malicious,
        "record_found": True,
        "detection_mode": "models" if models else "sample_database",
        "detection_status": public_record.get('detection_status') or ('malicious' if is_malicious else 'completed'),
        "verdict": "Malicious" if is_malicious else verdict,
        "reason": "已读取检测结果" if models else "已读取样本记录",
        "is_pe": True,
        "filename": identity.get("文件名", "-"),
        "file_size": identity.get("文件大小", 0),
        "md5": identity.get("MD5", ""),
        "sha256": sha256.lower(),
        "sample_record": public_record,
        **saved_model_payload(record, DEFAULT_MODEL_NAMES),
        "model_version": public_record.get('model_version'),
        "detection_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


@app.get('/sample-search')
async def search_sample_hash(value: str, request: Request) -> dict:
    await _query_identity(request)
    return await _search_sample_hash(value)


@app.post('/sample-search')
async def search_sample_hash_encrypted(body: HashSearchRequest, request: Request, response: Response) -> dict:
    if request.headers.get('authorization'):
        await _query_identity(request, write=True)
    elif request.cookies.get(COOKIE_NAME):
        try:
            await _query_identity(request, write=True)
        except HTTPException as error:
            if error.status_code != 401:
                raise
            response.delete_cookie(COOKIE_NAME, path='/')
            response.delete_cookie(COOKIE_NAME, path='/auth')
    return await _search_sample_hash(body.value)


async def _search_sample_hash(value: str) -> dict:
    value = value.strip()
    try:
        kind = identify_hash(value)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    normalized = value.lower() if kind == 'sha256' else value.upper() if kind == 'tlsh' else value
    if kind != 'sha256' and sample_repository.sha256_only:
        raise HTTPException(status_code=422, detail='当前样本库仅支持SHA256精确查询')
    query_id = await asyncio.to_thread(task_store.begin_hash_query, kind, normalized)
    try:
        cached = await asyncio.to_thread(aidpe_outbox.cached_result, normalized) if kind == 'sha256' else None
        record = None if cached else await asyncio.to_thread(sample_repository.find_by_hash, normalized)
    except RuntimeError as error:
        await asyncio.to_thread(task_store.finish_hash_query, query_id, 'failed')
        raise HTTPException(status_code=503, detail='样本库暂不可用') from error
    except BaseException:
        await asyncio.shield(asyncio.to_thread(task_store.finish_hash_query, query_id, 'failed'))
        raise
    await asyncio.to_thread(task_store.finish_hash_query, query_id, 'hit' if record else 'miss',
                            record.get('sha256') if record else None,
                            _stored_query_verdict(record) if record else None)
    if cached:
        cached_models = dict(cached.get('models') or {})
        record = {'sha256': normalized, 'source': 'web_upload', 'model_version': cached.get('model_version'),
                  'detection_status': cached.get('detection_status'), 'codefender_result': cached.get('codefender_result'),
                  **cached_models}
    public_record = SampleRepository.public_fields(record)
    is_malicious = bool(record and record.get('source') == 'malicious_pe')
    models = dict(public_record.get('model_results') or {})
    ensemble = public_record.get('codefender_result')
    if ensemble:
        models['集成结果'] = ensemble
    ensemble_label = ((ensemble or {}).get('display_result') or (ensemble or {}).get('result')) if isinstance(ensemble, dict) else None
    identity = public_record.get('identity', {})
    return {
        'success': True, 'hash_search': True, 'hash_type': kind,
        'query_hash': normalized, 'database_hit': is_malicious,
        'record_found': bool(record),
        'cache_state': cached.get('_cache_state') if cached else None,
        'awaiting_replication': bool(cached and cached.get('_cache_state') in {'pending', 'writing'}),
        'detection_mode': 'models' if models else 'hash_search', 'model_skipped': True,
        'verdict': ('Malicious' if is_malicious else ensemble_label) if record else 'Unknown',
        'detection_status': public_record.get('detection_status') if record else 'not_detected',
        'reason': ('检测结果已暂存，正在同步到主数据库' if cached and cached.get('_cache_state') in {'pending', 'writing'} else '已读取检测结果' if record else
                   '样本库未匹配到该指纹' if sample_repository.configured else '样本库未配置'),
        'filename': identity.get('文件名', '-'),
        'sha256': identity.get('SHA256', normalized if kind == 'sha256' else ''),
        'md5': identity.get('MD5', ''), 'file_size': identity.get('文件大小', 0),
        'sample_record': public_record,
        **saved_model_payload(record, DEFAULT_MODEL_NAMES),
        'model_version': public_record.get('model_version'),
        'detection_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }


def _stored_query_verdict(record: dict) -> str:
    if record.get('source') == 'malicious_pe':
        return 'malicious_library'
    result = record.get('codefender_result')
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except ValueError:
            result = None
    label = ((result or {}).get('display_result') or (result or {}).get('result')) if isinstance(result, dict) else None
    return {'Malicious': 'malicious', 'Benign': 'benign'}.get(label, 'inconclusive')


async def _lookup_uploaded_sample(info: dict):
    """Cheap database preflight, independent of model queue capacity."""
    database_error = None
    try:
        sample_record = await asyncio.to_thread(sample_repository.find_malicious, info["sha256"])
    except RuntimeError as error:
        sample_record = None
        database_error = '样本库暂不可用'
        logger.warning("样本库查询不可用，转入模型检测流程: %s", error)

    if sample_record:
        public_record = SampleRepository.public_fields(sample_record)
        is_malicious = sample_record.get('source') == 'malicious_pe'
        model_results = dict(public_record.get('model_results') or {})
        ensemble = public_record.get('codefender_result')
        if ensemble:
            model_results['集成结果'] = ensemble
        verdict = ((ensemble or {}).get('display_result') or (ensemble or {}).get('result')) if isinstance(ensemble, dict) else None
        return _payload(
            info,
            detection_status=public_record.get('detection_status') or ('malicious' if is_malicious else 'completed'),
            detection_mode="models" if model_results else "sample_database",
            verdict="Malicious" if is_malicious else verdict,
            database_hit=is_malicious,
            record_found=True,
            database_error=None,
            model_skipped=True,
            sample_record=public_record,
            **({'exe_result': {}, 'results': {}} | saved_model_payload(sample_record, DEFAULT_MODEL_NAMES)),
            model_version=public_record.get('model_version'),
        ), None
    return None, database_error


async def _run_detection(file_path: Path, info: dict, on_progress=None, *, force_models=False) -> dict:
    # Recheck after waiting: the library may have gained this sample meanwhile.
    known_result, database_error = (None, None) if force_models else await _lookup_uploaded_sample(info)
    if known_result is not None:
        return known_result

    for attempt in range(21):
        try:
            options = {'include_de': True} if force_models else {}
            exe_result = await asyncio.to_thread(scan_file, file_path, on_progress=on_progress, **options)
            break
        except ModelServiceBusy:
            if attempt == 20:
                raise RuntimeError('模型服务持续繁忙，请稍后再试')
            await asyncio.sleep(3)
    if force_models:
        ensemble = exe_result.get('集成结果') or {}
        label = ensemble.get('display_result') or ensemble.get('result')
        if label not in ('Generic.ML.Low', 'Generic.ML.Medium', 'Generic.ML.High', 'Benign') or ensemble.get('source') == 'signature':
            raise RuntimeError('模型接口未返回 ML 联合等级，请检查开发诊断接口及引擎预检配置')
    return _payload(
        info,
        detection_status="completed",
        detection_mode="models",
        verdict=(exe_result.get('集成结果') or {}).get('result'),
        reason=None,
        database_hit=False,
        database_error=database_error,
        model_skipped=False,
        exe_result=exe_result,
        results=exe_result,
    )


async def _detection_worker() -> None:
    while True:
        abandoned = await asyncio.to_thread(task_store.cancel_abandoned)
        for path in abandoned:
            try:
                await asyncio.to_thread(Path(path).unlink, missing_ok=True)
            except OSError:
                logger.warning('取消任务样本暂未删除，交由定期清理: %s', path, exc_info=True)
        task_wakeup.clear()
        allowed, _ = model_runtime.admission_status()
        # An abandoned HTTP request may still be computing. Drain before any
        # new dispatch, including a large exclusive task on the other node.
        safe = allowed and not _endpoint_pool.recovering()
        row = await asyncio.to_thread(task_store.claim_next, settings.max_concurrent_scans,
                                      settings.large_sample_bytes,
                                      settings.max_queued_scans + settings.max_concurrent_scans) if safe else None
        if not row:
            try:
                await asyncio.wait_for(task_wakeup.wait(), timeout=1)
            except asyncio.TimeoutError:
                pass
            continue
        task_id = row['task_id']
        file_path = Path(row["file_path"])
        if row['request_source'] == 'batch':
            work = asyncio.create_task(_process_batch_item(row))
        else:
            work = asyncio.create_task(_process_detection_task(task_id, file_path, row))
        try:
            await asyncio.shield(work)
        except asyncio.CancelledError:
            # Cancelling the wait does not stop requests' worker thread.
            await work
            raise


async def _process_batch_item(row):
    task_id = row['task_id']
    try:
        if await asyncio.to_thread(task_store.memory_failure, row['sha256'], settings.model_revision):
            raise BatchInputFailure('MODEL_MEMORY_LIMIT')
        if settings.batch_directory_enabled:
            result = await asyncio.to_thread(scan_batch_item, row, task_store.mark_batch_submitted)
        else:
            result = await asyncio.to_thread(scan_batch_upload, row, task_store.mark_batch_submitted)
    except BatchDeferred as error:
        await asyncio.to_thread(task_store.finish_batch_attempt, task_id, 'deferred',
                                error_code=str(error), retry_seconds=30)
    except BatchInputFailure as error:
        await asyncio.to_thread(task_store.finish_batch_attempt, task_id, 'failed', error_code=str(error))
    except BatchUnknown as error:
        await asyncio.to_thread(task_store.finish_batch_attempt, task_id, 'needs_review', error_code=str(error))
    except Exception:
        logger.exception('批次条目执行异常 task_id=%s', task_id)
        await asyncio.to_thread(task_store.finish_batch_attempt, task_id, 'needs_review',
                                error_code='MODEL_STATUS_UNKNOWN')
    else:
        await asyncio.to_thread(task_store.finish_batch_attempt, task_id, 'completed', result=result)


async def _enqueue_failed_model_result(task_id: str, row: dict, info: dict) -> None:
    if row.get('request_source') not in ('web', 'account') or not info.get('is_pe'):
        return
    current = await asyncio.to_thread(task_store.get, task_id)
    progress = json.loads(current.get('progress_json') or '{}') if current else {}
    partial = progress.get('exe_result') or progress.get('results') or progress.get('models') or {}
    result = _payload(info, detection_status='failed', detection_mode='models',
                      database_hit=False, exe_result=partial, results=partial,
                      model_version=settings.model_revision)
    await asyncio.to_thread(aidpe_outbox.enqueue, result, settings.model_revision)


async def _process_detection_task(task_id: str, file_path: Path, row: dict) -> None:
    started = monotonic_time.monotonic()
    queued_seconds = max(0, (datetime.now() - datetime.fromisoformat(row['created_at'])).total_seconds())
    logger.info('检测任务开始 task_id=%s queued_seconds=%.3f', task_id, queued_seconds)
    try:
        if not file_path.is_file():
            raise FileNotFoundError('上传样本文件已不存在')
        from app.file_info import build_file_info
        info = await asyncio.to_thread(build_file_info, file_path, row['filename'])
        await asyncio.to_thread(task_store.set_metadata, task_id, info['sha256'], info['file_size'])
        if await asyncio.to_thread(task_store.memory_failure, info['sha256'], settings.model_revision):
            raise model_runtime.ModelTaskFailure(model_runtime.MEMORY_MESSAGE, code='MODEL_MEMORY_LIMIT')
        def progress(payload):
            task_store.update_progress(task_id, {'file_info': info, **payload})
        api_request = row.get('request_source') == 'api'
        result = await _run_detection(file_path, info, on_progress=None if api_request else progress,
                                      force_models=api_request or bool(row.get('force_models')))
        result['model_version'] = settings.model_revision
        result['uploaded_at'] = row.get('created_at')
        result['timing'] = {'queue_seconds': round(queued_seconds, 3),
                            'processing_seconds': round(monotonic_time.monotonic() - started, 3)}
        await asyncio.to_thread(task_store.complete, task_id, result)
        if result.get('detection_mode') == 'models' and result.get('is_pe') and not result.get('model_skipped'):
            await asyncio.to_thread(aidpe_outbox.enqueue, result, settings.model_revision)
        logger.info('检测任务完成 task_id=%s processing_seconds=%.3f', task_id, monotonic_time.monotonic() - started)
    except model_runtime.ModelTaskFailure as error:
        # The separate Docker observer may lag the socket disconnect briefly.
        is_oom = error.code == 'MODEL_MEMORY_LIMIT'
        for _ in range(12 if error.endpoint and settings.model_monitor_path else 0):
            is_oom = model_runtime.confirmed_oom(error)
            if is_oom:
                break
            await asyncio.sleep(0.5)
        detail = model_runtime.MEMORY_MESSAGE if is_oom else str(error)
        code = 'MODEL_MEMORY_LIMIT' if is_oom else error.code
        if is_oom:
            await asyncio.to_thread(task_store.remember_memory_failure, task_id, settings.model_revision, detail)
        await asyncio.to_thread(task_store.set_status, task_id, 'failed', detail, code, False)
        if 'info' in locals():
            try:
                await _enqueue_failed_model_result(task_id, row, info)
            except Exception:
                logger.exception('检测失败结果未能写入持久台账 task_id=%s', task_id)
        logger.error('检测任务终止 task_id=%s code=%s', task_id, code)
    except Exception as error:
        logger.exception('检测任务失败 task_id=%s', task_id)
        await asyncio.to_thread(task_store.set_status, task_id, 'failed', '检测任务失败，请联系管理员检查；未自动重复检测。', 'DETECTION_FAILED', False)
        if 'info' in locals():
            try:
                await _enqueue_failed_model_result(task_id, row, info)
            except Exception:
                logger.exception('检测失败结果未能写入持久台账 task_id=%s', task_id)
    finally:
        if row.get('request_source') in ('web', 'account') and row.get('sha256') and file_path.is_file():
            result = locals().get('result') or {}
            if result.get('record_found') and result.get('model_skipped'):
                try:
                    await asyncio.to_thread(file_path.unlink, missing_ok=True)
                except OSError:
                    logger.warning('已存在的样本上传临时文件未能清理 task_id=%s', task_id, exc_info=True)
            else:
                try:
                    await asyncio.to_thread(archive_detected_sample, file_path, settings.aidpe_sample_root,
                                            row['sha256'], result)
                    logger.info('网页上传样本已核验并进入短期归档 task_id=%s sha256=%s', task_id, row['sha256'])
                except Exception as error:
                    try:
                        await asyncio.to_thread(aidpe_outbox.enqueue_sample_archive, file_path,
                                                row['sha256'], result)
                    except Exception:
                        logger.exception('网页上传样本归档失败且待归档台账写入失败 task_id=%s sha256=%s',
                                         task_id, row['sha256'])
                    logger.warning('网页上传样本归档失败，原文件进入保护队列 task_id=%s sha256=%s error=%s',
                                   task_id, row['sha256'], type(error).__name__)
        else:
            try:
                await asyncio.to_thread(file_path.unlink, missing_ok=True)
            except OSError:
                logger.warning('样本清理失败 task_id=%s', task_id, exc_info=True)


async def _cleanup_loop() -> None:
    while True:
        try:
            await _retry_sample_archives()
            abandoned = await asyncio.to_thread(task_store.cancel_abandoned)
            abandoned += await asyncio.to_thread(task_store.expire_waiting, settings.max_queue_wait_seconds)
            pending_archives = await asyncio.to_thread(aidpe_outbox.pending_sample_archive_paths)
            for path in abandoned:
                if str(Path(path).resolve()) not in pending_archives:
                    await asyncio.to_thread(Path(path).unlink, missing_ok=True)
            paths = await asyncio.to_thread(task_store.cleanup)
            for path in paths:
                if str(Path(path).resolve()) not in pending_archives:
                    await asyncio.to_thread(Path(path).unlink, missing_ok=True)
            if settings.upload_dir.exists():
                orphan_paths = await asyncio.to_thread(
                    task_store.orphan_paths, settings.upload_dir,
                    monotonic_time.time() - settings.orphan_ttl_seconds)
                for path in orphan_paths:
                    if str(path.resolve()) not in pending_archives:
                        await asyncio.to_thread(path.unlink, missing_ok=True)
        except Exception:
            logger.exception('过期任务清理失败')
        await asyncio.sleep(5)


async def _retry_sample_archives() -> None:
    entries = await asyncio.to_thread(aidpe_outbox.claim_sample_archives)
    for entry in entries:
        source = Path(entry["source_path"])
        destination = settings.aidpe_sample_root / entry["category"] / f"{entry['sha256']}.sample"
        try:
            if source.is_file():
                await asyncio.to_thread(archive_detected_sample, source, settings.aidpe_sample_root,
                                        entry["sha256"], {"sample_category": entry["category"]})
            elif destination.is_file() and await asyncio.to_thread(sha256_file, destination) == entry["sha256"]:
                pass
            else:
                raise FileNotFoundError("Pending sample archive source is missing")
            await asyncio.to_thread(aidpe_outbox.complete_sample_archive, entry["sha256"])
        except Exception as error:
            await asyncio.to_thread(aidpe_outbox.retry_sample_archive, entry["sha256"], type(error).__name__)
            logger.warning("web sample remains protected in upload storage sha256=%s error=%s",
                           entry["sha256"], type(error).__name__)


class UploadPreflight(BaseModel):
    sha256: str = Field(min_length=64, max_length=64, pattern=r'^[a-fA-F0-9]{64}$')
    filename: str = Field(min_length=1, max_length=255)
    file_size: int = Field(strict=True, ge=0)
    force_models: bool = Field(default=False, strict=True)


@app.post('/detect/preflight')
async def upload_preflight(body: UploadPreflight, request: Request, response: Response,
                           x_detection_id: str = Header(default='')) -> dict:
    if request.headers.get('authorization'):
        raise HTTPException(403, '请使用账号检测入口')
    await _active_guest_session(request, response)
    if body.file_size > settings.max_upload_size:
        raise HTTPException(413, detail='文件超过上传大小限制')
    return await _upload_preflight(body, x_detection_id)


async def _account_identity(request: Request):
    if not request.cookies.get(COOKIE_NAME):
        raise HTTPException(401, '请登录账号')
    check_origin(request)
    try:
        return await asyncio.to_thread(SessionService(platform_service()).require_csrf,
                                       request.cookies.get(COOKIE_NAME), request.headers.get('x-csrf-token'))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail='登录状态暂时无法读取') from None


async def _active_guest_session(request: Request, response: Response):
    """Reject a live account from guest endpoints and expire stale browser cookies."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        await asyncio.to_thread(SessionService(platform_service()).identity, token)
    except HTTPException as error:
        if error.status_code != 401:
            raise
        response.delete_cookie(COOKIE_NAME, path='/')
        response.delete_cookie(COOKIE_NAME, path='/auth')
        return None
    except Exception:
        raise HTTPException(status_code=503, detail='登录状态暂时无法读取，请稍后重试') from None
    raise HTTPException(403, '当前账号已登录，请使用账号检测入口')


async def _api_key_identity(request: Request):
    return await _authenticate_api_key(request, 'detection.file')


async def _query_api_key_identity(request: Request):
    return await _authenticate_api_key(request, 'query.sha256')


async def _authenticate_api_key(request: Request, capability: str):
    authorization = request.headers.get('authorization')
    if not authorization:
        raise HTTPException(401, '请提供有效的 API Key')
    try:
        return await asyncio.to_thread(ApiKeyService(platform_service().database).authenticate,
                                       authorization, capability)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, 'API Key 校验服务暂不可用') from None


async def _apt_session_identity(request: Request):
    if not request.cookies.get(COOKIE_NAME):
        raise HTTPException(401, '请登录账号')
    if request.headers.get('sec-fetch-site', '').lower() == 'cross-site':
        raise HTTPException(403, 'APT 样本下载请求来源未获授权')
    check_origin(request)
    try:
        identity = await asyncio.to_thread(SessionService(platform_service()).identity,
                                           request.cookies.get(COOKIE_NAME))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, '登录状态暂时无法读取') from None
    user = identity['user']
    if user.get('role') not in ('advanced', 'admin') or 'download.sample' not in user['capabilities']:
        raise HTTPException(403, 'APT 样本仅对高级用户开放')
    return user


async def _apt_api_identity(request: Request):
    identity = await _authenticate_api_key(request, 'download.sample')
    if identity.get('role') not in ('advanced', 'admin'):
        raise HTTPException(403, 'APT 样本 API 仅对高级用户开放')
    return identity


async def _apt_rate_limit(user_id: int):
    try:
        policy = await asyncio.to_thread(
            ApiKeyService(platform_service().database).policy_for, user_id, 'query.sha256')
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, '查询频率策略暂不可用') from None
    try:
        await asyncio.to_thread(task_store.limit_resource_poll, user_id, 'apt_samples', policy)
    except QuotaExceeded as error:
        raise HTTPException(429, str(error), headers={'Retry-After': str(error.retry_after)}) from None


@app.get('/apt/samples')
async def list_apt_samples(request: Request, limit: int = Query(default=50, ge=1, le=100),
                          after: str | None = Query(default=None, max_length=64)):
    user = await _apt_session_identity(request)
    await _apt_rate_limit(user['id'])
    payload = await asyncio.to_thread(apt_sample_store.list_samples, limit, after)
    payload['download_usage'] = await asyncio.to_thread(apt_sample_store.usage, user['id'])
    payload['web_download_format'] = 'encrypted_zip'
    return payload


@app.get('/api/v1/apt/samples')
async def list_apt_samples_api(request: Request, limit: int = Query(default=50, ge=1, le=100),
                               after: str | None = Query(default=None, max_length=64)):
    identity = await _apt_api_identity(request)
    await _apt_rate_limit(identity['user_id'])
    response = await asyncio.to_thread(apt_sample_store.list_samples, limit, after)
    response['download_usage'] = await asyncio.to_thread(apt_sample_store.usage, identity['user_id'])
    return response


@app.get('/apt/samples/{sha256}/download')
async def download_apt_sample_web(sha256: str, request: Request):
    user = await _apt_session_identity(request)
    await _apt_rate_limit(user['id'])
    path = await asyncio.to_thread(apt_sample_store.sample_path, sha256)
    sample = await asyncio.to_thread(apt_sample_store.verify_sample, sha256, path)

    def make_archive():
        archive_file = tempfile.TemporaryFile()
        try:
            with pyzipper.AESZipFile(archive_file, 'w', compression=pyzipper.ZIP_DEFLATED,
                                     encryption=pyzipper.WZ_AES) as archive:
                archive.setpassword(b'infected')
                with archive.open(f'{sha256.lower()}.exe', 'w') as destination:
                    shutil.copyfileobj(sample, destination, 1024 * 1024)
            size = archive_file.tell()
            archive_file.seek(0)
            return archive_file, size
        except Exception:
            archive_file.close()
            raise
        finally:
            sample.close()

    archive, size = await asyncio.to_thread(make_archive)
    try:
        await asyncio.to_thread(apt_sample_store.reserve_download, user['id'], size)
    except Exception:
        archive.close()
        raise

    async def archive_body():
        try:
            while chunk := await asyncio.to_thread(archive.read, 1024 * 1024):
                yield chunk
        finally:
            archive.close()

    return StreamingResponse(archive_body(), media_type='application/zip', headers={
        'Content-Disposition': f'attachment; filename="{sha256.lower()}.zip"',
        'Content-Length': str(size), 'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
    })


@app.get('/api/v1/apt/samples/{sha256}/download')
async def download_apt_sample_api(sha256: str, request: Request):
    identity = await _apt_api_identity(request)
    await _apt_rate_limit(identity['user_id'])
    return await _apt_download_response(sha256, identity['user_id'], request)


async def _apt_download_response(sha256: str, user_id: int, request: Request):
    path = await asyncio.to_thread(apt_sample_store.sample_path, sha256)
    file_size = path.stat().st_size
    start, end, status = apt_sample_store.parse_range(request.headers.get('range'), file_size)
    sample = await asyncio.to_thread(apt_sample_store.verify_sample, sha256, path)
    try:
        await asyncio.to_thread(apt_sample_store.reserve_download, user_id, end - start + 1)
    except Exception:
        sample.close()
        raise
    sample.seek(start)

    async def body():
        remaining = end - start + 1
        try:
            while remaining:
                chunk = await asyncio.to_thread(sample.read, min(1024 * 1024, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk
        finally:
            sample.close()

    headers = {
        'Content-Disposition': f'attachment; filename="{sha256.lower()}.exe"',
        'Content-Length': str(end - start + 1), 'Accept-Ranges': 'bytes',
        'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff',
    }
    if status == 206:
        headers['Content-Range'] = f'bytes {start}-{end}/{file_size}'
    return StreamingResponse(body(), status_code=status, media_type='application/octet-stream', headers=headers)


async def _query_identity(request: Request, write=False):
    authorization = request.headers.get('authorization')
    if authorization:
        identity = await _query_api_key_identity(request)
        if 'query.sha256' not in identity['capabilities']:
            raise HTTPException(403, '当前 API Key 没有样本查询权限')
        policy = identity['policy']
        if not policy['enabled']:
            raise HTTPException(403, '当前 API Key 的样本查询功能已停用')
        if identity.get('role') != 'admin':
            try:
                await asyncio.to_thread(task_store.limit_api_poll, identity['user_id'], policy)
            except QuotaExceeded as error:
                raise HTTPException(429, str(error), headers={'Retry-After': str(error.retry_after)}) from None
        return identity
    if not request.cookies.get(COOKIE_NAME):
        raise HTTPException(401, '请登录账号')
    check_origin(request)
    try:
        sessions = SessionService(platform_service())
        if write:
            identity = await asyncio.to_thread(sessions.require_csrf, request.cookies.get(COOKIE_NAME),
                                               request.headers.get('x-csrf-token'))
            if 'query.sha256' not in identity['user']['capabilities']:
                raise HTTPException(403, '当前账号没有样本查询权限')
        else:
            identity = await asyncio.to_thread(sessions.require_capability,
                                               request.cookies.get(COOKIE_NAME), 'query.sha256')
        return identity['user']
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, '查询权限暂时不可用') from None


app.include_router(create_batch_router(lambda: task_store, _account_identity))


@app.post('/detect/account/api-usage')
async def account_api_usage(request: Request, response: Response):
    identity = await _account_identity(request)
    user = identity['user']
    try:
        policy = await asyncio.to_thread(ApiKeyService(platform_service().database).account_policy, user['id'])
        usage = await asyncio.to_thread(task_store.api_usage, user['id'], policy)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, 'API用量暂时无法读取，请稍后重试') from None
    response.headers['Cache-Control'] = 'no-store'
    usage['capability_allowed'] = 'detection.file' in user['capabilities']
    return usage


@app.post('/detect/account/preflight')
async def account_upload_preflight(body: UploadPreflight, request: Request,
                                   x_detection_id: str = Header(default='')) -> dict:
    identity = await _account_identity(request)
    if 'detection.file' not in identity['user']['capabilities']:
        raise HTTPException(403, '当前账号没有文件检测权限')
    if 'query.sha256' not in identity['user']['capabilities']:
        raise HTTPException(403, '当前账号没有样本查询权限')
    return await _upload_preflight(body, x_detection_id, identity['user']['id'])


async def _upload_preflight(body: UploadPreflight, x_detection_id: str, owner_user_id=None) -> dict:
    """A miss is only a precheck, never a second query/detection counter."""
    request_source = 'web' if owner_user_id is None else 'account'
    if not re.fullmatch(r'[a-f0-9]{32}', x_detection_id):
        raise HTTPException(status_code=400, detail='检测请求标识无效')
    sha256 = body.sha256.lower()
    if body.file_size > settings.max_upload_size:
        raise HTTPException(status_code=413, detail='文件超过网页上传大小限制')
    existing = await asyncio.to_thread(task_store.get, x_detection_id)
    if existing:
        if (existing.get('request_source') != request_source
                or existing.get('owner_user_id') != owner_user_id):
            raise HTTPException(status_code=404, detail='检测任务不存在或已过期')
        if existing.get('sha256') != sha256:
            raise HTTPException(status_code=409, detail='此请求标识已用于另一个文件')
        return {**task_store.public_status(existing), 'upload_required': False}
    if await asyncio.to_thread(task_store.request_was_recorded, x_detection_id):
        raise HTTPException(status_code=409, detail='此请求已结束且报告已过期，请重新选择文件')
    if body.force_models:
        estimate = await asyncio.to_thread(task_store.duration_estimate, body.file_size, settings.model_revision)
        return {'upload_required': True, 'request_id': x_detection_id, 'sha256': sha256, 'duration_estimate': estimate}
    try:
        record = await asyncio.to_thread(sample_repository.find_malicious, sha256)
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail='样本库暂不可用，请稍后重试') from error
    if not record:
        return {'upload_required': True, 'request_id': x_detection_id, 'sha256': sha256,
                'duration_estimate': await asyncio.to_thread(task_store.duration_estimate, body.file_size, settings.model_revision)}
    public_record = SampleRepository.public_fields(record)
    needs_model_upgrade = _record_needs_model_upgrade(public_record)
    if needs_model_upgrade:
        return {
            'upload_required': True, 'force_models': True,
            'request_id': x_detection_id, 'sha256': sha256,
            'reason': '已有结果不是当前模型版本，需重新检测',
            'duration_estimate': await asyncio.to_thread(
                task_store.duration_estimate, body.file_size, settings.model_revision),
        }
    is_malicious = public_record.get('source') == 'malicious_pe'
    model_results = dict(public_record.get('model_results') or {})
    ensemble = public_record.get('codefender_result')
    if ensemble:
        model_results['集成结果'] = ensemble
    ensemble_label = ((ensemble or {}).get('display_result') or (ensemble or {}).get('result')) if isinstance(ensemble, dict) else None
    result = {
        # This is still a file-upload result. The UI uses hash_search to choose
        # the visible workbench tab, so marking this preflight hit as a manual
        # SHA256 search hides the completed report while FILE remains active.
        'success': True, 'hash_search': False, 'hash_type': 'sha256', 'query_hash': sha256,
        'sha256': sha256, 'filename': body.filename, 'original_filename': body.filename,
        'file_size': body.file_size, 'is_pe': True, 'pe_structure_checked': False,
        'file_uploaded': False, 'database_hit': is_malicious, 'record_found': True, 'model_skipped': True,
        'detection_mode': 'models' if model_results else 'sample_database',
        'detection_status': public_record.get('detection_status') or ('malicious' if is_malicious else 'completed'),
        'verdict': 'Malicious' if is_malicious else ensemble_label,
        'reason': '已读取检测结果' if model_results else '已读取样本记录',
        'sample_record': public_record,
        **saved_model_payload(record, DEFAULT_MODEL_NAMES),
        'model_version': public_record.get('model_version'),
        'detection_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    try:
        info = {'filename': body.filename, 'sha256': sha256, 'file_size': body.file_size}
        row = await asyncio.to_thread(task_store.record_account_result, x_detection_id, owner_user_id, info, result)
    except (ValueError, ExpiredRequest) as error:
        raise HTTPException(status_code=409, detail='此请求标识已使用，请重新选择文件') from error
    return {**task_store.public_status(row), 'upload_required': False}


def _record_needs_model_upgrade(public_record: dict) -> bool:
    """Return whether a stored sample must be analyzed by the active model revision."""
    if public_record.get('model_version') != settings.model_revision:
        return True
    if public_record.get('detection_status') != 'completed':
        return True
    models = public_record.get('model_results') or {}
    if not all(name in models for name in DEFAULT_MODEL_NAMES):
        return True
    return not isinstance(public_record.get('codefender_result'), dict)


async def _aidpe_result_loop() -> None:
    while True:
        entry = await asyncio.to_thread(aidpe_outbox.claim_due)
        if not entry:
            await asyncio.sleep(5)
            continue
        try:
            await asyncio.to_thread(aidpe_writer.write, entry['payload'])
            replicated = False
            for _ in range(60):
                record = await asyncio.to_thread(sample_repository.find_malicious, entry['sha256'])
                if record and _replicated_result_matches(record, entry['payload']):
                    replicated = True
                    break
                await asyncio.sleep(5)
            if not replicated:
                raise RuntimeError('Primary result awaits TXY replica readback')
            await asyncio.to_thread(aidpe_outbox.mark_replicated, entry['sha256'])
            logger.info('AIDefender_PE result replicated sha256=%s', entry['sha256'])
        except asyncio.CancelledError:
            raise
        except Exception as error:
            await asyncio.to_thread(aidpe_outbox.mark_retry, entry['sha256'], entry['attempts'], type(error).__name__)
            logger.warning('AIDefender_PE result remains in durable outbox sha256=%s error=%s',
                           entry['sha256'], type(error).__name__)


def _replicated_result_matches(record: dict, payload: dict) -> bool:
    if (record.get('source') not in ('web_upload', 'malicious_pe')
            or record.get('model_version') != payload.get('model_version')
            or record.get('detection_status') != payload.get('detection_status')):
        return False

    def decoded(value):
        if isinstance(value, str):
            try:
                return json.loads(value)
            except ValueError:
                return value
        return value

    for name, value in (payload.get('models') or {}).items():
        if decoded(record.get(name)) != value:
            return False
    return decoded(record.get('codefender_result')) == payload.get('codefender_result')


@app.post("/detect")
async def detect(request: Request, response: Response, x_detection_id: str = Header(default=''),
                 x_expected_sha256: str = Header(default=''), force_models: bool = False) -> dict:
    if request.headers.get('authorization'):
        raise HTTPException(403, '请使用账号检测入口')
    await _active_guest_session(request, response)
    async with single_file_form(request) as form:
        items = list(form.multi_items())
        if len(items) != 1 or items[0][0] != 'file' or not isinstance(items[0][1], StarletteUploadFile):
            raise HTTPException(422, '每次必须且只能上传一个 file 文件')
        return await _account_detect_file(None, response, items[0][1], x_detection_id, x_expected_sha256, force_models)


@app.post('/detect/account')
async def account_detect(request: Request, response: Response,
                         x_detection_id: str = Header(default=''),
                         x_expected_sha256: str = Header(default=''), force_models: bool = False) -> dict:
    identity = await _account_identity(request)
    if not {'detection.file', 'query.sha256'}.issubset(identity['user']['capabilities']):
        raise HTTPException(403, '当前账号没有文件检测或样本查询权限')
    async with single_file_form(request) as form:
        items = list(form.multi_items())
        if len(items) != 1 or items[0][0] != 'file' or not isinstance(items[0][1], StarletteUploadFile):
            raise HTTPException(422, '每次必须且只能上传一个 file 文件')
        return await _account_detect_file(identity, response, items[0][1], x_detection_id, x_expected_sha256, force_models)


async def _account_detect_file(identity, response, file, x_detection_id, x_expected_sha256, force_models=False):
    if identity and not {'detection.file', 'query.sha256'}.issubset(identity['user']['capabilities']):
        raise HTTPException(403, detail='当前账号没有文件检测或样本查询权限')
    owner_user_id = identity['user']['id'] if identity else None
    request_source = 'account' if identity else 'web'
    if not re.fullmatch(r'[a-f0-9]{32}', x_detection_id) or not re.fullmatch(r'[a-fA-F0-9]{64}', x_expected_sha256):
        raise HTTPException(status_code=400, detail='检测请求标识或SHA256格式无效')
    sha256 = x_expected_sha256.lower()
    existing = await asyncio.to_thread(task_store.get, x_detection_id)
    if existing:
        if existing.get('request_source') != request_source or existing.get('owner_user_id') != owner_user_id:
            raise HTTPException(status_code=404, detail='检测任务不存在或已过期')
        if existing.get('sha256') != sha256:
            raise HTTPException(status_code=409, detail='此请求标识已用于另一个文件')
        return _public_task_status(existing)
    if await asyncio.to_thread(task_store.request_was_recorded, x_detection_id):
        raise HTTPException(status_code=409, detail='此请求标识已使用，请重新选择文件')
    file_path = None
    keep_file = False
    try:
        try:
            saving = asyncio.create_task(save_upload(file))
            try:
                file_path, info = await asyncio.shield(saving)
            except asyncio.CancelledError:
                file_path, info = await saving
                raise
        except ValueError as error:
            raise HTTPException(status_code=413, detail=str(error)) from error
        except UploadStorageFull as error:
            raise HTTPException(status_code=507, detail=str(error)) from error
        if info['sha256'] != sha256:
            raise HTTPException(status_code=409, detail='上传文件SHA256与本机预查不一致，未提交模型')
        if not info['is_pe']:
            result = _payload(info, detection_status='unsupported', detection_mode='rejected', verdict=None,
                              reason=info['pe_info'].get('reason') or '不是有效PE样本',
                              model_skipped=True, database_hit=False)
        else:
            result, _ = (None, None) if force_models else await _lookup_uploaded_sample(info)
        if result is not None:
            row = await asyncio.to_thread(task_store.record_account_result, x_detection_id, owner_user_id, info, result)
        elif await asyncio.to_thread(task_store.memory_failure, sha256, settings.model_revision):
            row = await asyncio.to_thread(task_store.record_account_result, x_detection_id, owner_user_id, info,
                                          error=model_runtime.MEMORY_MESSAGE, error_code='MODEL_MEMORY_LIMIT')
        else:
            admission = asyncio.create_task(asyncio.to_thread(
                task_store.create, x_detection_id, info['filename'], file_path,
                settings.max_queued_scans + settings.max_concurrent_scans,
                sha256=sha256, request_source=request_source, file_size=info['file_size'],
                owner_user_id=owner_user_id, force_models=force_models))
            try:
                row = await asyncio.shield(admission)
            except asyncio.CancelledError:
                row = await admission
                keep_file = row['file_path'] == str(file_path)
                task_wakeup.set()
                raise
            keep_file = row['file_path'] == str(file_path)
            if keep_file:
                task_wakeup.set()
        if row['status'] in ('queued', 'running'):
            response.status_code = 202
        return _public_task_status(row)
    except QueueFull:
        raise HTTPException(status_code=429, detail='检测服务繁忙，请稍后重试', headers={'Retry-After': '5'}) from None
    except (ValueError, ExpiredRequest):
        raise HTTPException(status_code=409, detail='此请求标识已使用，请重新选择文件') from None
    finally:
        if file_path is not None and not keep_file:
            await asyncio.to_thread(file_path.unlink, missing_ok=True)


@app.get("/detect/tasks/{task_id}")
async def detection_task_status(task_id: str, identity: dict = Depends(_account_identity)) -> dict:
    raise HTTPException(status_code=410, detail='旧接口已停用，请使用账号任务查询接口 /detect/account/tasks/query')


@app.post('/detect/tasks/query')
async def detection_task_status_secure(body: WebTaskQuery, response: Response) -> dict:
    response.headers['Cache-Control'] = 'no-store'
    row = await asyncio.to_thread(task_store.get, body.task_id)
    if not row or row.get('request_source') != 'web' or row.get('owner_user_id') is not None:
        raise HTTPException(status_code=404, detail='检测任务不存在或已过期')
    await asyncio.to_thread(task_store.heartbeat, body.task_id)
    return _public_task_status(row)


@app.post('/detect/account/tasks/query')
async def account_detection_task_status(body: WebTaskQuery, request: Request, response: Response) -> dict:
    response.headers['Cache-Control'] = 'no-store'
    try:
        identity = await asyncio.to_thread(
            SessionService(platform_service()).require_capability, request.cookies.get(COOKIE_NAME), 'detection.file')
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail='登录状态暂时无法读取') from None
    if 'detection.file' not in identity['user']['capabilities']:
        raise HTTPException(403, '当前账号没有文件检测权限')
    row = await asyncio.to_thread(task_store.get_for_owner, body.task_id, identity['user']['id'])
    if not row:
        raise HTTPException(status_code=404, detail='检测任务不存在或已过期')
    return _public_task_status(row)


@app.post('/detect/account/tasks/list')
async def account_detection_task_list(body: AccountTaskListQuery, request: Request, response: Response) -> dict:
    response.headers['Cache-Control'] = 'no-store'
    try:
        identity = await asyncio.to_thread(
            SessionService(platform_service()).require_capability, request.cookies.get(COOKIE_NAME), 'detection.file')
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail='登录状态暂时无法读取') from None
    if 'detection.file' not in identity['user']['capabilities']:
        raise HTTPException(403, '当前账号没有文件检测权限')
    if body.date_from and body.date_to and body.date_from > body.date_to:
        raise HTTPException(422, '开始日期应早于或等于结束日期')
    if body.date_to == date.max:
        raise HTTPException(422, '结束日期超出支持范围')
    # The queue stores local wall-clock timestamps. Convert Beijing date bounds
    # into that clock before filtering, including the entire selected end date.
    start_at = (datetime.combine(body.date_from, time.min, ZoneInfo('Asia/Shanghai'))
                .astimezone().replace(tzinfo=None).isoformat()) if body.date_from else None
    end_at = (datetime.combine(body.date_to + timedelta(days=1), time.min, ZoneInfo('Asia/Shanghai'))
              .astimezone().replace(tzinfo=None).isoformat()) if body.date_to else None
    return await asyncio.to_thread(task_store.list_for_owner, identity['user']['id'], body.limit,
                                   body.before_id, body.q.strip(), body.status, start_at, end_at)


@app.post('/detect/tasks/leave', status_code=202)
async def detection_task_leave_secure(body: WebTaskQuery) -> dict:
    row = await asyncio.to_thread(task_store.get, body.task_id)
    if not row or row.get('request_source') != 'web' or row.get('owner_user_id') is not None:
        raise HTTPException(status_code=404, detail='检测任务不存在或已过期')
    await asyncio.to_thread(task_store.leave, body.task_id)
    return {'accepted': True}


@app.post('/detect/tasks/{task_id}/leave', status_code=202)
async def detection_task_leave(task_id: str, identity: dict = Depends(_account_identity)) -> dict:
    raise HTTPException(status_code=410, detail='旧接口已停用，请使用账号任务接口')


_api_uploads_inflight = 0
API_ML_LABELS = ('Generic.ML.Low', 'Generic.ML.Medium', 'Generic.ML.High', 'Benign')


def _api_error(request_id, status_code, detail, **extra):
    return JSONResponse({'result': 'Failed', 'detail': detail, **extra}, status_code=status_code,
                        headers={'X-Detection-ID': request_id})


def _public_task_status(row):
    payload = task_store.public_status(row)
    if row['status'] == 'queued':
        allowed, reason = model_runtime.admission_status()
        if not allowed:
            payload['queue_message'] = reason
        elif _endpoint_pool.recovering():
            payload['queue_message'] = '模型服务异常中断，正在等待恢复；请勿重复上传'
        elif row.get('file_size', 0) >= settings.large_sample_bytes:
            payload['queue_message'] = '大样本已排队，等待当前任务结束后独占模型分析'
        else:
            payload['queue_message'] = f"正在排队，前方还有 {row.get('tasks_ahead', 0)} 个任务"
    return payload


async def _api_final_result(row, response, wait_seconds, *, include_details=False):
    task_id = row['task_id']
    result_url = '/api/v2/detect/tasks/query'
    response.headers['X-Detection-ID'] = task_id
    response.headers['Location'] = result_url
    deadline = monotonic_time.monotonic() + wait_seconds
    while row['status'] in ('queued', 'running') and monotonic_time.monotonic() < deadline:
        await asyncio.sleep(min(0.5, max(0, deadline - monotonic_time.monotonic())))
        row = await asyncio.to_thread(task_store.get, task_id)
        if not row:
            return _api_error(task_id, 410, '检测结果已过期，请使用新的请求标识提交')
    if row['status'] == 'completed':
        result = json.loads(row['result_json'])
        ensemble = (result.get('exe_result') or {}).get('集成结果') or {}
        label = ensemble.get('display_result') or ensemble.get('result')
        if label not in API_ML_LABELS:
            return _api_error(task_id, 502, '模型服务没有返回有效联合判定')
        if include_details:
            # Opt-in batch collection shares the normal queue and model admission.
            # No local/remote database is written by this response projection.
            models = {name: value for name, value in (result.get('exe_result') or {}).items()
                      if name in DEFAULT_MODEL_NAMES and isinstance(value, dict)}
            model_summary = dict(ensemble)
            model_summary.update(total_models=len(DEFAULT_MODEL_NAMES), ok_models=len(models),
                                 excluded_models=len(DEFAULT_MODEL_NAMES) - len(models), source='models')
            return {'result': label, 'sha256': result.get('sha256'),
                    'model_results': models, 'codefender_result': model_summary,
                    'model_revision': settings.model_revision,
                    'detection_time': result.get('detection_time', '')}
        return {'result': label}
    if row['status'] in ('failed', 'cancelled'):
        return _api_error(task_id, 502, row.get('error') or '模型检测失败',
                          error_code=row.get('error_code') or 'DETECTION_FAILED',
                          retryable=bool(row.get('retryable')), task_id=task_id)
    response.status_code = 202
    return {'status': row['status'], 'task_id': task_id, 'result_url': result_url,
            'queue_message': _public_task_status(row).get('queue_message', '')}


async def _api_batch_identity(request: Request):
    identity = await _authenticate_api_key(request, 'detection.batch')
    return {'user': {'id': identity['user_id'], 'role': identity['role'],
                     'capabilities': identity['capabilities'], 'api_policy': identity['policy']}}


app.include_router(create_batch_router(lambda: task_store, _api_batch_identity,
                                      prefix='/api/v2/detect/batches', source='api'))


@app.post('/api/v2/detect', tags=['Key检测'], summary='使用账号Key提交一个样本')
async def key_api_detect(request: Request, response: Response,
                         identity: dict = Depends(_api_key_identity),
                         x_detection_id: str = Header(pattern=r'^[a-f0-9]{32}$'),
                         x_expected_sha256: str = Header(pattern=r'^[a-fA-F0-9]{64}$'),
                         wait_seconds: int = Query(default=0, ge=0, le=600),
                         include_details: bool = Query(default=False)):
    return await _submit_api_file(request, response, identity, x_detection_id, x_expected_sha256,
                                  wait_seconds, include_details)


async def _submit_api_file(request, response, identity, x_detection_id, x_expected_sha256,
                           wait_seconds, include_details):
    global _api_uploads_inflight
    owner = identity['user_id']
    sha256 = x_expected_sha256.lower()
    existing = await asyncio.to_thread(task_store.get, x_detection_id)
    if existing:
        if (existing['request_source'] != 'api' or existing['owner_user_id'] != owner
                or (sha256 and existing['sha256'] != sha256)):
            raise HTTPException(409, '请求编号已用于其他任务或文件')
        return await _api_final_result(existing, response, wait_seconds,
                                       include_details=include_details)
    if await asyncio.to_thread(task_store.request_was_recorded, x_detection_id):
        raise HTTPException(410, '请求编号已过期，请使用新的编号')
    file_path = None
    keep_file = False
    try:
        if _api_uploads_inflight >= 2:
            raise HTTPException(429, '上传服务繁忙，请稍后重试', headers={'Retry-After': '30'})
        _api_uploads_inflight += 1
        try:
            async with single_file_form(request) as form:
                items = list(form.multi_items())
                if len(items) != 1 or items[0][0] != 'file' or not isinstance(items[0][1], StarletteUploadFile):
                    raise HTTPException(422, '每次必须且只能上传一个 file 文件')
                try:
                    saving = asyncio.create_task(save_upload(items[0][1]))
                    try:
                        file_path, info = await asyncio.shield(saving)
                    except asyncio.CancelledError:
                        file_path, info = await saving
                        raise
                except ValueError as error:
                    raise HTTPException(413, str(error)) from None
                except UploadStorageFull as error:
                    raise HTTPException(507, str(error)) from None
        finally:
            _api_uploads_inflight -= 1
        if sha256 and info['sha256'] != sha256:
            raise HTTPException(422, '上传文件 SHA256 与预期不一致')
        sha256 = info['sha256']
        if not info['is_pe']:
            raise HTTPException(422, '不是有效 PE 样本')
        if await asyncio.to_thread(task_store.memory_failure, sha256, settings.model_revision):
            row = await asyncio.to_thread(
                task_store.record_rejection, x_detection_id, info, 'api',
                model_runtime.MEMORY_MESSAGE, 'MODEL_MEMORY_LIMIT', owner)
            if (row.get('request_source') != 'api' or row.get('owner_user_id') != owner
                    or row.get('sha256') != sha256):
                raise HTTPException(409, '请求编号已用于其他任务或文件')
            return await _api_final_result(row, response, 0, include_details=include_details)
        admission = asyncio.create_task(asyncio.to_thread(
            task_store.create, x_detection_id, info['filename'], file_path,
            settings.max_queued_scans + settings.max_concurrent_scans,
            sha256=sha256, request_source='api', file_size=info['file_size'],
            owner_user_id=owner, api_policy=identity['policy']))
        try:
            row = await asyncio.shield(admission)
        except asyncio.CancelledError:
            row = await admission
            keep_file = row['file_path'] == str(file_path)
            task_wakeup.set()
            raise
        keep_file = row['file_path'] == str(file_path)
        task_wakeup.set()
        return await _api_final_result(row, response, wait_seconds,
                                       include_details=include_details)
    except QuotaExceeded as error:
        raise HTTPException(429, str(error), headers={'Retry-After': str(error.retry_after)}) from None
    except QueueFull:
        raise HTTPException(429, '模型队列已满，请稍后重试', headers={'Retry-After': '30'}) from None
    except ExpiredRequest:
        raise HTTPException(410, '请求编号已过期，请使用新的编号') from None
    except ValueError:
        raise HTTPException(409, '请求编号已用于其他任务或文件') from None
    finally:
        if file_path is not None and not keep_file:
            await asyncio.to_thread(file_path.unlink, missing_ok=True)


@app.post('/api/v2/detect/tasks/query', tags=['Key检测'], summary='查询本人Key任务，不扣样本额度')
async def key_api_result(body: ApiTaskQuery, response: Response,
                         identity: dict = Depends(_api_key_identity)):
    return await _query_api_result(body, response, identity)


async def _query_api_result(body, response, identity):
    try:
        if identity.get('role') != 'admin':
            await asyncio.to_thread(task_store.limit_api_poll, identity['user_id'])
    except QuotaExceeded as error:
        raise HTTPException(429, str(error), headers={'Retry-After': str(error.retry_after)}) from None
    row = await asyncio.to_thread(task_store.get, body.task_id)
    if not row or row['request_source'] != 'api' or row['owner_user_id'] != identity['user_id']:
        raise HTTPException(404, 'API 检测任务不存在或结果已过期')
    return await _api_final_result(row, response, body.wait_seconds,
                                   include_details=body.include_details)


if __name__ == "__main__":
    import uvicorn

    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    uvicorn.run("main:app", host=settings.host, port=settings.port, reload=False)
