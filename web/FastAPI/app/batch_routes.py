"""Batch intake API. Dispatch and completion are owned by the queue worker."""
import asyncio
import errno
import re
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.datastructures import UploadFile

from app.config import settings
from app.batch_csv import batch_csv
from app.api_quota import QuotaExceeded
from app.detection_batches import BatchConflict, BatchNotFound, DetectionBatchStore
from app.file_info import UploadStorageFull, save_upload
from app.upload_form import single_file_form


Identifier = Annotated[str, Field(pattern=r'^[a-f0-9]{32}$')]
RouteIdentifier = Annotated[str, Path(pattern=r'^[a-f0-9]{32}$')]
MAX_BATCH_FILE_SIZE = 100 * 1024 * 1024


class BatchItem(BaseModel):
    model_config = ConfigDict(extra='forbid')
    item_id: Identifier
    relative_path: str = Field(min_length=1, max_length=1024)
    sha256: str = Field(pattern=r'^[a-fA-F0-9]{64}$')
    file_size: int = Field(strict=True, ge=1, le=MAX_BATCH_FILE_SIZE)

    @field_validator('sha256')
    @classmethod
    def normalize_sha(cls, value):
        return value.lower()

    @field_validator('relative_path')
    @classmethod
    def validate_path(cls, value):
        value = value.replace('\\', '/')
        if (value.startswith('/') or re.search(r'[\x00-\x1f\x7f:]', value)
                or any(part in ('', '.', '..') or len(part) > 255 for part in value.split('/'))):
            raise ValueError('请提供有效的文件夹相对路径')
        return value


class BatchManifest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    request_id: Identifier
    items: list[BatchItem] = Field(min_length=1, max_length=100)

    @model_validator(mode='after')
    def unique_items(self):
        if len({item.item_id for item in self.items}) != len(self.items):
            raise ValueError('文件条目标识重复')
        if len({item.relative_path for item in self.items}) != len(self.items):
            raise ValueError('文件相对路径重复')
        return self


class BatchSeal(BaseModel):
    model_config = ConfigDict(extra='forbid')
    excluded_item_ids: list[Identifier] = Field(default_factory=list, max_length=100)


class BatchList(BaseModel):
    model_config = ConfigDict(extra='forbid')
    limit: int = Field(default=20, strict=True, ge=1, le=100)
    before_id: int | None = Field(default=None, strict=True, gt=0)


def create_batch_router(get_task_store, account_identity, prefix='/detect/account/batches', source='account'):
    router = APIRouter(prefix=prefix, tags=[source + ' batches'])

    async def owner(request, response):
        response.headers['Cache-Control'] = 'no-store'
        identity = await account_identity(request)
        if 'detection.batch' not in identity['user']['capabilities']:
            raise HTTPException(403, '当前账号没有批量检测权限')
        user = identity['user']
        if source == 'api' and user.get('role') != 'admin' and not request.url.path.endswith('/upload'):
            try:
                await asyncio.to_thread(get_task_store().limit_api_poll, user['id'])
            except QuotaExceeded as error:
                raise HTTPException(429, str(error), headers={'Retry-After': str(error.retry_after)}) from None
        return user

    async def call(method, *args):
        store = DetectionBatchStore(get_task_store(), source)
        try:
            return await asyncio.to_thread(getattr(store, method), *args)
        except BatchNotFound:
            raise HTTPException(404, '批次或文件不存在') from None
        except BatchConflict as error:
            raise HTTPException(409, str(error)) from None
        except QuotaExceeded as error:
            raise HTTPException(429, str(error), headers={'Retry-After': str(error.retry_after)}) from None

    @router.post('/create')
    async def create(body: BatchManifest, request: Request, response: Response):
        user_id = (await owner(request, response))['id']
        if any(item.file_size > settings.max_upload_size for item in body.items):
            raise HTTPException(413, '文件超过网页上传大小限制')
        batch_id = await call('create', user_id, body.request_id, [item.model_dump() for item in body.items])
        return await call('get', batch_id, user_id)

    @router.post('/list')
    async def listing(body: BatchList, request: Request, response: Response):
        user_id = (await owner(request, response))['id']
        return await call('list_for_owner', user_id, body.limit, body.before_id)

    @router.post('/{batch_id}/query')
    async def query(batch_id: RouteIdentifier, request: Request, response: Response):
        user_id = (await owner(request, response))['id']
        return await call('get', batch_id, user_id)

    @router.post('/{batch_id}/csv')
    async def export_csv(batch_id: RouteIdentifier, request: Request, response: Response):
        batch = await call('get', batch_id, (await owner(request, response))['id'])
        return {'filename': f'aidefender-{batch_id}.csv',
                'content': batch_csv(batch).decode('utf-8')}

    @router.post('/{batch_id}/cancel')
    async def cancel(batch_id: RouteIdentifier, request: Request, response: Response):
        user_id = (await owner(request, response))['id']
        await call('cancel', batch_id, user_id)
        return await call('get', batch_id, user_id)

    @router.post('/{batch_id}/seal')
    async def seal(batch_id: RouteIdentifier, body: BatchSeal, request: Request, response: Response):
        user_id = (await owner(request, response))['id']
        await call('seal', batch_id, user_id, body.excluded_item_ids)
        return await call('get', batch_id, user_id)

    @router.post('/{batch_id}/items/{item_id}/upload')
    async def upload(batch_id: RouteIdentifier, item_id: RouteIdentifier, request: Request, response: Response):
        user = await owner(request, response)
        user_id = user['id']
        target = await call('upload_target', batch_id, item_id, user_id)
        # Retrying a confirmed upload only returns its persisted receipt.
        if target['status'] in ('received', 'invalid'):
            return await call('get', batch_id, user_id)
        async with single_file_form(request) as form:
            parts = list(form.multi_items())
            if len(parts) != 1 or parts[0][0] != 'file' or not isinstance(parts[0][1], UploadFile):
                raise HTTPException(422, '每次必须且只能上传一个 file 文件')
            try:
                file_path, info = await save_upload(parts[0][1])
            except ValueError as error:
                raise HTTPException(413, str(error)) from None
            except UploadStorageFull:
                raise HTTPException(507, '服务器临时存储空间不足，请稍后重试') from None
            except OSError as error:
                # Windows security software can prevent reopening the staged file.
                if error.errno not in (errno.ENOENT, errno.EACCES, errno.EINVAL) and getattr(error, 'winerror', None) not in (225, 226):
                    raise
                raise HTTPException(422, {'code': 'UPLOAD_FILE_UNAVAILABLE',
                                          'message': '服务器无法读取暂存文件，请检查本机安全软件告警。'}) from None
        # Preserve the file if cancellation races the background DB commit.
        # Unreferenced files remain eligible for the existing orphan policy.
        keep_file = True
        saved_path = None
        try:
            saved_path = await call('receive', batch_id, item_id, user_id, file_path, info,
                                    user.get('api_policy') if source == 'api' else None)
            keep_file = saved_path == str(file_path)
            return await call('get', batch_id, user_id)
        except HTTPException:
            # A definitive transaction rejection has not accepted this upload.
            # A later query failure must still preserve an accepted file.
            if saved_path is None:
                keep_file = False
            raise
        finally:
            if not keep_file:
                await asyncio.to_thread(file_path.unlink, missing_ok=True)

    return router
