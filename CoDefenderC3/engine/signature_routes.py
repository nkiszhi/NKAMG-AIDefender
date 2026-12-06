"""Signature upload, job status and cancellation for production and Web."""
import asyncio

from fastapi import HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect

from engine.signature_bundle import BundleError, BundleTooLarge, MAX_ZIP
from engine.signature_update import JOB_ID, QueueFull


BODY_LIMIT = MAX_ZIP + 96 * 1024   # room for the multipart framing


class SignatureMultipart(MultiPartParser):
    ended = False

    def on_end(self):
        self.ended = True
        super().on_end()

    async def parse(self):
        try:
            form = await super().parse()
            if not self.ended:
                raise MultiPartException("incomplete multipart body")
            return form
        except BaseException:
            # Older supported Starlette versions only clean up on their own
            # exception, not on disconnect, cancellation or our byte ceiling.
            for file in self._files_to_close_on_error:
                file.close()
            raise


async def bounded_stream(request):
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > BODY_LIMIT:
            raise BundleTooLarge("ZIP request limit exceeded")
        yield chunk


def register_signature_routes(app, store_provider):
    """Register the daily-update endpoints.

    store_provider is a callable returning the shared store, so a listener
    always uses the store that is live for the configured volume.
    These routes do not authenticate callers; restrict access at deployment.
    """
    admission = asyncio.Lock()

    @app.post("/update-signatures", status_code=202, openapi_extra={"requestBody": {
        "required": True, "content": {"multipart/form-data": {"schema": {
            "type": "object", "required": ["file"], "additionalProperties": False,
            "properties": {"file": {"type": "string", "format": "binary"}}}}}}})
    async def update_signatures(request: Request):
        store = store_provider()
        if store is None or not store.accepting:
            raise HTTPException(503, detail="production signature updater is unavailable")
        if request.query_params:
            raise HTTPException(400, detail="only the multipart file field is accepted")
        if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "multipart/form-data":
            raise HTTPException(415, detail="multipart/form-data required")
        try:
            if int(request.headers.get("content-length", "0")) > BODY_LIMIT:
                raise BundleTooLarge("ZIP request limit exceeded")
            if admission.locked():
                raise QueueFull
            async with admission:
                form = await SignatureMultipart(request.headers, bounded_stream(request), max_files=1, max_fields=0).parse()
                try:
                    file = form.get("file")
                    if not isinstance(file, UploadFile) or not file.filename or not file.filename.lower().endswith(".zip"):
                        raise BundleError("multipart field file must contain a ZIP archive")
                    return await run_in_threadpool(store.submit, file.file)
                finally:
                    await form.close()
        except BundleTooLarge as exc:
            raise HTTPException(413, detail=str(exc)) from exc
        except (BundleError, MultiPartException, ClientDisconnect, ValueError) as exc:
            raise HTTPException(400, detail=str(exc) or "invalid upload") from exc
        except QueueFull as exc:
            raise HTTPException(429, detail="signature updater is busy", headers={"Retry-After": "3"}) from exc

    @app.get("/update-signatures/jobs/{job_id}")
    def signature_job(job_id: str):
        store = store_provider()
        if store is None:
            raise HTTPException(503, detail="production signatures are disabled")
        job = store.status(job_id) if JOB_ID.fullmatch(job_id) else None
        if job is None:
            raise HTTPException(404, detail="signature update job not found")
        return job

    @app.post("/update-signatures/jobs/{job_id}/cancel", responses={
        202: {"description": "Cancellation requested; poll the job until cancelled"},
        404: {"description": "Signature update job not found"},
        409: {"description": "Job already finished and cannot be cancelled"},
    })
    def cancel_signature_job(job_id: str, response: Response):
        store = store_provider()
        if store is None or not store.enabled:
            raise HTTPException(503, detail="production signatures are disabled")
        job = store.cancel(job_id) if JOB_ID.fullmatch(job_id) else None
        if job is None:
            raise HTTPException(404, detail="signature update job not found")
        if job["status"] == "cancelling":
            response.status_code = 202
        elif job["status"] != "cancelled":
            raise HTTPException(409, detail={"job_id": job_id, "status": job["status"]})
        return job
