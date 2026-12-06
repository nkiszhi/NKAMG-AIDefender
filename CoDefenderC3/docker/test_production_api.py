#!/usr/bin/env python3
"""HTTP acceptance for engine.app:app on an isolated CPU / SMDA deployment."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4
from zipfile import ZipFile


ROUTES = {
    "/livez": {"get"}, "/readyz": {"get"}, "/health": {"get"},
    "/metrics": {"get"}, "/model-info": {"get"}, "/admin/config": {"get", "post"},
    "/reload-model": {"post"}, "/predict-single": {"post"},
    "/predict-directory": {"post"}, "/update-signatures": {"post"},
    "/update-signatures/jobs/{job_id}": {"get"},
    "/update-signatures/jobs/{job_id}/cancel": {"post"},
}
SUMMARY = {"TotalFiles", "ScannedFiles", "MaliciousCount", "BenignCount", "ErrorCount"}
JOB = "/update-signatures/jobs/"
NO_JOB = "not-a-job-id"


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, url, timeout, response_hook=None):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.response_hook = response_hook
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def call(self, method, path, status=200, *, query=None, body=None, file=None,
             as_json=True, timeout=None):
        headers = {}
        if file is not None:
            name, content = file
            boundary = uuid4().hex
            headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
            body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                    f'Content-Type: application/octet-stream\r\n\r\n').encode() + content + f"\r\n--{boundary}--\r\n".encode()
        elif body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        url = self.url + path + ("?" + urlencode(query) if query else "")
        try:
            response = self.opener.open(Request(url, data=body, headers=headers, method=method),
                                        timeout=self.timeout if timeout is None else timeout)
        except HTTPError as error:
            response = error
        with response:
            code, raw = response.code, response.read()
        # test_api_local.sh 用回调把每次 HTTP 请求/响应写进 TXT 报告；
        # 必须在状态码断言和 JSON 解析之前调用，失败响应也要留痕。
        if self.response_hook is not None:
            self.response_hook(method, url, code, raw)
        expected = (status,) if isinstance(status, int) else status
        require(code in expected, f"{method} {path}: HTTP {code}, expected {expected}: {raw[:500]!r}")
        if not as_json:
            return raw
        try:
            data = json.loads(raw)
        except (UnicodeError, ValueError) as error:
            raise ValueError(f"{method} {path}: not JSON") from error
        require(isinstance(data, dict), f"{method} {path}: expected a JSON object")
        return data


def wait_ready(api, seconds):
    deadline = time.monotonic() + seconds
    last = "no response"
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            data = api.call("GET", "/readyz", (200, 503), timeout=min(3, remaining))
            if data.get("ready") is True:
                require(data.get("model_count", 0) > 0 and data.get("view_count", 0) > 0,
                        "no models or views reported")
                return data
            last = repr(data)
        except (OSError, ValueError) as error:
            last = str(error)
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise ValueError(f"readiness timed out: {last}")


def scan_shape(result):
    require(type(result.get("IsMalicious")) is bool, "missing boolean IsMalicious")
    scan = result.get("ScanResult")
    require(isinstance(scan, dict) and set(scan) == {"VirusName", "Packed"},
            "missing/invalid production ScanResult")
    require(isinstance(scan["VirusName"], str) and isinstance(scan["Packed"], dict)
            and set(scan["Packed"]) == {"IsPacked", "PackerName", "IsArchive", "ArchiveName"},
            "invalid VirusName/Packed contract")


def zip_csv(action, ids):
    out = BytesIO()
    with ZipFile(out, "w") as archive:
        for family, digest in ids.items():
            archive.writestr(f"{family}/{action}/acceptance.csv", f"sha256\n{digest}\n")
    return out.getvalue()


def update_job(api, archive, seconds):
    job_id = api.call("POST", "/update-signatures", 202,
                      file=("acceptance.zip", archive)).get("job_id", "")
    require(isinstance(job_id, str) and re.fullmatch(r"[0-9a-f]{32}", job_id), "invalid job_id")
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        job = api.call("GET", JOB + job_id, timeout=min(api.timeout, remaining))
        require(job.get("job_id") == job_id, "signature job id mismatch")
        if job.get("status") not in {"queued", "running", "cancelling"}:
            return job
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise ValueError(f"signature job {job_id} did not finish; inspect the isolated volume before reusing it")


def signature_roundtrip(api, seconds):
    api.call("GET", JOB + NO_JOB, 404)
    ids = {family: sha256(uuid4().bytes).hexdigest() for family in ("blacklist", "allowlist")}
    delete = zip_csv("delete", ids)
    try:
        added = update_job(api, zip_csv("add", ids), seconds)
        require(added.get("status") == "published" and added.get("counts", {}).get("exact_added") == 1
                and added.get("counts", {}).get("white_added") == 1, f"add did not publish: {added}")
    finally:
        deleted = update_job(api, delete, seconds)
    require(deleted.get("status") == "published" and deleted.get("counts", {}).get("exact_deleted") == 1
            and deleted.get("counts", {}).get("white_deleted") == 1, f"SHA256-only delete did not publish: {deleted}")
    repeated = update_job(api, delete, seconds)
    require(repeated.get("status") == "no_changes", f"repeat delete was not idempotent: {repeated}")


def run(api, args, sample):
    ready = wait_ready(api, args.startup_timeout)
    print(f"PASS GET /readyz ({ready['model_count']} models, {ready['view_count']} views)", flush=True)
    failures = []

    def check(label, operation):
        start = time.monotonic()
        try:
            data = operation()
        except (OSError, ValueError, KeyError, TypeError) as error:
            failures.append(label)
            print(f"FAIL {label}: {error}", flush=True)
            return None
        print(f"PASS {label} ({time.monotonic() - start:.2f}s)", flush=True)
        return data

    def openapi():
        spec = api.call("GET", "/openapi.json")
        require(spec.get("info", {}).get("title") == "CoDefender production", "not the production entrypoint")
        actual = {path: set(verbs) for path, verbs in spec["paths"].items()}
        require(actual == ROUTES, f"route inventory changed: {actual}; update acceptance checks")
        for path in ("/predict-single", "/predict-directory"):
            params = spec["paths"][path]["post"]["parameters"]
            de = next((param for param in params if param["name"] == "include_de"), {})
            require(de.get("schema", {}).get("default") is True, f"{path}: include_de must default to true")

    check("GET /openapi.json (production route inventory)", openapi)
    check("GET /docs", lambda: require(b"Swagger UI" in api.call("GET", "/docs", as_json=False), "missing Swagger UI"))
    check("GET /docs/oauth2-redirect", lambda: api.call("GET", "/docs/oauth2-redirect", as_json=False))
    check("GET /redoc", lambda: require(b"ReDoc" in api.call("GET", "/redoc", as_json=False), "missing ReDoc"))
    check("GET /livez", lambda: require(api.call("GET", "/livez").get("alive") is True, "not alive"))

    def probe_fields(data, required):
        require(set(data) - {"malgraph"} == required, "unexpected probe response fields")
        require("malgraph" not in data or data["malgraph"] is True, "malgraph must be true or omitted")

    def health():
        data = api.call("GET", "/health")
        probe_fields(data, {"status", "started_at", "model_path", "model_md5", "model_count"})
        require(data["model_count"] == ready["model_count"], "health model count differs from readiness")
        require(data["status"] == "ok" and data["model_path"], "model not healthy")
        require(isinstance(data["started_at"], str) and re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", data["started_at"]),
                "invalid process start time")
        require(isinstance(data["model_md5"], str) and re.fullmatch(r"[0-9a-fA-F]{32}", data["model_md5"]),
                "invalid model MD5")

    check("GET /health (model status and count)", health)
    check("GET /metrics", lambda: require(api.call("GET", "/metrics").get("models_loaded") is True, "models not loaded"))

    if args.expected_models:
        check("GET /readyz (actual model count)", lambda: require(
            ready["model_count"] == args.expected_models, f"expected {args.expected_models} models"))

    def model_info():
        data = api.call("GET", "/model-info")
        probe_fields(data, {"file", "status", "ensemble"})
        require(data["status"] == "loaded", "model not loaded")
        file = data["file"]
        require(isinstance(file, dict) and set(file) == {"path", "size_bytes", "size_mb", "last_modified", "md5"}
                and file["path"] and file["size_bytes"] > 0, "invalid model file metadata")
        require(data["ensemble"] == {"model_count": ready["model_count"], "view_count": ready["view_count"]},
                "unexpected model-info ensemble summary")

    check("GET /model-info", model_info)

    def admin_config():
        data = api.call("GET", "/admin/config")
        require(data.get("env_profile") == "prod", "not in prod profile")
        require(data.get("disasm_backend") == "smda", "SMDA backend is not selected")
        require(data.get("require_hash_db") is True and data.get("engine_mode") == "hash_db+model"
                and data.get("hash_db", {}).get("allowlist_enabled") is True, "production signature volume is not ready")
        require(data.get("config_file_enabled") is False, "persistent runtime config is enabled")
        require(data.get("malgraph_device") in (None, "cpu"), "standalone MalGraph is not on CPU")

    check("GET /admin/config (prod / SMDA / signatures)", admin_config)
    check("POST /predict-single (invalid PE)", lambda: api.call("POST", "/predict-single", 400, file=("invalid.bin", b"not a PE")))
    digest = sha256(sample).hexdigest()

    def single(include_de=None):
        query = {} if include_de is None else {"include_de": str(include_de).lower()}
        result = api.call("POST", "/predict-single", query=query, file=("sample.exe", sample))
        require(set(result) == {"MD5", "SHA256", "IsMalicious", "ScanResult"}
                and result["SHA256"].lower() == digest and re.fullmatch(r"[0-9a-fA-F]{32}", result["MD5"]),
                "invalid identifier or single-file production projection")
        scan_shape(result)

    check("POST /predict-single (omitted include_de)", single)
    check("POST /predict-single (include_de=false)", lambda: single(False))
    check("POST /predict-single (include_de=true)", lambda: single(True))

    def directory(include_de=None):
        query = {"directory": args.server_directory, "recursive": "false"}
        if include_de is not None:
            query["include_de"] = str(include_de).lower()
        result = api.call("POST", "/predict-directory", query=query)
        summary, rows = result["Summary"], result["Results"]
        require(set(result) == {"Summary", "Results"} and set(summary) == SUMMARY
                and summary["ScannedFiles"] > 0 and summary["ErrorCount"] == 0 and rows,
                f"directory summary failed: {summary}; first result: {rows[:1]}")
        require(any(row.get("SHA256", "").lower() == digest for row in rows), "test PE missing from directory results")
        for row in rows:
            require(set(row) == {"SHA256", "FilePath", "IsMalicious", "ScanResult"}, f"unexpected directory row: {row}")
            scan_shape(row)

    check("POST /predict-directory (omitted include_de)", directory)
    check("POST /predict-directory (include_de=false)", lambda: directory(False))
    check("POST /predict-directory (include_de=true)", lambda: directory(True))
    check("POST /predict-stream is not exposed", lambda: api.call("POST", "/predict-stream", 404))
    check("POST /update-signatures rejects a missing ZIP", lambda: api.call("POST", "/update-signatures", 415))
    check("GET /update-signatures/jobs/{job_id} rejects an invalid job ID", lambda: api.call("GET", JOB + NO_JOB, 404))
    check("POST /update-signatures/jobs/{job_id}/cancel rejects an invalid job ID",
          lambda: api.call("POST", JOB + NO_JOB + "/cancel", 404))

    if args.isolated_write_tests:
        def admin_post():
            api.call("POST", "/admin/config", 409, body={"persist": True})
            data = api.call("POST", "/admin/config", body={})
            require(data.get("status") == "ok" and data.get("applied") == {} and data.get("persisted_to") is None,
                    "admin no-op did not behave as expected")

        def reload():
            data = api.call("POST", "/reload-model")
            require(data.get("status") == "reloaded" and data.get("current", {}).get("model_count") == ready["model_count"],
                    "model reload did not preserve ensemble size")
            require(api.call("GET", "/readyz").get("ready") is True, "model is not ready after reload")

        check("POST /admin/config (no-op and disabled persistence)", admin_post)
        check("POST /reload-model (same artifact)", reload)
        check("POST and GET /update-signatures (add/delete/idempotency)", lambda: signature_roundtrip(api, args.job_timeout))
    else:
        print("SKIP admin POST, model reload and signature writes; use --isolated-write-tests for full acceptance")
    print(f"{len(failures)} failed check(s); " + ("full mode" if args.isolated_write_tests else "read-only mode"))
    return bool(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:18001", help="loopback origin of the production listener")
    parser.add_argument("--sample", required=True, type=Path, help="small trusted PE for upload; never executed")
    parser.add_argument("--server-directory", required=True, help="absolute path to an isolated directory containing the same PE, as seen by the server")
    parser.add_argument("--expected-models", type=int, default=0, help="optional expected ensemble size (e.g. 32)")
    parser.add_argument("--startup-timeout", type=int, default=300)
    parser.add_argument("--timeout", type=int, default=950, help="per HTTP request read timeout in seconds")
    parser.add_argument("--job-timeout", type=int, default=300)
    parser.add_argument("--isolated-write-tests", action="store_true",
                        help="ONLY on a disposable instance and signature volume")
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (url.scheme not in {"http", "https"} or url.hostname not in {"127.0.0.1", "localhost", "::1"}
            or url.username is not None or url.path not in {"", "/"} or url.query or url.fragment):
        parser.error("--url must be a loopback origin without credentials, path or query")
    if min(args.startup_timeout, args.timeout, args.job_timeout) <= 0 or args.expected_models < 0:
        parser.error("timeouts must be positive; expected model count cannot be negative")
    try:
        with args.sample.open("rb") as handle:
            sample = handle.read(16 * 1024 * 1024 + 1)
        require(sample.startswith(b"MZ") and len(sample) <= 16 * 1024 * 1024, "provide a PE of at most 16 MiB")
        return int(run(Client(args.url, args.timeout), args, sample))
    except (OSError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
