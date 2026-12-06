#!/usr/bin/env bash
# Local production API smoke test. Bash entrypoint; HTTP checks use Python stdlib.
set -euo pipefail

project_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
python_exe="${CODEFENDER_PYEXE:-}"
if [[ -z "$python_exe" ]]; then
    if [[ -x "$project_dir/.venv/bin/python" ]]; then
        python_exe="$project_dir/.venv/bin/python"
    else
        python_exe=python3
    fi
fi

exec "$python_exe" -B -u -X utf8 - "$project_dir" "$@" <<'PY'
import argparse
from datetime import datetime
from hashlib import md5, sha256
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit
from zipfile import is_zipfile

sys.path.insert(0, str(Path(sys.argv[1]) / "docker"))
from test_production_api import Client, JOB, NO_JOB, ROUTES, SUMMARY, require, scan_shape

DEFAULT_DIRECTORIES = (
    "/mnt/hgfs/VM_Share/models/testsamples/malicious",
    "/mnt/hgfs/VM_Share/models/testsamples/benign",
)
MAX_SAMPLE = 16 * 1024 * 1024
DEFAULT_SIGNATURE_ZIP = Path("/mnt/hgfs/VM_Share/models/vtcsv.zip")
MAX_SIGNATURE_ZIP = 128 * 1024 * 1024  # server MAX_ZIP
DEFAULT_REPORT_DIR = Path(sys.argv[1]).parent / ".dev" / "api-test-reports"


def get_sample(path):
    if not path.is_file() or path.stat().st_size > MAX_SAMPLE:
        raise ValueError(f"不是可用的样本文件，或超过 16 MiB: {path}")
    with path.open("rb") as handle:
        header = handle.read(64)
        require(len(header) == 64 and header[:2] == b"MZ", f"不是 PE: {path}")
        offset = int.from_bytes(header[60:64], "little")
        require(4 <= offset <= 0x10000, f"PE 头偏移不合法: {path}")
        handle.seek(offset)
        require(handle.read(4) == b"PE\x00\x00", f"缺少 PE 头: {path}")
        handle.seek(0)
        content = handle.read(MAX_SAMPLE + 1)
        require(len(content) <= MAX_SAMPLE, f"文件超过 16 MiB: {path}")
        return content


def choose_sample(args):
    if args.sample is not None:
        return args.sample, get_sample(args.sample)
    for directory in args.directories:
        for root, dirs, files in os.walk(directory):
            dirs.sort()
            for name in sorted(files):
                path = Path(root) / name
                try:
                    if not path.is_symlink():
                        return path, get_sample(path)
                except (OSError, ValueError):
                    continue
    raise ValueError("本机无法从扫描目录选出可读的 PE（≤16 MiB）；请用 --sample 指定")


def parse_args():
    port = os.environ.get("CODEFENDER_PORT") or os.environ.get("CODEFENDER_PRODUCTION_PORT") or "8000"
    parser = argparse.ArgumentParser(prog="test_api_local.sh", description="逐个测试已启动的本地生产 API；默认不修改配置、模型或签名库。")
    parser.add_argument("--url", default=os.environ.get("BASE_URL") or f"http://127.0.0.1:{port}",
                        help="本机服务地址，默认 127.0.0.1:8000，可用 BASE_URL 覆盖")
    parser.add_argument("--directory", dest="directories", action="append", metavar="PATH",
                        help="服务端扫描路径，可重复指定；不传则扫描 " + "、".join(DEFAULT_DIRECTORIES))
    parser.add_argument("--sample", type=Path, help="单文件检测使用的本机 PE；不传则从扫描目录自动选择")
    parser.add_argument("--startup-timeout", type=int, default=300, help="等待模型就绪的秒数，默认 300")
    parser.add_argument("--report", type=Path, metavar="PATH",
                        help=f"TXT 报告路径（不覆盖已有文件），默认在 {DEFAULT_REPORT_DIR} 下按时间命名")
    parser.add_argument("--timeout", type=int, default=950, help="每次扫描请求的等待上限（秒），默认 950")
    parser.add_argument("--update-signatures", action="store_true", help="上传 ZIP 并等待日更任务；会修改目标签名卷，仅用于隔离测试卷")
    parser.add_argument("--signature-zip", type=Path, help=f"上传包，默认 {DEFAULT_SIGNATURE_ZIP}")
    parser.add_argument("--signature-job-timeout", type=int, default=300, help="等待日更任务终态的秒数，默认 300")
    args = parser.parse_args(sys.argv[2:])
    args.directories = args.directories or DEFAULT_DIRECTORIES
    try:
        url = urlsplit(args.url)
        _ = url.port
        require(url.scheme in {"http", "https"} and url.hostname in {"127.0.0.1", "localhost", "::1"}
                and url.username is None and url.path in {"", "/"} and not (url.query or url.fragment),
                "--url 必须是本机回环地址，不能带认证、路径或查询参数")
        require(min(args.timeout, args.startup_timeout, args.signature_job_timeout) > 0, "超时时间必须大于 0")
        require(args.signature_zip is None or args.update_signatures, "--signature-zip 必须与 --update-signatures 一起使用")
        for directory in args.directories:
            require(os.path.isabs(directory) or directory.startswith("/"), f"--directory 必须是服务端绝对路径: {directory}")
    except ValueError as error:
        parser.error(str(error))
    return args


def wait_for_model(api, seconds, emit):
    deadline = time.monotonic() + seconds
    last = "尚未收到就绪响应"
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            data = api.call("GET", "/readyz", timeout=min(3, remaining))
            if data.get("ready") is True and all(
                type(data.get(key)) is int and data[key] > 0 for key in ("model_count", "view_count")
            ):
                return f"model_count={data['model_count']} view_count={data['view_count']}"
            last = "未收到 ready=true 和有效的模型/视图数量"
        except (OSError, HTTPException, ValueError) as error:
            last = str(error)
        emit(f"[WAIT] 模型未就绪: {last}")
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    raise ValueError(f"等待模型就绪超过 {seconds} 秒，未执行其他接口: {last}")


def update_signatures(api, args, emit):
    path = args.signature_zip or DEFAULT_SIGNATURE_ZIP
    require(path.is_file(), f"找不到签名 ZIP: {path}")
    with path.open("rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        require(0 < size <= MAX_SIGNATURE_ZIP, f"签名 ZIP 为空或超过 128 MiB: {path}")
        require(is_zipfile(handle), f"不是有效的 ZIP 文件: {path}")
        handle.seek(0)
        archive = handle.read(MAX_SIGNATURE_ZIP + 1)
        require(len(archive) == size, f"上传前 ZIP 大小发生变化: {path}")
    submitted = api.call("POST", "/update-signatures", 202, file=("signature-update.zip", archive),
                         timeout=args.timeout)
    job_id = submitted.get("job_id", "")
    require(isinstance(job_id, str) and re.fullmatch(r"[0-9a-f]{32}", job_id), "上传响应缺少有效的 job_id")
    emit(f"[JOB ] HTTP 202 job_id={job_id} status={submitted.get('status')}")
    deadline = time.monotonic() + args.signature_job_timeout
    while (remaining := deadline - time.monotonic()) > 0:
        job = api.call("GET", JOB + job_id, timeout=min(api.timeout, remaining))
        require(job.get("job_id") == job_id, "日更任务 ID 不匹配")
        status = job.get("status")
        if status not in ("queued", "running", "cancelling"):
            require(status in ("published", "no_changes"),
                    f"job_id={job_id} status={status}: {job.get('error', '未收到成功终态')}")
            return f"job_id={job_id} status={status} counts={json.dumps(job.get('counts', {}), ensure_ascii=False)}"
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise ValueError(f"job_id={job_id} 等待超时；任务可能仍在运行，请查询状态，不要直接重传")


def run_tests(args, emit):
    def log_response(method, url, status, body):
        emit(f"[HTTP] {method} {url} -> HTTP {status}\n" +
             (body.decode("utf-8", errors="replace") if body else "（响应正文为空）"))

    api = Client(args.url, min(90, args.timeout), response_hook=log_response)
    counts = {"PASS": 0, "FAIL": 0}
    emit(f"服务: {api.url}")

    def check(label, operation):
        emit(f"[RUN ] {label}")
        started = time.monotonic()
        try:
            detail = operation()
        except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError) as error:
            result, detail = "FAIL", str(error)
        else:
            result = "PASS"
        counts[result] += 1
        emit(f"[{result}] {label} ({time.monotonic() - started:.2f}s) {detail or ''}")
        return result == "PASS"

    def finish():
        emit(f"\n汇总: PASS {counts['PASS']} / FAIL {counts['FAIL']}")
        return int(counts["FAIL"] > 0)

    if not check(f"GET /readyz (等待模型，最多 {args.startup_timeout} 秒)",
                 lambda: wait_for_model(api, args.startup_timeout, emit)):
        return finish()

    emit("扫描目录（分别递归，使用服务默认 include_de）:")
    for directory in args.directories:
        emit(f"  - {directory}")

    def get_checked(path, predicate, message, summary):
        data = api.call("GET", path)
        require(predicate(data), message)
        return summary(data)

    def openapi():
        spec = api.call("GET", "/openapi.json")
        require(spec["info"]["title"] == "CoDefender production", "目标不是生产入口")
        require({path: set(methods) for path, methods in spec["paths"].items()} == ROUTES, "生产路由清单不匹配")
        return f"{len(ROUTES)} 个业务路径"

    check("GET /livez", lambda: get_checked("/livez", lambda d: d.get("alive") is True,
                                             "alive != true", lambda d: "alive=true"))
    check("GET /health", lambda: get_checked("/health", lambda d: d.get("status") == "ok" and d["model_count"] > 0,
                                              "模型健康检查失败", lambda d: f"status=ok model_count={d['model_count']}"))
    check("GET /metrics", lambda: get_checked("/metrics", lambda d: d.get("models_loaded") is True,
                                               "models_loaded != true", lambda d: "models_loaded=true"))
    check("GET /model-info", lambda: get_checked("/model-info", lambda d: d.get("status") == "loaded" and
                                                  d["ensemble"]["model_count"] > 0 and d["file"]["size_bytes"] > 0,
                                                  "模型文件或集成摘要不可用",
                                                  lambda d: f"file={d['file']['path']} model_count={d['ensemble']['model_count']}"))
    check("GET /admin/config", lambda: get_checked("/admin/config", lambda d: d.get("env_profile") == "prod",
                                                    "环境不是 prod", lambda d: f"engine_mode={d['engine_mode']} disasm_backend={d['disasm_backend']}"))
    check("GET /openapi.json", openapi)
    for path, marker in (("/docs", b"Swagger UI"), ("/docs/oauth2-redirect", b"oauth2"), ("/redoc", b"ReDoc")):
        check(f"GET {path}", lambda: require(marker.lower() in api.call("GET", path, as_json=False).lower(),
                                              "文档响应内容不匹配"))

    # These rejection probes must not submit a signature update.
    def rejected(method, path, status, expected_reason, **kwargs):
        data = api.call(method, path, status, **kwargs)
        reason = data.get("detail", "")
        require(isinstance(reason, str) and expected_reason in reason, f"拒绝原因不匹配: {reason!r}")
        return reason

    check("POST /admin/config (非法配置)", lambda: rejected("POST", "/admin/config", 400, "__local_probe_invalid__",
                                                               body={"__local_probe_invalid__": True}))
    check("POST /reload-model (无效模型路径)", lambda: rejected("POST", "/reload-model", 400, "model file not found",
                                                                    query={"model_path": "/"}))
    check("POST /update-signatures (不上传文件)", lambda: rejected(
        "POST", "/update-signatures", 415, "multipart/form-data required"))
    check("GET /update-signatures/jobs/{job_id} (无效任务)", lambda: rejected(
        "GET", JOB + NO_JOB, 404, "signature update job not found"))
    check("POST /update-signatures/jobs/{job_id}/cancel (无效任务)", lambda: rejected(
        "POST", JOB + NO_JOB + "/cancel", 404, "signature update job not found"))
    check("POST /predict-single (非法 PE)", lambda: require("detail" in api.call(
        "POST", "/predict-single", 400, file=("invalid.bin", b"not a PE")), "缺少错误详情"))

    def single():
        path, sample = choose_sample(args)
        data = api.call("POST", "/predict-single", file=("sample.exe", sample), timeout=args.timeout)
        require(set(data) == {"MD5", "SHA256", "IsMalicious", "ScanResult"}, "单文件响应字段不匹配")
        require(data["MD5"].lower() == md5(sample).hexdigest() and data["SHA256"].lower() == sha256(sample).hexdigest(),
                "返回哈希与上传样本不一致")
        scan_shape(data)
        return f"sample={path} IsMalicious={data['IsMalicious']}"

    def scan_directory(directory):
        data = api.call("POST", "/predict-directory", query={"directory": directory, "recursive": "true"},
                        timeout=args.timeout)
        require(set(data) == {"Summary", "Results"}, "目录响应字段不匹配")
        summary, rows = data["Summary"], data["Results"]
        require(isinstance(summary, dict) and set(summary) == SUMMARY and isinstance(rows, list), "目录摘要格式不匹配")
        errors = [row for row in rows if "Error" in row]
        require(summary["ErrorCount"] == 0 and not errors, f"目录内有扫描失败: {summary}; 错误示例: {errors[:3]}")
        require(summary["ScannedFiles"] > 0 and summary["ScannedFiles"] == summary["TotalFiles"] == len(rows),
                f"没有扫描成功的样本或返回条数不一致: {summary}")
        for row in rows:
            require(set(row) == {"SHA256", "FilePath", "IsMalicious", "ScanResult"}, "目录成功条目的字段不匹配")
            scan_shape(row)
        return " ".join(f"{k}={summary[k]}" for k in ("TotalFiles", "ScannedFiles", "MaliciousCount", "BenignCount", "ErrorCount"))

    check("POST /predict-single", single)
    for directory in args.directories:
        check(f"POST /predict-directory ({directory})", lambda: scan_directory(directory))
    if args.update_signatures:
        check(f"POST /update-signatures + GET 任务状态 ({args.signature_zip or DEFAULT_SIGNATURE_ZIP})",
              lambda: update_signatures(api, args, emit))
    else:
        emit("[SKIP] 上传签名 ZIP（需显式指定 --update-signatures，且仅用于隔离测试卷）")
    return finish()


def main():
    args = parse_args()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    path = args.report or (DEFAULT_REPORT_DIR / f"test_api_local_{stamp}.txt")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        report = path.open("x", encoding="utf-8", newline="\n")
    except OSError as error:
        print(f"无法创建 TXT 报告 {path}: {error}", file=sys.stderr)
        return 1
    with report:
        def emit(text):
            print(text, file=report, flush=True)

        emit(f"TXT 报告: {path.absolute()}")
        try:
            return run_tests(args, emit)
        except KeyboardInterrupt:
            emit("\n[STOP] 测试已中断；已输出的结果已保存。")
            return 130


sys.exit(main())
PY
