"""End-to-end check of the public single-file verdict API against a live engine.

Starts the real engine (shared listeners, real weights, real PE) and the real
FastAPI Web application, then exercises /api/v1/detect end to end. Nothing is
mocked and no sample is executed.

Usage (from the CoDefenderC3 directory):
    python -B -X utf8 tools/verify_web_api_e2e.py --sample-dir D:\samples --report docs/test-records/web_api_e2e.json
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import traceback

REPO = Path(__file__).resolve().parents[2]
ENGINE = Path(__file__).resolve().parents[1]
WEB_API = REPO / "web" / "FastAPI"


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_ready(port, timeout=300):
    """Wait for the application, not for the TCP port: the engine listens before it loads weights."""
    import httpx
    deadline = time.monotonic() + timeout
    with httpx.Client(timeout=5, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                if client.get(f"http://127.0.0.1:{port}/readyz", timeout=3).status_code == 200:
                    return round(timeout - (deadline - time.monotonic()), 1)
            except Exception:
                pass
            time.sleep(0.5)
    return None


def stop(process):
    if process is None:
        return
    try:
        import psutil
        parent = psutil.Process(process.pid)
        owned = parent.children(recursive=True) + [parent]
        for child in reversed(owned[:-1]):
            try:
                child.terminate()
            except Exception:
                pass
        psutil.wait_procs(owned[:-1], timeout=20)
        for child in owned[:-1]:
            try:
                if child.is_running():
                    child.kill()
            except Exception:
                pass
    except Exception:
        pass
    try:
        process.wait(timeout=15)
    except Exception:
        try:
            process.kill()
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-dir", required=True, type=Path)
    parser.add_argument("--pattern", default="*")
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    files = sorted(args.sample_dir.glob(args.pattern))
    if not files:
        parser.error("no inputs matched")
    engine_port, api_port = free_port(), free_port()
    report = {"timestamp": datetime.now(timezone.utc).isoformat(),
              "scope": "Local Windows shared engine + Web application, real PE, real weights; "
                       "not a Docker, GPU, signature DB or public-deployment certification.",
              "engine_port": engine_port, "web_api_port": api_port, "cases": [], "passed": False}
    config = WEB_API.parent / "config.ini"
    backup = config.read_text(encoding="utf-8") if config.exists() else None
    config.write_text(
        "[server]\nhost = 127.0.0.1\nport = %d\nmax_upload_size = 1073741824\n"
        "max_concurrent_scans = 1\nmax_queued_scans = 8\ntask_ttl_seconds = 3600\n\n"
        "[uploads]\nmax_file_size = 1073741824\nmin_free_disk_bytes = 536870912\n\n"
        "[paths]\nupload_dir = FastAPI/uploads\n\n"
        "[codefender]\napi_base = http://127.0.0.1:%d\nresponse_contract = web\n"
        "include_de = true\ntimeout = 450\nthreshold = 0.5\n\n"
        "[mysql]\nhost =\n" % (api_port, engine_port), encoding="utf-8")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
               CODEFENDER_WEB_COMPAT_HOST="127.0.0.1", CODEFENDER_WEB_COMPAT_PORT=str(engine_port),
               CODEFENDER_PRODUCTION_HOST="127.0.0.1", CODEFENDER_PRODUCTION_PORT=str(free_port()),
               CODEFENDER_ENABLE_DEV_API="0", CODEFENDER_HASH_DB_ENABLED="0",
               CODEFENDER_FUZZY_DB_ENABLED="0", CODEFENDER_REQUIRE_HASH_DB="0",
               CODEFENDER_RUNTIME_CFG_DISABLE="1", CODEFENDER_MODEL_DEVICE="cpu",
               CODEFENDER_MALGRAPH_DEVICE="cpu", CODEFENDER_NON_MALGRAPH_IR="0",
               CODEFENDER_ENABLE_MALGRAPH="1", CODEFENDER_MASK_VIEWS="",
               OMP_NUM_THREADS="2", MKL_NUM_THREADS="2", CODEFENDER_ANALYSIS_TIMEOUT="180")
    env.pop("CODEFENDER_DISASM_BACKEND", None)
    engine = web = None
    try:
        import httpx
        engine_log = args.report.with_suffix(".engine.log")
        web_log = args.report.with_suffix(".web.log")
        with engine_log.open("wb") as elog, web_log.open("wb") as wlog:
            engine = subprocess.Popen([sys.executable, "-B", "-X", "utf8", "-m", "engine.serve"],
                                      cwd=ENGINE, env=env, stdout=elog, stderr=subprocess.STDOUT)
            ready = wait_ready(engine_port)
            report["engine_ready_seconds"] = ready
            if ready is None:
                raise TimeoutError("engine did not become ready")
            web = subprocess.Popen([sys.executable, "-B", "-X", "utf8", "-m", "uvicorn",
                                    "main:app", "--host", "127.0.0.1", "--port", str(api_port)],
                                   cwd=WEB_API, env=dict(env, PYTHONPATH=str(WEB_API)),
                                   stdout=wlog, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                try:
                    with httpx.Client(timeout=5, trust_env=False) as probe:
                        if probe.get(f"http://127.0.0.1:{api_port}/health").status_code == 200:
                            break
                except Exception:
                    pass
                time.sleep(0.5)
            with httpx.Client(timeout=600, trust_env=False) as client:
                for file in files:
                    started = time.monotonic()
                    response = client.post(f"http://127.0.0.1:{api_port}/api/v1/detect?wait_seconds=600",
                                           files={"file": (file.name, file.read_bytes(), "application/octet-stream")})
                    body = response.json() if response.headers.get("content-type", "").startswith("application/json") else response.text
                    report["cases"].append({"input": file.name, "http_status": response.status_code,
                                            "seconds": round(time.monotonic() - started, 2),
                                            "x_detection_id": response.headers.get("X-Detection-ID"),
                                            "body": body})
                    print(file.name, "->", response.status_code, flush=True)
            report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        report["traceback"] = traceback.format_exc()[-2000:]
        print("FAIL", error, flush=True)
    finally:
        stop(web)
        stop(engine)
        if backup is not None:
            config.write_text(backup, encoding="utf-8")
        elif config.exists():
            config.unlink()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Evidence:", args.report.resolve(), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
