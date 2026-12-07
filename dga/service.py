"""Local CPU-only DGA HTTP service; never fetches submitted URLs."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import io
import ipaddress
import json
import math
import os
import queue
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

os.chdir(str(Path(__file__).resolve().parent))
os.environ.setdefault('CUDA_VISIBLE_DEVICES', '-1')
os.environ.setdefault('MPLBACKEND', 'Agg')

MAX_WAITING_REQUESTS = 64


@dataclass
class PredictionJob:
    hostname: str
    request_id: str
    enqueued_at: float = field(default_factory=time.perf_counter)
    done: threading.Event = field(default_factory=threading.Event)
    status: int = 500
    result: dict = field(default_factory=dict)


def normalize_input(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        raise ValueError('input must be a nonempty string of at most 2048 characters')
    value = value.strip()
    if re.search(r'[\s\\\x00-\x1f\x7f]', value):
        raise ValueError('Whitespace, control characters and backslashes are not allowed')
    parsed = urlsplit(value if '://' in value else 'https://' + value)
    if parsed.scheme.lower() not in ('http', 'https') or parsed.username is not None or parsed.password is not None:
        raise ValueError('Only HTTP(S) URLs without credentials are supported')
    host = parsed.hostname
    port = parsed.port  # validate the port even though it is not used for prediction
    if port == 0 or not host:
        raise ValueError('Invalid hostname or port')
    host = host[:-1] if host.endswith('.') else host
    host = host.encode('idna').decode('ascii').lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('IP addresses are not supported')
    labels = host.split('.')
    if len(host) > 253 or len(labels) < 2 or not re.fullmatch(r'[a-z]{2,63}|xn--[a-z0-9-]{2,59}', labels[-1]):
        raise ValueError('A public DNS domain name is required')
    if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        raise ValueError('Invalid domain label')
    # Character LSTM has a fixed ASCII alphabet; IDNA keeps its inputs representable.
    return host


class Handler(BaseHTTPRequestHandler):
    detector = None
    executor = None
    jobs = None
    active = False
    state_lock = threading.Lock()
    enqueue_lock = threading.Lock()

    def log_message(self, fmt, *args):
        pass  # Do not log raw domain/path/query strings.

    def reply(self, code, data, headers=None):
        payload = json.dumps(data, ensure_ascii=False, allow_nan=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path not in ('/healthz', '/readyz'):
            return self.reply(404, {'error': 'not_found'})
        ready = self.detector is not None and len(self.detector._clf_list) == 10
        with self.state_lock:
            active = self.active
        self.reply(200 if ready or self.path == '/healthz' else 503,
                   {'ready': ready, 'model_count': 10 if ready else 0,
                    'queue_depth': self.jobs.qsize() if self.jobs is not None else 0,
                    'active': active})

    def do_POST(self):
        if self.path != '/v1/predict':
            return self.reply(404, {'error': 'not_found'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if size <= 0 or size > 16384:
                raise ValueError('Invalid request size')
            if self.headers.get_content_type() != 'application/json':
                raise ValueError('Content-Type must be application/json')
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or set(body) != {'input'}:
                raise ValueError('Expected exactly one field: input')
            host = normalize_input(body['input'])
        except (ValueError, UnicodeError, TypeError) as exc:
            return self.reply(422, {'error': 'invalid_input', 'message': str(exc)})
        if self.detector is None:
            return self.reply(503, {'error': 'not_ready'})
        request_id = str(uuid.uuid4())
        with self.enqueue_lock:
            job = PredictionJob(host, request_id)
            try:
                self.jobs.put_nowait(job)
            except queue.Full:
                return self.reply(503, {
                    'error': 'queue_full',
                    'message': '当前排队人数较多，请稍后重新提交。',
                    'retry_after_seconds': 2,
                }, {'Retry-After': '2'})
        try:
            job.done.wait()
            self.reply(job.status, job.result)
        except (BrokenPipeError, ConnectionResetError):
            # The queued prediction may finish even if the client disconnects.
            return


def prediction_worker():
    from feature_extraction import get_name
    while True:
        job = Handler.jobs.get()
        with Handler.state_lock:
            Handler.active = True
        started = time.perf_counter()
        try:
            # Old Keras requires every inference to run on its initialization thread.
            with contextlib.redirect_stdout(io.StringIO()):
                raw, verdict = Handler.executor.submit(
                    Handler.detector.multi_predict_single_dname, job.hostname).result()
            verdict = int(verdict)
            models = [{'name': name, 'verdict': int(row[0]), 'score': float(row[1]), 'p_value': float(row[2])}
                      for name, row in raw.items()]
            if len(models) != 10 or verdict not in (0, 1, 2) or any(
                not math.isfinite(m['score']) or not math.isfinite(m['p_value']) for m in models
            ):
                raise ValueError('Incomplete model response')
            tld, sld = get_name(job.hostname)
            job.status = 200
            job.result = {'schema_version': '1', 'request_id': job.request_id,
                          'hostname': job.hostname, 'feature_domain': sld + '.' + tld,
                          'verdict': verdict, 'label': ['safe', 'malicious', 'suspicious'][verdict],
                          'model_version': '27d-v1', 'aggregation_version': 'legacy-pvalue-v1',
                          'duration_ms': round((time.perf_counter() - started) * 1000, 2),
                          'queue_wait_ms': round((started - job.enqueued_at) * 1000, 2),
                          'models': models}
        except Exception:
            job.status = 500
            job.result = {'error': 'prediction_failed', 'request_id': job.request_id}
        finally:
            job.done.set()
            Handler.jobs.task_done()
            with Handler.state_lock:
                Handler.active = False


if __name__ == '__main__':
    from dga_detection import MultiModelDetection
    # Legacy Keras stores state in thread locals: load and predict on one worker.
    Handler.executor = ThreadPoolExecutor(max_workers=1)
    Handler.detector = Handler.executor.submit(MultiModelDetection).result()
    Handler.jobs = queue.Queue(maxsize=MAX_WAITING_REQUESTS)
    threading.Thread(target=prediction_worker, name='dga-queue-worker', daemon=True).start()
    if len(Handler.detector._clf_list) != 10:
        raise RuntimeError('Expected all ten models')
    server = ThreadingHTTPServer(('0.0.0.0', int(os.environ.get('PORT', '8080'))), Handler)
    server.daemon_threads = True
    print('DGA ready: ten CPU models', flush=True)
    server.serve_forever()
