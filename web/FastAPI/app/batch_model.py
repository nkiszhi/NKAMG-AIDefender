"""Model directory adapter for one verified batch item per execution slot."""
import hashlib
import logging
import re
import shutil
import subprocess
from pathlib import Path

import requests

from .codefender_client import (
    DEFAULT_MODEL_NAMES, ModelServiceBusy, _endpoint_pool, _is_safe_container_name,
    _is_safe_container_path, parse_codefender_response, scan_file,
)
from .config import settings
from . import model_runtime


logger = logging.getLogger(__name__)


class BatchDeferred(Exception):
    pass


class BatchInputFailure(Exception):
    pass


class BatchUnknown(Exception):
    pass


def scan_batch_upload(row, mark_submitted):
    """Run a verified batch item through the same endpoint pool as single uploads."""
    path = Path(row['file_path'])
    if not path.is_file() or path.is_symlink() or not re.fullmatch(r'[0-9a-f]{32}', row['task_id']):
        raise BatchInputFailure('BATCH_FILE_MISSING')
    try:
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
    except OSError as error:
        raise BatchInputFailure('BATCH_FILE_MISSING') from error
    if digest.hexdigest() != row['sha256']:
        raise BatchInputFailure('BATCH_FILE_MISMATCH')

    mark_submitted(row['task_id'], '')
    try:
        models = scan_file(path)
    except ModelServiceBusy as error:
        raise BatchDeferred('MODEL_BUSY') from error
    except Exception as error:
        raise BatchUnknown('MODEL_STATUS_UNKNOWN') from error

    ensemble = models.get('集成结果') or {}
    verdict = ensemble.get('result')
    if verdict not in ('Malicious', 'Benign') or ensemble.get('source') != 'models' or not all(
        isinstance(models.get(name), dict) and models[name].get('result') in ('Malicious', 'Benign')
        for name in DEFAULT_MODEL_NAMES
    ):
        raise BatchInputFailure('MODEL_REQUIRED_FEATURES_MISSING')
    return {
        'is_malicious': verdict == 'Malicious',
        'virus_name': ensemble.get('display_result') or verdict,
        'model_version': settings.model_revision,
        'exe_result': models,
    }


def directory_result(payload, model_path, sha256):
    rows = payload.get('Results') if isinstance(payload, dict) else None
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise BatchUnknown('MODEL_RESPONSE_MISMATCH')
    row = rows[0]
    if row.get('FilePath') != model_path:
        raise BatchUnknown('MODEL_RESPONSE_MISMATCH')
    actual_sha = row.get('SHA256')
    if 'Error' in row:
        if actual_sha not in (None, '', sha256):
            raise BatchUnknown('MODEL_RESPONSE_MISMATCH')
        error = row.get('Error')
        if isinstance(error, str) and error.startswith('feature key set mismatch (missing features cannot become zeros):'):
            raise BatchInputFailure('MODEL_REQUIRED_FEATURES_MISSING')
        raise BatchInputFailure('MODEL_ITEM_FAILED')
    scan = row.get('ScanResult')
    if actual_sha != sha256 or type(row.get('IsMalicious')) is not bool or not isinstance(scan, dict):
        raise BatchUnknown('MODEL_RESPONSE_MISMATCH')
    label = scan.get('VirusName')
    result = {'is_malicious': row['IsMalicious'],
              'virus_name': label[:256] if isinstance(label, str) else None,
              'model_version': settings.model_revision}
    if scan.get('PerModelScores'):
        result['exe_result'] = parse_codefender_response(row)
    return result


def _docker(docker, *args):
    return subprocess.run(
        [docker, *args], check=True, capture_output=True, text=True, timeout=60,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )


def scan_batch_item(row, mark_submitted):
    path = Path(row['file_path'])
    if not path.is_file() or path.is_symlink() or not re.fullmatch(r'[0-9a-f]{32}', row['task_id']):
        raise BatchInputFailure('BATCH_FILE_MISSING')
    docker = shutil.which('docker')
    container = settings.docker_container_name
    root = settings.docker_container_upload_dir.rstrip('/')
    if not docker or not _is_safe_container_name(container) or not _is_safe_container_path(root):
        raise BatchInputFailure('BATCH_MODEL_STAGING_UNAVAILABLE')
    endpoint = _endpoint_pool.acquire(settings.codefender_api_bases)
    if endpoint is None:
        raise BatchDeferred('MODEL_BUSY')
    directory = f"{root}/batch-{row['task_id']}"
    model_path = f'{directory}/sample.exe'
    keep_staging = False
    created = False
    try:
        try:
            _docker(docker, 'exec', container, 'mkdir', '-p', root)
            _docker(docker, 'exec', container, 'mkdir', directory)
            created = True
            _docker(docker, 'cp', str(path.resolve()), f'{container}:{model_path}')
            digest = _docker(docker, 'exec', container, 'sha256sum', model_path).stdout.split()
        except (OSError, subprocess.SubprocessError) as error:
            raise BatchInputFailure('BATCH_MODEL_STAGING_FAILED') from error
        if not digest or digest[0] != row['sha256']:
            raise BatchInputFailure('BATCH_FILE_MISMATCH')
        mark_submitted(row['task_id'], model_path)
        keep_staging = True
        try:
            response = requests.post(f'{endpoint}/predict-directory', params={
                'directory': directory, 'recursive': 'false',
                'include_de': str(settings.codefender_include_de).lower(),
            }, timeout=(5, settings.codefender_timeout), allow_redirects=False)
            if response.status_code == 429:
                keep_staging = False
                raise BatchDeferred('MODEL_BUSY')
            if response.status_code in (400, 404, 422):
                keep_staging = False
                raise BatchInputFailure('MODEL_DIRECTORY_REJECTED')
            if response.status_code != 200:
                raise BatchUnknown('MODEL_STATUS_UNKNOWN')
            result = directory_result(response.json(), model_path, row['sha256'])
            keep_staging = False
            return result
        except BatchInputFailure:
            keep_staging = False
            raise
        except (requests.RequestException, ValueError, BatchUnknown) as error:
            _endpoint_pool.quarantine(endpoint, model_runtime.node_evidence(endpoint))
            if isinstance(error, BatchUnknown):
                raise
            raise BatchUnknown('MODEL_STATUS_UNKNOWN') from error
    finally:
        try:
            if created and not keep_staging:
                _docker(docker, 'exec', container, 'rm', '-f', model_path)
                _docker(docker, 'exec', container, 'rmdir', directory)
        except (OSError, subprocess.SubprocessError):
            logger.warning('Batch staging cleanup incomplete task_id=%s', row['task_id'])
        finally:
            _endpoint_pool.release(endpoint)
