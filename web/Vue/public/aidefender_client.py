"""AIDefender Key API client. Install requests and cryptography, then use --help."""

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class ApiError(Exception):
    def __init__(self, status, detail, retry_after=None):
        super().__init__(detail)
        self.status = status
        self.retry_after = retry_after


class AIDefenderClient:
    def __init__(self, base_url, key, session=None, progress=None):
        self.base_url = base_url.rstrip('/')
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError('API 地址格式无效')
        if not re.fullmatch(r'aid_[A-Za-z0-9_-]{43}', key):
            raise ValueError('API Key 格式无效')
        self.key = key
        self.session = session or requests.Session()
        self.public_key = None
        self.progress = progress or (lambda message: None)

    def _notify(self, message):
        self.progress(message)
        if sys.stderr is not None:
            print(message, file=sys.stderr, flush=True)

    def _request(self, path, body, content_type, metadata=None):
        if self.public_key is None:
            response = self.session.get(self.base_url + '/transport/public-key', timeout=15,
                                        allow_redirects=False)
            response.raise_for_status()
            self.public_key = serialization.load_pem_public_key(response.content)
        session_key, nonce, metadata_nonce = os.urandom(32), os.urandom(12), os.urandom(12)
        aad = ('POST\n' + path).encode()
        cipher = AESGCM(session_key)
        sealed = cipher.encrypt(nonce, body, aad)
        identity = {'authorization': 'Bearer ' + self.key, **(metadata or {})}
        identity_sealed = cipher.encrypt(metadata_nonce, json.dumps(identity).encode(), b'META\n' + aad)
        wrapped = self.public_key.encrypt(session_key, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        encode = lambda value: base64.b64encode(value).decode('ascii')
        response = self.session.post(self.base_url + path, data=sealed[:-16], timeout=(15, 660),
            allow_redirects=False, headers={
                'Content-Type': content_type,
                'X-NKAMG-Encrypted': 'v1', 'X-NKAMG-Encrypted-Key': encode(wrapped),
                'X-NKAMG-Encrypted-Nonce': encode(nonce), 'X-NKAMG-Encrypted-Tag': encode(sealed[-16:]),
                'X-NKAMG-Encrypted-Metadata': encode(identity_sealed),
                'X-NKAMG-Encrypted-Metadata-Nonce': encode(metadata_nonce)})
        if response.headers.get('x-nkamg-encrypted') != 'v1':
            raise ApiError(response.status_code, '服务器响应未通过加密验证，请核对服务地址和传输配置')
        response_nonce = base64.b64decode(response.headers['x-nkamg-response-nonce'], validate=True)
        tag = base64.b64decode(response.headers['x-nkamg-response-tag'], validate=True)
        plain = cipher.decrypt(response_nonce, response.content + tag,
                               f'RESPONSE\n{response.status_code}\n{path}'.encode())
        result = json.loads(plain)
        if not 200 <= response.status_code < 300:
            raise ApiError(response.status_code, result.get('detail', 'API 请求失败'),
                           response.headers.get('retry-after'))
        return result

    @staticmethod
    def _file_content(path):
        with Path(path).open('rb') as source:
            content = source.read(10 * 1024 * 1024 + 1)
        if len(content) > 10 * 1024 * 1024:
            raise ValueError('客户端单文件上限为10 MiB')
        return content

    def _upload(self, endpoint, content, metadata=None):
        # A fixed ASCII filename keeps multipart headers valid for every local filename.
        prepared = requests.Request('POST', 'http://localhost',
                                    files={'file': ('sample.bin', content, 'application/octet-stream')}).prepare()
        return self._request(endpoint, prepared.body, prepared.headers['Content-Type'], metadata)

    def submit(self, path, request_id):
        if not re.fullmatch(r'[a-f0-9]{32}', request_id):
            raise ValueError('请求编号必须是32位小写十六进制')
        content = self._file_content(path)
        result = self._upload('/api/v2/detect', content,
                              {'x-detection-id': request_id,
                               'x-expected-sha256': hashlib.sha256(content).hexdigest()})
        result.setdefault('task_id', request_id)
        return result

    def _batch_request(self, suffix, body=None):
        return self._request('/api/v2/detect/batches/' + suffix,
                             json.dumps(body or {}).encode(), 'application/json')

    def batch_result(self, batch_id):
        if not re.fullmatch(r'[a-f0-9]{32}', batch_id):
            raise ValueError('批次编号格式无效')
        return self._batch_request(batch_id + '/query')

    def submit_folder(self, folder, state_path):
        folder, state_path = Path(folder).resolve(), Path(state_path).resolve()
        if not folder.is_dir():
            raise ValueError('文件夹不存在')
        files = []
        for path in folder.rglob('*'):
            if path.is_symlink() or not path.is_file() or path.resolve() == state_path:
                continue
            files.append(path)
            if len(files) > 100:
                raise ValueError('每批最多100个文件，请分文件夹提交')
        files.sort(key=lambda path: path.relative_to(folder).as_posix())
        return self._submit_files(files, folder, state_path)

    def submit_files(self, paths, state_path):
        files = sorted({Path(path).resolve() for path in paths})
        folder = Path(os.path.commonpath([str(path.parent) for path in files])) if files else Path.cwd()
        return self._submit_files(files, folder, Path(state_path).resolve())

    def _submit_files(self, files, folder, state_path):
        if len(files) > 100:
            raise ValueError('每批最多100个文件')
        if not files:
            raise ValueError('文件夹中没有文件')
        items = []
        for index, path in enumerate(files):
            content = self._file_content(path)
            items.append({'item_id': f'{index:032x}', 'relative_path': path.relative_to(folder).as_posix(),
                          'sha256': hashlib.sha256(content).hexdigest(), 'file_size': len(content)})
        if state_path.exists():
            state = json.loads(state_path.read_text(encoding='utf-8'))
            if (state.get('base_url') != self.base_url or state.get('folder') != str(folder)
                    or state.get('manifest', {}).get('items') != items):
                raise ValueError('文件夹或服务地址与断点记录不一致，请使用原文件恢复或指定新的断点文件')
        else:
            state = {'base_url': self.base_url, 'folder': str(folder),
                     'manifest': {'request_id': uuid.uuid4().hex, 'items': items}}
            # Persist the idempotency identifier before the first network request.
            with state_path.open('x', encoding='utf-8') as output:
                json.dump(state, output, ensure_ascii=False, indent=2)
        batch = self._batch_request('create', state['manifest'])
        batch_id = batch['batch_id']
        self._notify(f'批次编号 {batch_id}，断点文件 {state_path}')
        if batch['status'] != 'uploading':
            return batch
        by_id = {item['item_id']: item for item in batch['items']}
        for path, item in zip(files, items):
            if by_id[item['item_id']]['status'] != 'pending_upload':
                continue
            content = self._file_content(path)
            self._notify(f'正在上传 {item["relative_path"]}')
            if hashlib.sha256(content).hexdigest() != item['sha256'] or len(content) != item['file_size']:
                raise ValueError('文件在清单建立后发生变化，请恢复原文件后重试')
            endpoint = f'/api/v2/detect/batches/{batch_id}/items/{item["item_id"]}/upload'
            deadline = time.monotonic() + 600
            while True:
                try:
                    batch = self._upload(endpoint, content)
                    break
                except ApiError as error:
                    if error.status != 429:
                        raise
                    delay = max(1, int(error.retry_after or 5))
                    if time.monotonic() + delay > deadline:
                        raise
                    self._notify(f'等待上传额度 {delay} 秒，已接收文件可通过断点恢复')
                    time.sleep(delay)
        if any(item['status'] == 'invalid' for item in batch['items']):
            raise ValueError('批次包含无效PE文件，请在API中明确排除对应条目后封批')
        return self._batch_request(batch_id + '/seal', {'excluded_item_ids': []})

    def result(self, task_id):
        if not re.fullmatch(r'[a-f0-9]{32}', task_id):
            raise ValueError('任务编号格式无效')
        result = self._request('/api/v2/detect/tasks/query', json.dumps({
            'task_id': task_id, 'wait_seconds': 0, 'include_details': True}).encode(), 'application/json')
        result.setdefault('task_id', task_id)
        return result


def main():
    parser = argparse.ArgumentParser(description='使用账号Key加密上传样本并读取检测结果')
    parser.add_argument('--base-url', required=True, help='API根地址，例如 https://example.com/api-backend')
    parser.add_argument('--file', type=Path, help='待上传的单个PE文件')
    parser.add_argument('--folder', type=Path, help='批量上传文件夹，最多100个文件，高级用户或管理员可用')
    parser.add_argument('--state', type=Path, help='文件夹上传断点JSON路径，重试复用同一文件')
    parser.add_argument('--batch-id', help='读取已有批次')
    parser.add_argument('--csv', type=Path, help='批次完成后导出CSV到指定路径')
    parser.add_argument('--task-id', help='读取已有任务的结果')
    parser.add_argument('--request-id', default=None, help='重试上传时填写之前打印的请求编号')
    parser.add_argument('--wait-seconds', type=int, default=600, help='轮询等待时长，默认600秒')
    parser.add_argument('--output', type=Path, help='将返回JSON写入指定文件')
    args = parser.parse_args()
    if sum(bool(value) for value in (args.file, args.task_id, args.folder, args.batch_id)) != 1 or args.wait_seconds < 0:
        parser.error('请选择 --file、--task-id、--folder、--batch-id 中的一项，并使用非负等待时长')
    if args.folder and not args.state:
        parser.error('文件夹上传需要 --state 指定断点文件')
    if args.csv and not (args.folder or args.batch_id):
        parser.error('--csv 适用于批次模式')
    key = os.environ.get('AIDEFENDER_API_KEY') or getpass.getpass('API Key（输入隐藏） ')
    try:
        client = AIDefenderClient(args.base_url, key)
        batch_mode = bool(args.folder or args.batch_id)
        if batch_mode:
            result = client.submit_folder(args.folder, args.state) if args.folder else client.batch_result(args.batch_id)
            task_id = result['batch_id']
        else:
            task_id = args.task_id or args.request_id or uuid.uuid4().hex
            print(f'请求编号 {task_id}', file=sys.stderr, flush=True)
            result = client.submit(args.file, task_id) if args.file else client.result(task_id)
        deadline = time.monotonic() + args.wait_seconds
        while result.get('status') in ('queued', 'running', 'pending_schedule') and time.monotonic() < deadline:
            time.sleep(min(3, max(0, deadline - time.monotonic())))
            result = client.batch_result(task_id) if batch_mode else client.result(task_id)
        if args.csv and result.get('status') in ('completed', 'partial_failure', 'failed', 'cancelled'):
            exported = client._batch_request(task_id + '/csv')
            args.csv.write_text(exported['content'], encoding='utf-8')
        text = json.dumps(result, ensure_ascii=False, indent=2)
        if args.output:
            args.output.write_text(text + '\n', encoding='utf-8')
        print(text)
    except ApiError as error:
        print(f'请求失败 HTTP {error.status}，{error}', file=sys.stderr)
        if error.retry_after:
            print(f'建议等待 {error.retry_after} 秒后使用相同请求编号重试', file=sys.stderr)
        return 1
    except (requests.RequestException, ValueError, OSError, InvalidTag):
        print('请求未完成，请核对地址、文件和服务状态，并使用相同请求编号重试。', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
