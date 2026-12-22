"""Account-owned batch manifests stored alongside the authoritative task queue."""
import hashlib
import json
import uuid

from . import api_quota, detection_metrics, detection_notifications
from datetime import datetime, timedelta, timezone


class BatchNotFound(Exception):
    pass


class BatchConflict(Exception):
    pass


def initialize(connection):
    connection.execute('''CREATE TABLE IF NOT EXISTS detection_batches (
        batch_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL,
        request_id TEXT NOT NULL, manifest_digest TEXT NOT NULL,
        status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        sealed_at TEXT, UNIQUE(owner_user_id, request_id))''')
    columns = {row['name'] for row in connection.execute('PRAGMA table_info(detection_batches)')}
    if 'request_source' not in columns:
        connection.execute("ALTER TABLE detection_batches ADD COLUMN request_source TEXT NOT NULL DEFAULT 'account'")
    connection.execute('''CREATE TABLE IF NOT EXISTS detection_batch_items (
        batch_id TEXT NOT NULL, item_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
        relative_path TEXT NOT NULL, expected_sha256 TEXT NOT NULL,
        expected_size INTEGER NOT NULL, status TEXT NOT NULL,
        file_path TEXT, sha256 TEXT, file_size INTEGER,
        error_code TEXT, updated_at TEXT NOT NULL,
        PRIMARY KEY(batch_id, item_id), UNIQUE(batch_id, relative_path))''')
    connection.execute('CREATE INDEX IF NOT EXISTS batch_owner ON detection_batches(owner_user_id, created_at)')
    connection.execute('''CREATE TABLE IF NOT EXISTS detection_batch_attempts (
        task_id TEXT PRIMARY KEY, batch_id TEXT NOT NULL, item_id TEXT NOT NULL,
        status TEXT NOT NULL, updated_at TEXT NOT NULL, retry_at TEXT,
        model_path TEXT, result_json TEXT, error_code TEXT)''')
    connection.execute('''CREATE TABLE IF NOT EXISTS detection_batch_cancellations (
        batch_id TEXT PRIMARY KEY)''')
    connection.execute('''CREATE INDEX IF NOT EXISTS batch_attempt_item
        ON detection_batch_attempts(batch_id,item_id)''')
    connection.execute('''CREATE INDEX IF NOT EXISTS batch_item_status
        ON detection_batch_items(status,batch_id,ordinal)''')


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


class DetectionBatchStore:
    def __init__(self, task_store, source='account'):
        if source not in ('account', 'api'):
            raise ValueError('Invalid batch source')
        self.tasks = task_store
        self.source = source

    def _owned(self, connection, batch_id, owner):
        row = connection.execute(
            'SELECT * FROM detection_batches WHERE batch_id=? AND owner_user_id=? AND request_source=?',
            (batch_id, owner, self.source)).fetchone()
        if not row:
            raise BatchNotFound()
        return dict(row)

    def create(self, owner, request_id, items):
        digest = hashlib.sha256(json.dumps(items, ensure_ascii=False, sort_keys=True,
                                          separators=(',', ':')).encode()).hexdigest()
        now = _now()
        with self.tasks._lock, self.tasks._connect() as connection:
            connection.execute('BEGIN IMMEDIATE')
            existing = connection.execute(
                'SELECT batch_id,manifest_digest,request_source FROM detection_batches WHERE owner_user_id=? AND request_id=?',
                (owner, request_id)).fetchone()
            if existing:
                if existing['manifest_digest'] != digest or existing['request_source'] != self.source:
                    raise BatchConflict('此提交标识已用于另一份文件清单')
                return existing['batch_id']
            batch_id = uuid.uuid4().hex
            connection.execute('''INSERT INTO detection_batches
                (batch_id,owner_user_id,request_id,manifest_digest,status,created_at,updated_at,request_source)
                VALUES(?,?,?,?,?,?,?,?)''', (batch_id, owner, request_id, digest, 'uploading', now, now, self.source))
            connection.executemany('''INSERT INTO detection_batch_items
                (batch_id,item_id,ordinal,relative_path,expected_sha256,expected_size,status,updated_at)
                VALUES(?,?,?,?,?,?,?,?)''',
                [(batch_id, item['item_id'], index, item['relative_path'], item['sha256'],
                  item['file_size'], 'pending_upload', now) for index, item in enumerate(items)])
        return batch_id

    def get(self, batch_id, owner):
        with self.tasks._lock, self.tasks._connect() as connection:
            batch = self._owned(connection, batch_id, owner)
            items = connection.execute('''SELECT i.item_id,i.relative_path,i.expected_sha256,i.expected_size,
                i.status,i.sha256,i.file_size,i.error_code,i.updated_at,a.result_json
                FROM detection_batch_items i LEFT JOIN detection_batch_attempts a
                  ON a.rowid=(SELECT MAX(previous.rowid) FROM detection_batch_attempts previous
                             WHERE previous.batch_id=i.batch_id AND previous.item_id=i.item_id)
                WHERE i.batch_id=? ORDER BY i.ordinal''', (batch_id,)).fetchall()
            notification = connection.execute('SELECT status FROM detection_notifications WHERE task_id=?',
                                              ('batch:' + batch_id,)).fetchone()
        counts = {}
        public_items = []
        for row in items:
            item = dict(row)
            counts[item['status']] = counts.get(item['status'], 0) + 1
            raw_result = item.pop('result_json')
            item['result'] = json.loads(raw_result) if raw_result else None
            public_items.append(item)
        return {key: batch[key] for key in ('batch_id', 'status', 'created_at', 'updated_at', 'sealed_at')} | {
            'items': public_items, 'counts': counts, 'total': len(items),
            'notification_status': notification['status'] if notification else None}

    def list_for_owner(self, owner, limit, before_id=None):
        with self.tasks._lock, self.tasks._connect() as connection:
            rows = connection.execute('''SELECT rowid AS id,batch_id,status,created_at,updated_at,sealed_at,
                (SELECT COUNT(*) FROM detection_batch_items i WHERE i.batch_id=b.batch_id) AS total
                FROM detection_batches b WHERE owner_user_id=? AND request_source=? AND (? IS NULL OR rowid<?)
                ORDER BY rowid DESC LIMIT ?''', (owner, self.source, before_id, before_id, limit + 1)).fetchall()
        items = [dict(row) for row in rows[:limit]]
        return {'batches': items, 'next_before_id': items[-1]['id'] if len(rows) > limit else None}

    def cancel(self, batch_id, owner):
        with self.tasks._lock, self.tasks._connect() as connection:
            connection.execute('BEGIN IMMEDIATE')
            batch = self._owned(connection, batch_id, owner)
            if batch['status'] not in ('uploading', 'pending_schedule', 'running'):
                return
            now = _now()
            connection.execute('INSERT OR IGNORE INTO detection_batch_cancellations VALUES(?)', (batch_id,))
            connection.execute("""UPDATE detection_tasks SET status='cancelled',file_path='',updated_at=?
                WHERE task_id IN (SELECT task_id FROM detection_batch_attempts WHERE batch_id=? AND status='queued')""",
                (datetime.now().isoformat(), batch_id))
            connection.execute("""UPDATE detection_batch_attempts SET status='cancelled',updated_at=?
                WHERE batch_id=? AND status='queued'""", (now, batch_id))
            connection.execute("""UPDATE detection_batch_items SET status='cancelled',updated_at=?,error_code=NULL
                WHERE batch_id=? AND status IN ('pending_upload','received','invalid','queued','pending_schedule')""",
                (now, batch_id))
            _refresh_batch_status(connection, batch_id)

    def upload_target(self, batch_id, item_id, owner):
        with self.tasks._lock, self.tasks._connect() as connection:
            batch = self._owned(connection, batch_id, owner)
            row = connection.execute('SELECT * FROM detection_batch_items WHERE batch_id=? AND item_id=?',
                                     (batch_id, item_id)).fetchone()
            if not row:
                raise BatchNotFound()
            if batch['status'] != 'uploading' or row['status'] == 'excluded':
                raise BatchConflict('批次已提交或条目已排除，无法上传')
            return dict(row)

    def receive(self, batch_id, item_id, owner, path, info, api_policy=None):
        """Recheck the manifest under a write transaction after streaming finishes."""
        if self.source == 'api' and api_policy is None:
            raise ValueError('Key batch uploads require a quota policy')
        now = _now()
        with self.tasks._lock, self.tasks._connect() as connection:
            connection.execute('BEGIN IMMEDIATE')
            batch = self._owned(connection, batch_id, owner)
            row = connection.execute('SELECT * FROM detection_batch_items WHERE batch_id=? AND item_id=?',
                                     (batch_id, item_id)).fetchone()
            if not row:
                raise BatchNotFound()
            if info['sha256'] != row['expected_sha256'] or info['file_size'] != row['expected_size']:
                raise BatchConflict('上传文件的SHA256或大小与清单不一致')
            # A concurrent duplicate may finish after the first upload sealed.
            if row['status'] in ('received', 'invalid'):
                return row['file_path']
            if batch['status'] != 'uploading' or row['status'] != 'pending_upload':
                raise BatchConflict('批次已提交或条目已排除，无法上传')
            if self.source == 'api' and info['is_pe']:
                api_quota.charge(connection, owner, f'batch:{batch_id}:{item_id}', api_policy)
            connection.execute('''UPDATE detection_batch_items SET status=?,file_path=?,sha256=?,
                file_size=?,error_code=?,updated_at=? WHERE batch_id=? AND item_id=?''',
                ('received' if info['is_pe'] else 'invalid', str(path), info['sha256'], info['file_size'],
                 None if info['is_pe'] else 'UNSUPPORTED_FILE', now, batch_id, item_id))
            connection.execute('UPDATE detection_batches SET updated_at=? WHERE batch_id=?', (now, batch_id))
            return str(path)

    def seal(self, batch_id, owner, excluded_ids):
        now = _now()
        with self.tasks._lock, self.tasks._connect() as connection:
            connection.execute('BEGIN IMMEDIATE')
            batch = self._owned(connection, batch_id, owner)
            rows = connection.execute('SELECT item_id,status FROM detection_batch_items WHERE batch_id=?',
                                      (batch_id,)).fetchall()
            identifiers = {row['item_id'] for row in rows}
            excluded = set(excluded_ids)
            if not excluded <= identifiers:
                raise BatchConflict('排除清单包含不属于本批次的文件')
            if batch['status'] != 'uploading':
                if excluded != {row['item_id'] for row in rows if row['status'] == 'excluded'}:
                    raise BatchConflict('已提交批次的排除清单无法修改')
                return
            selected = [row for row in rows if row['item_id'] not in excluded]
            if not selected or any(row['status'] != 'received' for row in selected):
                raise BatchConflict('请完成有效文件上传，并明确排除未上传或无效条目')
            connection.executemany('''UPDATE detection_batch_items SET status=?,updated_at=?
                WHERE batch_id=? AND item_id=?''',
                [('excluded' if row['item_id'] in excluded else 'pending_schedule', now, batch_id, row['item_id'])
                 for row in rows])
            connection.execute('''UPDATE detection_batches SET status='pending_schedule',sealed_at=?,updated_at=?
                WHERE batch_id=?''', (now, now, batch_id))


def enqueue_next(connection, capacity):
    """Append one batch item to the same bounded FIFO as single-file jobs."""
    batch_active = connection.execute("""SELECT 1 FROM detection_tasks
        WHERE request_source='batch' AND status IN ('queued','running') LIMIT 1""").fetchone()
    if batch_active:
        return
    active = connection.execute(
        "SELECT COUNT(*) FROM detection_tasks WHERE status IN ('queued','running')").fetchone()[0]
    if active >= capacity:
        return
    now = _now()
    item = connection.execute("""SELECT i.*,b.owner_user_id FROM detection_batch_items i
        JOIN detection_batches b ON b.batch_id=i.batch_id
        WHERE i.status='pending_schedule' AND NOT EXISTS (
            SELECT 1 FROM detection_tasks t WHERE t.owner_user_id=b.owner_user_id
              AND t.request_source='batch' AND t.status IN ('queued','running'))
          AND NOT EXISTS (SELECT 1 FROM detection_batch_attempts a
              WHERE a.batch_id=i.batch_id AND a.item_id=i.item_id AND a.retry_at>?)
        ORDER BY COALESCE((SELECT MAX(a.rowid) FROM detection_batch_attempts a
            JOIN detection_batches previous ON previous.batch_id=a.batch_id
            WHERE previous.owner_user_id=b.owner_user_id), 0),
            b.sealed_at, b.rowid, i.ordinal LIMIT 1""", (now,)).fetchone()
    if not item:
        return
    task_id = uuid.uuid4().hex
    local_now = datetime.now().isoformat(timespec='microseconds')
    filename = item['relative_path'].rsplit('/', 1)[-1]
    connection.execute("""INSERT INTO detection_tasks
        (task_id,status,filename,file_path,created_at,updated_at,request_source,
         owner_user_id,sha256,file_size)
        VALUES(?,'queued',?,?,?,?,'batch',?,?,?)""",
        (task_id, filename, item['file_path'], local_now, local_now,
         item['owner_user_id'], item['sha256'], item['file_size']))
    connection.execute("""INSERT INTO detection_batch_attempts
        (task_id,batch_id,item_id,status,updated_at) VALUES(?,?,?,'queued',?)""",
        (task_id, item['batch_id'], item['item_id'], now))
    _set_item_status(connection, item, 'queued')


def _set_item_status(connection, item, status, error_code=None):
    now = _now()
    connection.execute("""UPDATE detection_batch_items SET status=?,error_code=?,updated_at=?
        WHERE batch_id=? AND item_id=?""",
        (status, error_code, now, item['batch_id'], item['item_id']))
    _refresh_batch_status(connection, item['batch_id'])


def _refresh_batch_status(connection, batch_id):
    now = _now()
    counts = dict(connection.execute("""SELECT status,COUNT(*) FROM detection_batch_items
        WHERE batch_id=? GROUP BY status""", (batch_id,)))
    if counts.get('running'):
        batch_status = 'running'
    elif counts.get('queued') or counts.get('pending_schedule'):
        batch_status = 'pending_schedule'
    elif counts.get('needs_review'):
        batch_status = 'needs_review'
    elif counts.get('completed'):
        batch_status = 'partial_failure' if counts.get('failed') or counts.get('cancelled') else 'completed'
    elif counts.get('failed'):
        batch_status = 'failed'
    else:
        batch_status = 'cancelled'
    connection.execute('UPDATE detection_batches SET status=?,updated_at=? WHERE batch_id=?',
                       (batch_status, now, batch_id))
    if batch_status in ('completed', 'partial_failure', 'failed', 'cancelled'):
        detection_notifications.enqueue_batch(connection, batch_id, batch_status, counts, now)


def start_attempt(connection, task_id):
    attempt = connection.execute('SELECT * FROM detection_batch_attempts WHERE task_id=?',
                                 (task_id,)).fetchone()
    connection.execute("""UPDATE detection_batch_attempts SET status='preparing',updated_at=?
        WHERE task_id=?""", (_now(), task_id))
    _set_item_status(connection, attempt, 'running')


def finish_attempt(connection, task_id, status, result=None, error_code=None, retry_seconds=None):
    attempt = connection.execute('SELECT * FROM detection_batch_attempts WHERE task_id=?',
                                 (task_id,)).fetchone()
    if status == 'deferred' and connection.execute(
            'SELECT 1 FROM detection_batch_cancellations WHERE batch_id=?', (attempt['batch_id'],)).fetchone():
        status, error_code, retry_seconds = 'cancelled', None, None
    if status == 'deferred' and error_code == 'MODEL_BUSY':
        busy = connection.execute('''SELECT COUNT(*) FROM detection_batch_attempts
            WHERE batch_id=? AND item_id=? AND error_code='MODEL_BUSY' ''',
            (attempt['batch_id'], attempt['item_id'])).fetchone()[0]
        if busy >= 19:
            status, error_code, retry_seconds = 'failed', 'MODEL_BUSY_TIMEOUT', None
    retry_at = (datetime.now(timezone.utc) + timedelta(seconds=retry_seconds)).isoformat(
        timespec='microseconds') if retry_seconds is not None else None
    result_json = json.dumps(result, ensure_ascii=False) if result is not None else None
    connection.execute("""UPDATE detection_batch_attempts SET status=?,result_json=?,
        error_code=?,retry_at=?,updated_at=? WHERE task_id=?""",
        (status, result_json, error_code, retry_at, _now(), task_id))
    task_status = 'completed' if status == 'completed' else 'failed'
    connection.execute("""UPDATE detection_tasks SET status=?,result_json=?,error_code=?,
        file_path='',updated_at=? WHERE task_id=?""",
        (task_status, result_json, error_code, datetime.now().isoformat(), task_id))
    if status in ('completed', 'failed'):
        sha256 = connection.execute('SELECT sha256 FROM detection_tasks WHERE task_id=?',
                                    (task_id,)).fetchone()[0]
        metrics_result = {'sha256': sha256}
        if result is not None:
            label = 'Malicious' if result['is_malicious'] else 'Benign'
            metrics_result.update(detection_mode='models', results={'集成结果': {'result': label}})
        detection_metrics.finish(connection, task_id, metrics_result, status=task_status)
    item_status = 'pending_schedule' if status == 'deferred' else status
    _set_item_status(connection, attempt, item_status, error_code)
