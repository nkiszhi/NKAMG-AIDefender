"""Durable account detection notifications, committed alongside task outcomes."""

import hashlib
import json
import logging
import os
import time
import uuid

from .platform_database import PlatformDatabaseSettings
from .platform_mail import MailSettings, send_mail
from .batch_csv import batch_csv

logger = logging.getLogger(__name__)
RETRY_DELAYS = (60, 300, 1800, 7200)


def initialize(connection):
    connection.execute('''CREATE TABLE IF NOT EXISTS detection_notifications (
        task_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL,
        payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at REAL NOT NULL DEFAULT 0,
        lease_token TEXT, lease_until REAL, last_error TEXT,
        created_at TEXT NOT NULL, sent_at REAL)''')
    connection.execute('''CREATE INDEX IF NOT EXISTS notification_due
        ON detection_notifications(status,next_attempt_at)''')


def enqueue(connection, task_id):
    """Use the caller's task transaction. Existing terminal tasks are not backfilled."""
    row = connection.execute('''SELECT t.task_id,t.owner_user_id,t.filename,t.sha256,
        t.status,t.error_code,t.updated_at,m.verdict,m.mode,m.partial_models
        FROM detection_tasks t LEFT JOIN detection_metrics m ON m.task_id=t.task_id
        WHERE t.task_id=? AND t.request_source='account' AND t.owner_user_id IS NOT NULL
        AND t.status IN ('completed','failed','cancelled')''', (task_id,)).fetchone()
    if row:
        connection.execute('''INSERT OR IGNORE INTO detection_notifications
            (task_id,owner_user_id,payload_json,created_at) VALUES (?,?,?,?)''',
            (task_id, row['owner_user_id'], json.dumps(dict(row), ensure_ascii=False), row['updated_at']))


def enqueue_batch(connection, batch_id, status, counts, completed_at):
    batch = connection.execute('SELECT owner_user_id,sealed_at FROM detection_batches WHERE batch_id=?',
                               (batch_id,)).fetchone()
    if not batch['sealed_at']:
        return
    completed = connection.execute("""SELECT i.relative_path,i.sha256,a.result_json
        FROM detection_batch_items i JOIN detection_batch_attempts a ON a.rowid=(
            SELECT MAX(previous.rowid) FROM detection_batch_attempts previous
            WHERE previous.batch_id=i.batch_id AND previous.item_id=i.item_id)
        WHERE i.batch_id=? AND i.status='completed' ORDER BY i.ordinal""", (batch_id,))
    risks = []
    detections = 0
    for row in completed:
        if json.loads(row['result_json']).get('is_malicious') is True:
            detections += 1
            if len(risks) < 3:
                name = row['relative_path'].rsplit('/', 1)[-1]
                risks.append({'name': ''.join(c for c in name if c.isprintable()), 'sha256': row['sha256']})
    payload = {'batch_id': batch_id, 'status': status, 'counts': counts, 'detections': detections,
               'risks': risks, 'completed_at': completed_at}
    connection.execute("""INSERT OR IGNORE INTO detection_notifications
        (task_id,owner_user_id,payload_json,created_at) VALUES (?,?,?,?)""",
        ('batch:' + batch_id, batch['owner_user_id'], json.dumps(payload, ensure_ascii=False), completed_at))


def batch_notification_body(payload):
    counts = payload['counts']
    success = counts.get('completed', 0)
    detections = payload['detections']
    lines = [f"批次编号：{payload['batch_id']}", f"完成时间：{payload['completed_at']}",
             f"文件总数：{sum(counts.values())}",
             f"检测成功 {success}，失败 {counts.get('failed', 0)}，取消 {counts.get('cancelled', 0)}，排除 {counts.get('excluded', 0)}。",
             f"检出风险 {detections}，未检出 {success - detections}。"]
    for item in payload['risks']:
        lines.append(f"{item['name']} · {item['sha256']}")
    if detections:
        lines.append('建议隔离检出文件并暂停运行。若已运行，请联系安全人员排查主机及相关连接。')
    elif success:
        lines.append('建议结合文件来源、签名和行为核对下载与使用风险。')
    if counts.get('failed'):
        lines.append('请查看失败条目和错误码。')
    lines.append('附件 CSV 包含各文件的检测结论及可用的模型评分。也可登录任务中心查看详情。')
    return 'AIDefender 批量检测结果', '\n'.join(lines)


def notification_body(payload):
    if 'batch_id' in payload:
        return batch_notification_body(payload)
    filename = ''.join(c for c in payload['filename'] if c.isprintable())[:255]
    status = payload['status']
    verdict = payload.get('verdict')
    if status == 'failed':
        conclusion = '检测未完成'
        advice = '请登录任务中心查看失败原因，确认后再决定是否重新提交。'
    elif status == 'cancelled':
        conclusion = '任务已取消'
        advice = '请登录任务中心查看任务状态。'
    elif payload.get('mode') == 'rejected':
        conclusion = '当前检测流程不支持此文件类型'
        advice = '请核对文件类型，并选择适用的分析工具继续检查。'
    elif verdict == 'malicious':
        conclusion = '检出风险'
        advice = '建议暂停打开或运行此文件，并隔离保留样本。若已运行，请联系安全人员排查主机及相关连接。'
    elif verdict == 'benign':
        conclusion = '当前检测结果未检出恶意'
        advice = '请结合文件来源、数字签名及实际行为继续核验，保持终端防护和系统更新。'
    else:
        conclusion = '结论待进一步核验'
        advice = '建议在隔离环境中结合行为报告继续分析，确认风险前谨慎打开或运行。'
    lines = ['您的 AIDefender 检测任务已有结果。', '', f'文件名：{filename}',
             f'SHA256：{payload.get("sha256") or "未记录"}', f'任务编号：{payload["task_id"]}',
             f'结果：{conclusion}', f'结果保存时间：{payload["updated_at"]}（服务本地时间）']
    if payload.get('partial_models'):
        lines.append('部分模型未返回有效结果，请查看任务详情。')
    lines.extend(['', advice, '', '请登录提交此任务的账号，在任务中心查看完整结果。'])
    return 'AIDefender 检测任务反馈', '\n'.join(lines)


def verified_recipient(owner_user_id, is_batch=False):
    database = PlatformDatabaseSettings.from_environment()
    preference = 'COALESCE(p.batch_email_enabled,1)' if is_batch else 'COALESCE(p.single_email_enabled,0)'
    with database.connect() as connection, connection.cursor() as cursor:
        cursor.execute(f'''SELECT u.email_normalized AS email FROM users u
            LEFT JOIN user_detection_email_preferences p ON p.user_id=u.id
            WHERE u.id=%s AND u.status='active' AND u.email_verified_at IS NOT NULL
            AND {preference}=1''', (owner_user_id,))
        account = cursor.fetchone()
    return account['email'] if account else None


class NotificationDelivery:
    def __init__(self, store, recipient_lookup=verified_recipient, deliver=send_mail,
                 settings_loader=MailSettings.from_file, clock=time.time):
        self.store = store
        self.recipient_lookup = recipient_lookup
        self.deliver = deliver
        self.settings_loader = settings_loader
        self.clock = clock

    def claim(self):
        now = self.clock()
        token = uuid.uuid4().hex
        with self.store._lock, self.store._connect() as connection:
            connection.execute('BEGIN IMMEDIATE')
            row = connection.execute('''SELECT * FROM detection_notifications
                WHERE (status='pending' AND next_attempt_at<=?)
                OR (status='sending' AND lease_until<=?)
                ORDER BY created_at,task_id LIMIT 1''', (now, now)).fetchone()
            if not row:
                return None
            connection.execute('''UPDATE detection_notifications SET status='sending',
                attempts=attempts+1,lease_token=?,lease_until=? WHERE task_id=?''',
                (token, now + 600, row['task_id']))
            return {**dict(row), 'lease_token': token, 'attempts': row['attempts'] + 1}

    def finish(self, event, status, error=None, delay=0):
        now = self.clock()
        with self.store._lock, self.store._connect() as connection:
            connection.execute('''UPDATE detection_notifications SET status=?,last_error=?,
                next_attempt_at=?,sent_at=?,lease_token=NULL,lease_until=NULL
                WHERE task_id=? AND status='sending' AND lease_token=?''',
                (status, error, now + delay, now if status == 'sent' else None,
                 event['task_id'], event['lease_token']))

    def deliver_one(self):
        event = self.claim()
        if event is None:
            return False
        try:
            payload = json.loads(event['payload_json'])
            recipient = self.recipient_lookup(event['owner_user_id'], is_batch='batch_id' in payload)
            if not recipient or '@' not in recipient or any(c in recipient for c in '\r\n'):
                self.finish(event, 'skipped', 'RECIPIENT_UNAVAILABLE')
                return True
            subject, body = notification_body(payload)
            # No credentials, session tokens or unauthenticated result URLs in mail.
            settings = self.settings_loader()
            digest = hashlib.sha256(event['task_id'].encode('utf-8')).hexdigest()
            options = {'message_id': f'<detection-{digest}@aidefender.local>'}
            if 'batch_id' in payload:
                from .detection_batches import DetectionBatchStore

                batch_id = payload['batch_id']
                with self.store._connect() as connection:
                    source = connection.execute('SELECT request_source FROM detection_batches WHERE batch_id=?',
                                                (batch_id,)).fetchone()['request_source']
                batch = DetectionBatchStore(self.store, source).get(batch_id, event['owner_user_id'])
                options['csv_attachment'] = (f'aidefender-{batch_id}.csv', batch_csv(batch))
            self.deliver(settings, recipient, subject, body, **options)
        except Exception as error:
            attempt = event['attempts']
            delay = RETRY_DELAYS[min(attempt - 1, len(RETRY_DELAYS) - 1)]
            self.finish(event, 'failed' if attempt > len(RETRY_DELAYS) else 'pending',
                        type(error).__name__, delay)
            logger.warning('Detection notification delivery failed for task %s (%s)',
                           event['task_id'], type(error).__name__)
        else:
            self.finish(event, 'sent')
        return True


def delivery_enabled():
    return os.environ.get('AIDEFENDER_DETECTION_MAIL_ENABLED', 'false').lower() == 'true'
