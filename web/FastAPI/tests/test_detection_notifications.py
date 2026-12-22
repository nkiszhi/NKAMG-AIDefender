import json
import smtplib
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from app.detection_notifications import NotificationDelivery, delivery_enabled, notification_body, verified_recipient
from app.detection_queue import DetectionTaskStore
from app.platform_mail import MailSettings, send_mail


class DetectionNotificationTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / 'tasks.sqlite3'
        self.store = DetectionTaskStore(self.path, 60)
        self.info = {'filename': 'sample.exe', 'sha256': 'a' * 64, 'file_size': 4}
        self.result = {**self.info, 'detection_mode': 'models',
                       'exe_result': {'集成结果': {'result': 'Malicious'}}}
        self.now = 1000
        self.recipient = Mock(return_value='owner@example.com')
        self.smtp = Mock()
        self.delivery = NotificationDelivery(self.store, self.recipient, self.smtp,
                                             settings_loader=lambda: object(), clock=lambda: self.now)

    def create(self, task_id='task', source='account'):
        self.store.create(task_id, 'sample.exe', Path(self.folder.name) / 'sample', 100,
                          sha256='a' * 64, request_source=source,
                          owner_user_id=17 if source == 'account' else None)

    def events(self):
        with self.store._connect() as connection:
            return [dict(row) for row in connection.execute('SELECT * FROM detection_notifications ORDER BY task_id')]

    def test_completion_is_deduplicated_and_survives_reopen_and_cleanup(self):
        self.create()
        self.assertEqual(self.events(), [])
        self.store.complete('task', self.result)
        self.store.complete('task', self.result)
        self.store.cleanup()
        reopened = DetectionTaskStore(self.path, 60)
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(reopened.get_for_owner('task', 17)['status'], 'completed')
        self.assertTrue(self.delivery.deliver_one())
        self.assertFalse(self.delivery.deliver_one())
        self.assertEqual(self.events()[0]['status'], 'sent')
        self.recipient.assert_called_once_with(17, is_batch=False)
        args = self.smtp.call_args.args
        self.assertEqual(args[1], 'owner@example.com')
        self.assertIn('检出风险', args[3])
        self.assertIn('a' * 64, args[3])
        self.assertIn('任务中心', args[3])
        self.assertNotIn(str(Path(self.folder.name)), args[3])

    def test_each_account_terminal_path_enqueues_and_public_sources_do_not(self):
        for source in ('web', 'api'):
            self.create(source, source)
            self.store.complete(source, self.result)
            self.store.record_rejection(source + '-rejection', self.info, source, 'blocked', 'BLOCKED')
        self.store.record_account_result('hit', 17, self.info, self.result)
        self.store.record_account_result('hit', 17, self.info, self.result)
        self.store.record_account_result('direct-error', 17, self.info, error='failed', error_code='BLOCKED')
        self.create('failure')
        self.store.set_status('failure', 'failed', 'failed', 'DETECTION_FAILED', False)
        self.create('cancelled')
        self.store.set_status('cancelled', 'cancelled')
        self.create('timeout')
        self.store.expire_waiting(-1)
        self.create('interrupted')
        self.store.claim_next()
        self.store.recover()
        self.store.recover()
        self.assertEqual({row['task_id'] for row in self.events()},
                         {'hit', 'direct-error', 'failure', 'cancelled', 'timeout', 'interrupted'})
        for row in self.events():
            self.assertEqual(row['owner_user_id'], 17)
        self.assertEqual(json.loads(self.events()[-1]['payload_json'])['error_code'], 'QUEUE_TIMEOUT')

    def test_enqueue_failure_rolls_back_result_and_metrics(self):
        self.create()
        with patch('app.detection_notifications.enqueue', side_effect=RuntimeError('test')):
            with self.assertRaises(RuntimeError):
                self.store.complete('task', self.result)
        self.assertEqual(self.store.get('task')['status'], 'queued')
        self.assertEqual(self.events(), [])
        with self.store._connect() as connection:
            status = connection.execute("SELECT status FROM detection_metrics WHERE task_id='task'").fetchone()[0]
        self.assertEqual(status, 'pending')

    def test_smtp_retry_is_delayed_and_message_id_stays_stable(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        self.smtp.side_effect = [smtplib.SMTPServerDisconnected('sensitive message'), None]
        self.delivery.deliver_one()
        first_id = self.smtp.call_args.kwargs['message_id']
        event = self.events()[0]
        self.assertEqual(event['status'], 'pending')
        self.assertEqual(event['last_error'], 'SMTPServerDisconnected')
        self.assertEqual(event['next_attempt_at'], 1060)
        self.assertFalse(self.delivery.deliver_one())
        self.now += 60
        self.delivery.deliver_one()
        self.assertEqual(self.smtp.call_args.kwargs['message_id'], first_id)
        self.assertEqual(self.events()[0]['status'], 'sent')

    def test_retry_exhaustion_preserves_task_result(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        self.smtp.side_effect = OSError('test')
        for _ in range(5):
            self.delivery.deliver_one()
            self.now = self.events()[0]['next_attempt_at']
        self.assertEqual(self.events()[0]['status'], 'failed')
        self.assertEqual(self.events()[0]['attempts'], 5)
        self.assertFalse(self.delivery.deliver_one())
        self.assertEqual(self.store.get('task')['status'], 'completed')

    def test_missing_or_disabled_or_unverified_recipient_is_skipped(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        self.recipient.return_value = None
        self.delivery.deliver_one()
        self.smtp.assert_not_called()
        self.assertEqual(self.events()[0]['status'], 'skipped')

    def test_recipient_database_error_is_retried_without_delivery(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        self.recipient.side_effect = OSError('credentials must not leak')
        self.delivery.deliver_one()
        self.smtp.assert_not_called()
        self.assertEqual(self.events()[0]['status'], 'pending')
        self.assertEqual(self.events()[0]['last_error'], 'OSError')

    def test_expired_delivery_lease_recovers_and_stale_worker_cannot_ack(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        first = self.delivery.claim()
        self.assertIsNone(self.delivery.claim())
        self.now += 601
        self.delivery.store = DetectionTaskStore(self.path, 60)
        second = self.delivery.claim()
        self.assertNotEqual(first['lease_token'], second['lease_token'])
        self.delivery.finish(first, 'sent')
        self.assertEqual(self.events()[0]['status'], 'sending')
        self.delivery.finish(second, 'sent')
        self.assertEqual(self.events()[0]['status'], 'sent')

    def test_independent_connections_cannot_claim_the_same_event(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        other = NotificationDelivery(DetectionTaskStore(self.path, 60), clock=lambda: self.now)
        with ThreadPoolExecutor(max_workers=2) as executor:
            claimed = list(executor.map(lambda delivery: delivery.claim(), [self.delivery, other]))
        self.assertEqual(sum(event is not None for event in claimed), 1)

    def test_mail_covers_unknown_partial_unsupported_benign_and_failed_results(self):
        payload = {**self.info, 'status': 'completed', 'task_id': 'task', 'updated_at': '2026-12-10'}
        self.assertIn('进一步核验', notification_body(payload)[1])
        self.assertIn('未检出恶意', notification_body({**payload, 'verdict': 'benign'})[1])
        self.assertIn('部分模型', notification_body({**payload, 'partial_models': 1})[1])
        self.assertIn('不支持此文件类型', notification_body({**payload, 'mode': 'rejected'})[1])
        failed = notification_body({**payload, 'status': 'failed', 'verdict': 'malicious'})[1]
        self.assertIn('检测未完成', failed)
        self.assertNotIn('检出风险', failed)
        malicious = notification_body({**payload, 'verdict': 'malicious'})[1]
        self.assertIn('隔离保留样本', malicious)

    def test_recipient_lookup_uses_server_account_and_verification(self):
        with patch('app.detection_notifications.PlatformDatabaseSettings') as settings:
            cursor = settings.from_environment.return_value.connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchone.return_value = {'email': 'owner@example.com'}
            self.assertEqual(verified_recipient(17), 'owner@example.com')
            sql, args = cursor.execute.call_args.args
            self.assertEqual(args, (17,))
            self.assertIn("u.status='active'", sql)
            self.assertIn('email_verified_at IS NOT NULL', sql)
            self.assertIn('u.email_normalized AS email', sql)
            self.assertIn('LEFT JOIN user_detection_email_preferences', sql)
            self.assertIn('COALESCE(p.single_email_enabled,0)=1', sql)
            verified_recipient(17, is_batch=True)
            self.assertIn('COALESCE(p.batch_email_enabled,1)=1', cursor.execute.call_args.args[0])
            cursor.fetchone.return_value = None
            self.assertIsNone(verified_recipient(17))

    def test_smtp_preserves_message_id_and_uses_tls(self):
        settings = MailSettings('smtp.example.com', 465, 'sender', 'sender@example.com', 'test-secret')
        with patch('app.platform_mail.smtplib.SMTP_SSL') as smtp:
            smtp.return_value.__enter__.return_value.send_message.return_value = {}
            contents = '文件名,模型评分\r\nsample.exe,0.5\r\n'.encode('utf-8-sig')
            send_mail(settings, 'owner@example.com', 'subject', 'body', message_id='<stable@example.com>',
                      csv_attachment=('batch.csv', contents))
            message = smtp.return_value.__enter__.return_value.send_message.call_args.args[0]
            self.assertEqual(message['Message-ID'], '<stable@example.com>')
            self.assertEqual(message['To'], 'owner@example.com')
            attachment, = message.iter_attachments()
            self.assertEqual(attachment.get_content_type(), 'text/csv')
            self.assertEqual(attachment.get_filename(), 'batch.csv')
            self.assertEqual(attachment.get_payload(decode=True), contents)
            self.assertIn('context', smtp.call_args.kwargs)

    def test_reopening_store_does_not_backfill_historical_notifications(self):
        self.create()
        with self.store._connect() as connection:
            connection.execute("UPDATE detection_tasks SET status='completed' WHERE task_id='task'")
        DetectionTaskStore(self.path, 60)
        self.assertEqual(self.events(), [])

    def test_repeated_or_late_terminal_outcomes_preserve_the_notified_result(self):
        self.create()
        self.store.complete('task', self.result)
        self.store.set_status('task', 'failed', 'late error')
        self.store.complete('task', {**self.result, 'filename': 'late.exe'})
        saved = self.store.get('task')
        self.assertEqual(saved['status'], 'completed')
        self.assertEqual(json.loads(saved['result_json']), self.result)
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(json.loads(self.events()[0]['payload_json'])['status'], 'completed')

    def test_delivery_requires_explicit_global_enablement(self):
        with patch.dict('os.environ', {}, clear=True):
            self.assertFalse(delivery_enabled())
        with patch.dict('os.environ', {'AIDEFENDER_DETECTION_MAIL_ENABLED': 'true'}):
            self.assertTrue(delivery_enabled())

    def test_task_center_exposes_only_owned_notification_status(self):
        self.store.record_account_result('task', 17, self.info, self.result)
        self.assertEqual(self.store.list_for_owner(18, 50)['tasks'], [])
        tasks = self.store.list_for_owner(17, 50)['tasks']
        self.assertEqual(tasks[0]['notification_status'], 'pending')
        self.assertNotIn('owner_user_id', tasks[0])
        self.assertNotIn('payload_json', tasks[0])
        self.assertNotIn('last_error', tasks[0])
        self.delivery.deliver_one()
        self.assertEqual(self.store.list_for_owner(17, 50)['tasks'][0]['notification_status'], 'sent')


if __name__ == '__main__':
    unittest.main()
