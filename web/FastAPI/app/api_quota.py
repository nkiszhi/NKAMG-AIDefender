"""Account quotas charged in the same SQLite transaction as queue admission."""

import math
import time
from datetime import datetime, timedelta, timezone


class QuotaExceeded(Exception):
    def __init__(self, message, retry_after):
        super().__init__(message)
        self.retry_after = max(1, math.ceil(retry_after))


def initialize(connection):
    connection.execute('''CREATE TABLE IF NOT EXISTS api_usage (
        task_id TEXT PRIMARY KEY, owner_user_id INTEGER NOT NULL,
        accepted_at REAL NOT NULL)''')
    connection.execute('CREATE INDEX IF NOT EXISTS api_usage_owner ON api_usage(owner_user_id,accepted_at)')
    connection.execute('''CREATE TABLE IF NOT EXISTS api_poll_usage (
        owner_user_id INTEGER NOT NULL, requested_at REAL NOT NULL)''')
    connection.execute('CREATE INDEX IF NOT EXISTS api_poll_owner ON api_poll_usage(owner_user_id,requested_at)')
    connection.execute('''CREATE TABLE IF NOT EXISTS api_resource_poll_usage (
        owner_user_id INTEGER NOT NULL, scope TEXT NOT NULL, requested_at REAL NOT NULL)''')
    connection.execute('CREATE INDEX IF NOT EXISTS api_resource_poll_owner '
                       'ON api_resource_poll_usage(owner_user_id,scope,requested_at)')


def charge(connection, owner, task_id, policy, now=None):
    now = time.time() if now is None else now
    local = datetime.fromtimestamp(now, timezone(timedelta(hours=8)))
    day_start = local.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    next_day = day_start + 86400
    counts = connection.execute('''SELECT COUNT(*) AS lifetime,
        COALESCE(SUM(accepted_at>=?),0) AS daily,
        COALESCE(SUM(accepted_at>?),0) AS minute,
        MIN(CASE WHEN accepted_at>? THEN accepted_at END) AS first_recent
        FROM api_usage WHERE owner_user_id=?''', (day_start, now - 60, now - 60, owner)).fetchone()
    for period, retry in [('minute', (counts['first_recent'] or now) + 60 - now),
                          ('daily', next_day - now), ('lifetime', 86400)]:
        limit = policy.get(f'{period}_limit')
        if limit is not None and counts[period] >= limit:
            label = {'minute': '每分钟', 'daily': '每日', 'lifetime': '累计'}[period]
            raise QuotaExceeded(f'已达到{label}样本提交额度', retry)
    connection.execute('INSERT INTO api_usage VALUES(?,?,?)', (task_id, owner, now))


def poll(connection, owner, policy=None, now=None):
    now = time.time() if now is None else now
    connection.execute('DELETE FROM api_poll_usage WHERE requested_at<=?', (now - 60,))
    row = connection.execute('SELECT COUNT(*) AS count,MIN(requested_at) AS first '
                             'FROM api_poll_usage WHERE owner_user_id=?', (owner,)).fetchone()
    limit = (policy or {}).get('minute_limit', 60)
    if limit is not None and row['count'] >= limit:
        raise QuotaExceeded('查询过于频繁', (row['first'] or now) + 60 - now)
    connection.execute('INSERT INTO api_poll_usage VALUES(?,?)', (owner, now))


def poll_resource(connection, owner, scope, policy=None, now=None):
    now = time.time() if now is None else now
    connection.execute('DELETE FROM api_resource_poll_usage WHERE requested_at<=?', (now - 60,))
    row = connection.execute('''SELECT COUNT(*) AS count,MIN(requested_at) AS first
        FROM api_resource_poll_usage WHERE owner_user_id=? AND scope=?''', (owner, scope)).fetchone()
    limit = (policy or {}).get('minute_limit', 60)
    if limit is not None and row['count'] >= limit:
        raise QuotaExceeded('查询过于频繁', (row['first'] or now) + 60 - now)
    connection.execute('INSERT INTO api_resource_poll_usage VALUES(?,?,?)', (owner, scope, now))


def usage(connection, owner, policy, now=None):
    now = time.time() if now is None else now
    local = datetime.fromtimestamp(now, timezone(timedelta(hours=8)))
    day_start = local.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    rows = connection.execute('''SELECT COUNT(*) AS lifetime,
        COALESCE(SUM(accepted_at>=?),0) AS daily,
        COALESCE(SUM(accepted_at>?),0) AS minute
        FROM api_usage WHERE owner_user_id=?''', (day_start, now - 60, owner)).fetchone()
    periods = {}
    for period in ('minute', 'daily', 'lifetime'):
        used = rows[period]
        limit = policy.get(period + '_limit')
        periods[period] = {'used': used, 'limit': limit,
                           'remaining': max(0, limit - used) if limit is not None else None}
    days = 30
    history_start = day_start - (days - 1) * 86400
    history_rows = connection.execute('''SELECT CAST((accepted_at - ?) / 86400 AS INTEGER) AS day,
        COUNT(*) AS used FROM api_usage WHERE owner_user_id=? AND accepted_at>=? AND accepted_at<=?
        GROUP BY day''', (history_start, owner, history_start, now)).fetchall()
    history_counts = {row['day']: row['used'] for row in history_rows}
    first_date = local.date() - timedelta(days=days - 1)
    history = [
        {'date': (first_date + timedelta(days=day)).isoformat(), 'used': history_counts.get(day, 0)}
        for day in range(days)
    ]
    return {'periods': periods, 'history': history, 'enabled': bool(policy['enabled']),
            'timezone': 'Asia/Shanghai', 'reset_at': datetime.fromtimestamp(
                day_start + 86400, timezone(timedelta(hours=8))).isoformat(),
            'scope': 'v2_key_samples'}
