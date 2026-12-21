"""Live API-key identity and effective account policies."""

import hashlib
import re

from fastapi import HTTPException


class ApiKeyService:
    def __init__(self, database):
        self.database = database

    def authenticate(self, authorization, capability=None):
        match = re.fullmatch(r'Bearer (aid_[A-Za-z0-9_-]{43})', authorization or '')
        if not match:
            raise HTTPException(401, '请提供有效的 API Key')
        digest = hashlib.sha256(match[1].encode('ascii')).digest()
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT k.id AS key_id,u.id AS user_id,r.id AS role_id,r.code AS role "
                "FROM api_keys k JOIN users u ON u.id=k.user_id "
                "JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
                "WHERE k.key_digest=%s AND k.status='active' AND u.status='active'", (digest,))
            identity = cursor.fetchone()
            if not identity:
                raise HTTPException(401, 'API Key 无效或账号已停用')
            cursor.execute('SELECT capability FROM role_permissions WHERE role_id=%s', (identity['role_id'],))
            capabilities = {row['capability'] for row in cursor.fetchall()}
            cursor.execute('SELECT capability,effect FROM user_permission_overrides WHERE user_id=%s',
                           (identity['user_id'],))
            for row in cursor.fetchall():
                if row['effect'] == 'allow':
                    capabilities.add(row['capability'])
                else:
                    capabilities.discard(row['capability'])
            if capability is not None and capability not in capabilities:
                raise HTTPException(403, '当前账号没有此项 API 权限')
            policy = self.read_policy(cursor, identity, capability or 'detection.file')
            if capability is not None and not policy['enabled']:
                raise HTTPException(403, '当前账号的 API 功能已停用')
            identity['policy'] = policy
            identity['capabilities'] = sorted(capabilities)
            if capability == 'download.sample' and identity['role'] not in ('advanced', 'admin'):
                raise HTTPException(403, 'APT 样本 API 仅对高级用户开放')
            cursor.execute('UPDATE api_keys SET last_used_at=UTC_TIMESTAMP(6) WHERE id=%s', (identity['key_id'],))
            connection.commit()
        return identity

    @staticmethod
    def read_policy(cursor, identity, capability='detection.file'):
        cursor.execute('SELECT minute_limit,daily_limit,lifetime_limit,enabled FROM api_role_policies '
                       'WHERE role_id=%s AND capability=%s', (identity['role_id'], capability))
        policy = cursor.fetchone()
        if policy is None:
            ordinary = identity['role'] == 'user'
            policy = {'minute_limit': 4 if ordinary else 20,
                      'daily_limit': 500 if ordinary else 5000,
                      'lifetime_limit': None, 'enabled': True}
        cursor.execute('SELECT minute_limit,daily_limit,lifetime_limit,enabled '
                       'FROM api_user_policy_overrides WHERE user_id=%s AND capability=%s',
                       (identity['user_id'], capability))
        for name, value in (cursor.fetchone() or {}).items():
            if value is not None:
                policy[name] = value
        if identity['role'] == 'admin':
            policy.update(minute_limit=None, daily_limit=None, lifetime_limit=None)
        return policy

    def account_policy(self, user_id):
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT r.id AS role_id,r.code AS role FROM user_roles ur "
                           "JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=%s", (user_id,))
            role = cursor.fetchone()
            if not role:
                raise HTTPException(401, '账号角色暂不可用')
            return self.read_policy(cursor, {'user_id': user_id, **role})

    def policy_for(self, user_id, capability):
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT r.id AS role_id,r.code AS role FROM user_roles ur "
                           "JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=%s", (user_id,))
            role = cursor.fetchone()
            if not role:
                raise HTTPException(401, '账号角色暂不可用')
            return self.read_policy(cursor, {'user_id': user_id, **role}, capability)
