"""Database-backed password login and revocable browser sessions."""

import hashlib
import hmac
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

from .platform_registration import normalize_email


COOKIE_NAME = "aidefender_session"
PASSWORD_HASHER = PasswordHasher()
DUMMY_HASH = PASSWORD_HASHER.hash(secrets.token_urlsafe(32))


class SessionService:
    def __init__(self, registration):
        self.registration = registration
        self.database = registration.database
        self.lifetime = int(os.environ.get("AIDEFENDER_SESSION_SECONDS", "43200"))
        if not 300 <= self.lifetime <= 2592000:
            raise ValueError("Invalid session lifetime")

    def csrf_token(self, token):
        return self.registration.digest("session-csrf", token).hex()

    def login(self, email, password, ip, previous_token=None):
        email = normalize_email(email)
        self.registration.enforce_rate("login-ip", ip, 60)
        self.registration.enforce_rate("login-email", email, 20)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT id,password_hash FROM users WHERE email_normalized=%s", (email,))
            account = cursor.fetchone()
        try:
            verified = PASSWORD_HASHER.verify(account["password_hash"] if account else DUMMY_HASH, password)
        except (VerificationError, ValueError):
            verified = False
        if not account or not verified:
            raise HTTPException(401, "邮箱或密码错误，或账号不可用")
        token = secrets.token_urlsafe(32)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT id,status,auth_version,password_hash FROM users WHERE id=%s FOR UPDATE", (account["id"],))
            current = cursor.fetchone()
            if not current or current["status"] != "active" or current["password_hash"] != account["password_hash"]:
                raise HTTPException(401, "邮箱或密码错误，或账号不可用")
            cursor.execute("INSERT INTO auth_sessions (token_digest,user_id,auth_version,expires_at) "
                           "VALUES (%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL %s SECOND))",
                           (hashlib.sha256(token.encode()).digest(), current["id"], current["auth_version"], self.lifetime))
            if previous_token:
                cursor.execute("UPDATE auth_sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE token_digest=%s AND revoked_at IS NULL",
                               (hashlib.sha256(previous_token.encode()).digest(),))
            cursor.execute("INSERT INTO audit_events (actor_user_id,action,target_type,target_id,request_id,sanitized_details) "
                           "VALUES (%s,'auth.login','user',%s,%s,'{}')",
                           (current["id"], str(current["id"]), secrets.token_hex(16)))
            connection.commit()
        return token, self.identity(token)

    def identity(self, token):
        if not token or len(token) > 128:
            raise HTTPException(401, "请登录账号")
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT u.id,u.email_normalized AS email,u.display_name,u.created_at,"
                           "u.email_verified_at,r.code AS role,ur.role_id "
                           "FROM auth_sessions s JOIN users u ON u.id=s.user_id "
                           "JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
                           "WHERE s.token_digest=%s AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP(6) "
                           "AND u.status='active' AND s.auth_version=u.auth_version",
                           (hashlib.sha256(token.encode()).digest(),))
            user = cursor.fetchone()
            if not user:
                raise HTTPException(401, "登录已失效，请重新登录")
            cursor.execute("SELECT capability FROM role_permissions WHERE role_id=%s", (user.pop("role_id"),))
            capabilities = {row["capability"] for row in cursor.fetchall()}
            cursor.execute("SELECT capability,effect FROM user_permission_overrides WHERE user_id=%s", (user["id"],))
            for override in cursor.fetchall():
                if override["effect"] == "allow":
                    capabilities.add(override["capability"])
                else:
                    capabilities.discard(override["capability"])
        user["capabilities"] = sorted(capabilities)
        return {"user": user, "csrf_token": self.csrf_token(token)}

    def require_csrf(self, token, csrf):
        identity = self.identity(token)
        if not csrf or not hmac.compare_digest(self.csrf_token(token), csrf):
            raise HTTPException(403, "安全校验失败，请刷新后重试")
        return identity

    def require_capability(self, token, capability):
        identity = self.identity(token)
        if capability not in identity["user"]["capabilities"]:
            raise HTTPException(403, "当前账号没有此项访问权限")
        return identity

    def key_metadata(self, token):
        identity = self.identity(token)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT key_prefix,status,created_at,last_used_at FROM api_keys WHERE user_id=%s",
                           (identity["user"]["id"],))
            key = cursor.fetchone()
        if not key:
            raise HTTPException(404, "专属 Key 记录暂不可用，请联系管理员")
        return {"key": key, "user": identity["user"]}

    def reveal_key(self, token, csrf):
        self.require_csrf(token, csrf)
        with self.database.connect() as connection, connection.cursor() as cursor:
            # Lock account/session/key together, so revocation and disable serialize
            # with disclosure. The owner always comes from the live session.
            cursor.execute("SELECT k.* FROM auth_sessions s JOIN users u ON u.id=s.user_id "
                           "JOIN api_keys k ON k.user_id=u.id WHERE s.token_digest=%s "
                           "AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP(6) "
                           "AND u.status='active' AND s.auth_version=u.auth_version FOR UPDATE",
                           (hashlib.sha256(token.encode()).digest(),))
            key = cursor.fetchone()
            if not key:
                raise HTTPException(401, "登录或 Key 状态已变化，请重新登录")
            if key["status"] != "active":
                raise HTTPException(403, "专属 Key 已停用，请联系管理员")
            if key["encryption_key_version"] != "v1":
                raise RuntimeError("Unsupported key encryption version")
            aad = f'aidefender:api-key:{key["user_id"]}:{key["id"]}:v1'.encode()
            plaintext = AESGCM(self.registration.secrets["key_encryption"]).decrypt(
                key["nonce"], key["key_ciphertext"], aad)
            if not hmac.compare_digest(hashlib.sha256(plaintext).digest(), key["key_digest"]):
                raise RuntimeError("Key integrity check failed")
            cursor.execute("INSERT INTO audit_events (actor_user_id,action,target_type,target_id,request_id,sanitized_details) "
                           "VALUES (%s,'api_key.reveal','api_key',%s,%s,'{}')",
                           (key["user_id"], str(key["id"]), secrets.token_hex(16)))
            connection.commit()
        return {"key": plaintext.decode("ascii")}

    def logout(self, token, csrf):
        self.require_csrf(token, csrf)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE auth_sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE token_digest=%s AND revoked_at IS NULL",
                           (hashlib.sha256(token.encode()).digest(),))
            connection.commit()

    def change_password(self, token, csrf, current_password, new_password):
        user_id = self.require_csrf(token, csrf)["user"]["id"]
        self.registration.enforce_rate("password-change", str(user_id), 10)
        if current_password == new_password:
            raise HTTPException(422, "新密码需要与当前密码不同")
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT password_hash FROM users WHERE id=%s", (user_id,))
            account = cursor.fetchone()
        try:
            verified = PASSWORD_HASHER.verify(account["password_hash"] if account else DUMMY_HASH, current_password)
        except (VerificationError, ValueError):
            verified = False
        if not account or not verified:
            raise HTTPException(400, "当前密码不正确")
        password_hash = PASSWORD_HASHER.hash(new_password)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT password_hash,auth_version,status FROM users WHERE id=%s FOR UPDATE", (user_id,))
            current = cursor.fetchone()
            if not current or current["status"] != "active" or current["password_hash"] != account["password_hash"]:
                raise HTTPException(401, "账号状态已变化，请重新登录")
            cursor.execute("SELECT 1 FROM auth_sessions WHERE token_digest=%s AND user_id=%s "
                           "AND auth_version=%s AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE",
                           (hashlib.sha256(token.encode()).digest(), user_id, current["auth_version"]))
            if not cursor.fetchone():
                raise HTTPException(401, "登录已失效，请重新登录")
            cursor.execute("UPDATE users SET password_hash=%s,auth_version=auth_version+1 WHERE id=%s",
                           (password_hash, user_id))
            cursor.execute("INSERT INTO audit_events (actor_user_id,action,target_type,target_id,request_id,sanitized_details) "
                           "VALUES (%s,'auth.password_change','user',%s,%s,'{}')",
                           (user_id, str(user_id), secrets.token_hex(16)))
            connection.commit()
