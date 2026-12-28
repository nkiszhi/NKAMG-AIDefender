"""Email registration with persistent limits and atomic account/key provisioning."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets

from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from email_validator import validate_email, EmailNotValidError
from fastapi import HTTPException
import pymysql

from .platform_database import PlatformDatabaseSettings
from .platform_mail import MailSettings, default_mail_config_path, send_mail


def load_registration_secrets():
    path = Path(os.environ.get("AIDEFENDER_AUTH_SECRETS", default_mail_config_path().with_name("registration-secrets.json")))
    values = json.loads(path.read_text(encoding="utf-8"))
    keys = {name: bytes.fromhex(values[name]) for name in ("code_hmac", "key_encryption")}
    if any(len(value) != 32 for value in keys.values()):
        raise ValueError("Registration secrets must contain 256-bit keys")
    return keys


def normalize_email(email):
    try:
        normalized = validate_email(email.strip(), check_deliverability=False, allow_smtputf8=False).normalized.lower()
    except EmailNotValidError:
        raise HTTPException(422, "请输入有效邮箱地址") from None
    if len(normalized) > 254:
        raise HTTPException(422, "邮箱地址过长")
    return normalized


class RegistrationService:
    def __init__(self, database, secret_keys, deliver=None):
        self.database = database
        self.secrets = secret_keys
        self.deliver = deliver or self.deliver_code

    @staticmethod
    def from_configuration():
        return RegistrationService(PlatformDatabaseSettings.from_environment(), load_registration_secrets())

    @staticmethod
    def deliver_code(email, code):
        send_mail(MailSettings.from_file(), email, "AIDefender 注册验证码", f"你的注册验证码为 {code}，10分钟内有效。如非本人操作，请忽略。")

    def digest(self, *parts):
        return hmac.digest(self.secrets["code_hmac"], json.dumps(parts, ensure_ascii=False).encode(), "sha256")

    def enforce_rate(self, scope, identity, maximum, cooldown=0):
        bucket = self.digest("rate", scope, identity)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("INSERT IGNORE INTO registration_rate_limits VALUES (%s,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6),0)", (bucket,))
                cursor.execute("SELECT request_count, TIMESTAMPDIFF(SECOND,window_started_at,UTC_TIMESTAMP(6)) AS age, "
                               "TIMESTAMPDIFF(SECOND,last_requested_at,UTC_TIMESTAMP(6)) AS elapsed "
                               "FROM registration_rate_limits WHERE bucket=%s FOR UPDATE", (bucket,))
                row = cursor.fetchone()
                if row["age"] < 3600 and (row["request_count"] >= maximum or (row["request_count"] and row["elapsed"] < cooldown)):
                    raise HTTPException(429, "请求过于频繁，请稍后再试", headers={"Retry-After": str(max(cooldown, 60))})
                cursor.execute("UPDATE registration_rate_limits SET request_count=IF(%s>=3600,1,request_count+1), "
                               "window_started_at=IF(%s>=3600,UTC_TIMESTAMP(6),window_started_at), "
                               "last_requested_at=UTC_TIMESTAMP(6) WHERE bucket=%s", (row["age"], row["age"], bucket))
            connection.commit()

    def issue_code(self, email, ip):
        email = normalize_email(email)
        self.enforce_rate("send-ip", ip, 10)
        self.enforce_rate("send-email", email, 5, cooldown=60)
        challenge = secrets.token_hex(16)
        code = f"{secrets.randbelow(1000000):06d}"
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                # Persisted email limits serialize sending across API workers.
                cursor.execute("SELECT id FROM users WHERE email_normalized=%s", (email,))
                if cursor.fetchone():
                    raise HTTPException(409, "此邮箱已注册")
                cursor.execute("INSERT INTO email_registration_challenges "
                               "(email,challenge_id,code_digest,expires_at) VALUES (%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 10 MINUTE)) "
                               "ON DUPLICATE KEY UPDATE challenge_id=VALUES(challenge_id), code_digest=VALUES(code_digest), "
                               "expires_at=VALUES(expires_at), attempts=0, consumed=FALSE",
                               (email, challenge, self.digest("register", email, challenge, code)))
                try:
                    self.deliver(email, code)
                except Exception:
                    raise HTTPException(503, "验证码邮件发送失败，请稍后重试") from None
            connection.commit()
        return {"challenge_id": challenge, "expires_in": 600, "resend_after": 60}

    def register(self, email, display_name, password, challenge_id, code, ip):
        original = email.strip()
        email = normalize_email(email)
        display_name = display_name.strip()
        if not display_name or len(display_name) > 100:
            raise HTTPException(422, "显示名称须为1至100个字符")
        if not 12 <= len(password) <= 128:
            raise HTTPException(422, "密码须为12至128个字符")
        self.enforce_rate("register-ip", ip, 30)
        password_hash = PasswordHasher().hash(password)
        try:
            return self.create_account(original, email, display_name, password_hash, challenge_id, code)
        except pymysql.err.IntegrityError:
            raise HTTPException(409, "此邮箱已注册，请勿重复提交") from None

    def create_account(self, original, email, display_name, password_hash, challenge_id, code):
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT *, expires_at>UTC_TIMESTAMP(6) AS valid FROM email_registration_challenges WHERE email=%s FOR UPDATE", (email,))
                challenge = cursor.fetchone()
                if (not challenge or challenge["challenge_id"] != challenge_id or challenge["consumed"]
                        or not challenge["valid"] or challenge["attempts"] >= 5):
                    raise HTTPException(400, "验证码无效或已过期，请重新获取")
                if not hmac.compare_digest(challenge["code_digest"], self.digest("register", email, challenge_id, code)):
                    cursor.execute("UPDATE email_registration_challenges SET attempts=attempts+1 WHERE email=%s", (email,))
                    connection.commit()
                    raise HTTPException(400, "验证码错误，请核对邮件")
                # A singleton lock determines the first successful registration.
                cursor.execute("SELECT first_admin_user_id FROM platform_bootstrap WHERE id=1 FOR UPDATE")
                role = "user" if cursor.fetchone()["first_admin_user_id"] else "admin"
                cursor.execute("INSERT INTO users (email_original,email_normalized,display_name,password_hash,email_verified_at) "
                               "VALUES (%s,%s,%s,%s,UTC_TIMESTAMP(6))", (original, email, display_name, password_hash))
                user_id = cursor.lastrowid
                cursor.execute("INSERT INTO user_roles SELECT %s,id FROM roles WHERE code=%s", (user_id, role))
                key = "aid_" + secrets.token_urlsafe(32)
                nonce = secrets.token_bytes(12)
                cipher = AESGCM(self.secrets["key_encryption"])
                # Placeholder ciphertext is never committed. The final AAD includes both IDs.
                cursor.execute("INSERT INTO api_keys (user_id,key_prefix,key_digest,key_ciphertext,nonce,encryption_key_version) "
                               "VALUES (%s,%s,%s,%s,%s,'v1')",
                               (user_id, key[:12], hashlib.sha256(key.encode()).digest(), b"pending" * 4, nonce))
                key_id = cursor.lastrowid
                aad = f"aidefender:api-key:{user_id}:{key_id}:v1".encode()
                ciphertext = cipher.encrypt(nonce, key.encode(), aad)
                cursor.execute("UPDATE api_keys SET key_ciphertext=%s WHERE id=%s", (ciphertext, key_id))
                if role == "admin":
                    cursor.execute("UPDATE platform_bootstrap SET first_admin_user_id=%s,claimed_at=UTC_TIMESTAMP(6) WHERE id=1", (user_id,))
                cursor.execute("UPDATE email_registration_challenges SET consumed=TRUE WHERE email=%s", (email,))
                cursor.execute("INSERT INTO audit_events (actor_user_id,action,target_type,target_id,request_id,sanitized_details) "
                               "VALUES (%s,'account.register','user',%s,%s,%s)",
                               (user_id, str(user_id), secrets.token_hex(16), json.dumps({"role": role})))
                cursor.execute("INSERT INTO platform_messages (audience,body,created_by) VALUES ('admin',%s,%s)",
                               (f"新用户注册：{display_name}（{original}）", user_id))
            connection.commit()
        return {"user_id": user_id, "display_name": display_name, "role": role, "key_created": True}
