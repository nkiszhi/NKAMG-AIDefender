"""Administrator account settings with transactional audit and stale-edit checks."""

import hashlib
import json
import secrets
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator


class KeyPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    minute_limit: StrictInt | None = Field(default=None, ge=0, le=9007199254740991)
    daily_limit: StrictInt | None = Field(default=None, ge=0, le=9007199254740991)
    lifetime_limit: StrictInt | None = Field(default=None, ge=0, le=9007199254740991)
    enabled: StrictBool | None = None


class AccountSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    role: Literal["user", "advanced"]
    status: Literal["active", "disabled"]
    key_status: Literal["active", "disabled"]
    permission_overrides: dict[str, Literal["allow", "deny"]] = Field(max_length=15)
    api_policies: dict[str, KeyPolicy] = Field(max_length=15)
    reason: str = Field(min_length=1, max_length=500)
    confirmed: StrictBool

    @field_validator("confirmed")
    @classmethod
    def explicit_confirmation(cls, value):
        if not value:
            raise ValueError("请确认本次调整")
        return value

    @field_validator("reason")
    @classmethod
    def meaningful_reason(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("请填写调整理由")
        return value


class AdminService:
    def __init__(self, sessions):
        self.sessions = sessions
        self.database = sessions.database

    def authorize(self, token, csrf=None):
        identity = (self.sessions.require_csrf(token, csrf) if csrf is not None
                    else self.sessions.identity(token))
        user = identity["user"]
        if user["role"] != "admin" or "admin.users" not in user["capabilities"]:
            raise HTTPException(403, "当前账号没有用户管理权限")
        return user

    def list_accounts(self, token, page, page_size, search):
        self.authorize(token)
        # Escape LIKE metacharacters so the search is literal user input.
        pattern = "%" + search.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        where = " WHERE u.email_normalized LIKE %s ESCAPE '!' OR u.display_name LIKE %s ESCAPE '!'"
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM users u" + where, (pattern, pattern))
            total = cursor.fetchone()["total"]
            cursor.execute("SELECT u.id,u.email_normalized AS email,u.display_name,u.status,u.created_at,"
                           "r.code AS role,k.key_prefix,k.status AS key_status FROM users u "
                           "JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
                           "LEFT JOIN api_keys k ON k.user_id=u.id" + where +
                           " ORDER BY u.id LIMIT %s OFFSET %s",
                           (pattern, pattern, page_size, (page - 1) * page_size))
            items = cursor.fetchall()
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    def overview(self, token):
        self.authorize(token)
        with self.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) AS total, "
                "COUNT(CASE WHEN r.code='admin' THEN 1 END) AS admin, "
                "COUNT(CASE WHEN r.code='advanced' THEN 1 END) AS advanced, "
                "COUNT(CASE WHEN r.code='user' THEN 1 END) AS user, "
                "COUNT(CASE WHEN u.status='disabled' THEN 1 END) AS disabled "
                "FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id "
                "LEFT JOIN roles r ON r.id=ur.role_id"
            )
            return {"accounts": cursor.fetchone()}

    def read_account(self, cursor, user_id):
        cursor.execute("SELECT u.id,u.email_normalized AS email,u.display_name,u.status,"
                       "r.code AS role,ur.role_id,k.key_prefix,k.status AS key_status "
                       "FROM users u JOIN user_roles ur ON ur.user_id=u.id "
                       "JOIN roles r ON r.id=ur.role_id LEFT JOIN api_keys k ON k.user_id=u.id WHERE u.id=%s",
                       (user_id,))
        account = cursor.fetchone()
        if not account:
            raise HTTPException(404, "账号不存在")
        role_id = account.pop("role_id")
        cursor.execute("SELECT capability,effect FROM user_permission_overrides WHERE user_id=%s", (user_id,))
        overrides = {row["capability"]: row["effect"] for row in cursor.fetchall()}
        cursor.execute("SELECT capability,minute_limit,daily_limit,lifetime_limit,enabled "
                       "FROM api_user_policy_overrides WHERE user_id=%s", (user_id,))
        policies = {row.pop("capability"): row for row in cursor.fetchall()}
        cursor.execute("SELECT capability FROM role_permissions WHERE role_id=%s", (role_id,))
        role_permissions = {row["capability"] for row in cursor.fetchall()}
        capabilities = role_permissions | {name for name, effect in overrides.items() if effect == "allow"}
        capabilities -= {name for name, effect in overrides.items() if effect == "deny"}
        settings = {"role": account["role"], "status": account["status"], "key_status": account["key_status"],
                    "permission_overrides": overrides, "api_policies": policies}
        # Normalize MySQL BOOLEAN integers before comparing and hashing JSON.
        for policy in policies.values():
            if policy["enabled"] is not None:
                policy["enabled"] = bool(policy["enabled"])
        revision = hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()
        cursor.execute("SELECT code,name FROM permissions WHERE code NOT LIKE 'admin.%' ORDER BY code")
        available = cursor.fetchall()
        cursor.execute("SELECT capability,minute_limit,daily_limit,lifetime_limit,enabled "
                       "FROM api_role_policies WHERE role_id=%s", (role_id,))
        defaults = {row.pop("capability"): row for row in cursor.fetchall()}
        cursor.execute("SELECT id,code FROM roles WHERE code IN ('user','advanced')")
        role_rows = cursor.fetchall()
        role_defaults = {}
        for role in role_rows:
            cursor.execute("SELECT capability FROM role_permissions WHERE role_id=%s", (role["id"],))
            role_capabilities = {row["capability"] for row in cursor.fetchall()}
            cursor.execute("SELECT capability,minute_limit,daily_limit,lifetime_limit,enabled "
                           "FROM api_role_policies WHERE role_id=%s", (role["id"],))
            role_policies = {row.pop("capability"): row for row in cursor.fetchall()}
            for policy in role_policies.values():
                if policy["enabled"] is not None:
                    policy["enabled"] = bool(policy["enabled"])
            role_defaults[role["code"]] = {
                "capabilities": sorted(role_capabilities),
                "policies": role_policies,
            }
        effective = {}
        for permission in available:
            name = permission["code"]
            base = defaults.get(name, {})
            override = policies.get(name, {})
            values = {field: override.get(field) if override.get(field) is not None else base.get(field)
                      for field in ("minute_limit", "daily_limit", "lifetime_limit", "enabled")}
            values["enabled"] = bool(values["enabled"])
            values["capability_allowed"] = name in capabilities
            effective[name] = values
        return {"account": account, "settings": settings, "revision": revision,
                "capabilities": sorted(capabilities), "available_permissions": available,
                "role_capabilities": sorted(role_permissions), "role_policies": defaults,
                "role_defaults": role_defaults, "effective_policies": effective,
                "quota_enforcement": "pending"}

    def detail(self, token, user_id):
        self.authorize(token)
        with self.database.connect() as connection, connection.cursor() as cursor:
            return self.read_account(cursor, user_id)

    def update(self, token, csrf, user_id, body):
        # Mutation requires CSRF even when the header is absent.
        self.sessions.require_csrf(token, csrf)
        actor = self.authorize(token)
        desired = body.model_dump(exclude={"revision", "reason", "confirmed"})
        with self.database.connect() as connection, connection.cursor() as cursor:
            # All account-management writers lock users in ID order, including
            # the actor, before rechecking authority and touching child rows.
            cursor.execute("SELECT id FROM users WHERE id IN (%s,%s) ORDER BY id FOR UPDATE", (actor["id"], user_id))
            cursor.fetchall()
            cursor.execute("SELECT token_digest FROM auth_sessions WHERE token_digest=%s FOR UPDATE",
                           (hashlib.sha256(token.encode()).digest(),))
            cursor.fetchone()
            actor = self.authorize(token, csrf)
            before = self.read_account(cursor, user_id)
            if before["account"]["role"] == "admin":
                raise HTTPException(403, "此入口用于管理普通与高级账号，管理员交接另行处理")
            if not before["account"]["key_status"]:
                raise HTTPException(409, "账号缺少专属Key，请先核对账号数据")
            if body.revision != before["revision"]:
                raise HTTPException(409, "账号设置已被更新，请刷新后重新核对")
            available = {row["code"] for row in before["available_permissions"]}
            if (set(body.permission_overrides) | set(body.api_policies)) - available:
                raise HTTPException(422, "请选择已登记的普通或高级业务权限")
            policy_changed = (desired["api_policies"] != before["settings"]["api_policies"]
                              or desired["key_status"] != before["settings"]["key_status"])
            if policy_changed and "admin.policy" not in actor["capabilities"]:
                raise HTTPException(403, "当前账号没有Key策略管理权限")
            # Role changes are visible to existing sessions on their next request.
            # Disabling additionally invalidates every existing session permanently.
            invalidate = before["settings"]["status"] == "active" and body.status == "disabled"
            cursor.execute("UPDATE users SET status=%s,auth_version=auth_version+%s WHERE id=%s",
                           (body.status, int(invalidate), user_id))
            cursor.execute("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code=%s) WHERE user_id=%s",
                           (body.role, user_id))
            cursor.execute("UPDATE api_keys SET status=%s WHERE user_id=%s", (body.key_status, user_id))
            cursor.execute("DELETE FROM user_permission_overrides WHERE user_id=%s", (user_id,))
            for capability, effect in body.permission_overrides.items():
                cursor.execute("INSERT INTO user_permission_overrides (user_id,capability,effect,updated_by,reason) "
                               "VALUES (%s,%s,%s,%s,%s)", (user_id, capability, effect, actor["id"], body.reason))
            cursor.execute("DELETE FROM api_user_policy_overrides WHERE user_id=%s", (user_id,))
            for capability, policy in body.api_policies.items():
                cursor.execute("INSERT INTO api_user_policy_overrides "
                               "(user_id,capability,minute_limit,daily_limit,lifetime_limit,enabled,updated_by,reason) "
                               "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                               (user_id, capability, policy.minute_limit, policy.daily_limit,
                                policy.lifetime_limit, policy.enabled, actor["id"], body.reason))
            result = self.read_account(cursor, user_id)
            audit = {"before": before["settings"], "after": result["settings"], "reason": body.reason}
            cursor.execute("INSERT INTO audit_events "
                           "(actor_user_id,action,target_type,target_id,request_id,sanitized_details) "
                           "VALUES (%s,'admin.account.update','user',%s,%s,%s)",
                           (actor["id"], str(user_id), secrets.token_hex(16), json.dumps(audit, ensure_ascii=False)))
            connection.commit()
        return result
