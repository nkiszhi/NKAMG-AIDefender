"""Registration router shared by the main API and isolated local auth preview."""

import json
import logging
import os
from datetime import date, datetime, time, timedelta, timezone
from typing import Annotated, Literal
from fastapi import APIRouter, FastAPI, HTTPException, Query, Request, Response
from starlette.responses import JSONResponse
from pydantic import BaseModel, Field
from pydantic import field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from .platform_registration import RegistrationService
from .platform_sessions import COOKIE_NAME, SessionService
from .platform_admin import AccountSettings, AdminService
from .platform_ai import LocalAiService, ReportEvidenceService
from .attack_knowledge import get_attack_knowledge
from .ai_scope import SCOPE_HINT, question_in_scope

router = APIRouter(prefix="/auth", tags=["邮箱注册"])
logger = logging.getLogger(__name__)


class EmailCodeRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class RegistrationRequest(EmailCodeRequest):
    display_name: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=12, max_length=128, repr=False)
    challenge_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    code: str = Field(pattern=r"^[0-9]{6}$", repr=False)


class LoginRequest(EmailCodeRequest):
    password: str = Field(min_length=1, max_length=128, repr=False)


class SearchHistoryRequest(BaseModel):
    request_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    query: str = Field(min_length=1, max_length=512)
    model_config = {"extra": "forbid"}


class CommunityCommentRequest(BaseModel):
    body: str = Field(min_length=1, max_length=5000)
    model_config = {"extra": "forbid"}


class AnnouncementRequest(BaseModel):
    body: str = Field(min_length=1, max_length=2000)
    model_config = {"extra": "forbid"}

    @field_validator('body')
    @classmethod
    def nonempty_body(cls, value):
        value = value.strip()
        if not value:
            raise ValueError('请填写公告内容')
        return value


class NotificationPreferencesRequest(BaseModel):
    single_email_enabled: bool | None = Field(default=None, strict=True)
    batch_email_enabled: bool | None = Field(default=None, strict=True)
    detection_email_enabled: bool | None = Field(default=None, strict=True)
    model_config = {"extra": "forbid"}

    @model_validator(mode='after')
    def validate_switches(self):
        if self.detection_email_enabled is not None:
            if self.single_email_enabled is not None or self.batch_email_enabled is not None:
                raise ValueError('请选择独立通知设置或兼容设置')
            self.single_email_enabled = self.detection_email_enabled
            self.batch_email_enabled = self.detection_email_enabled
        if self.single_email_enabled is None or self.batch_email_enabled is None:
            raise ValueError('请同时提供单样本和批量通知设置')
        return self


class AiMessage(BaseModel):
    role: str
    content: str = Field(min_length=1, max_length=2000)

    @field_validator("role")
    @classmethod
    def validate_role(cls, value):
        if value not in {"user", "assistant"}:
            raise ValueError("Unsupported conversation role")
        return value


class AiChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    history: list[AiMessage] = Field(default_factory=list, max_length=12)
    sample_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    model_config = {"extra": "forbid"}


def check_origin(request):
    origin = request.headers.get("origin")
    configured = os.environ.get("AIDEFENDER_AUTH_ORIGINS", "http://127.0.0.1:9528,http://localhost:9528")
    allowed = {value.strip() for value in configured.split(",") if value.strip()}
    allowed.add(str(request.base_url).rstrip("/"))
    if origin and origin not in allowed:
        raise HTTPException(403, "请求来源未获授权")


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response):
    check_origin(request)
    try:
        sessions = SessionService(service())
        token, result = sessions.login(body.email, body.password, client_ip(request), request.cookies.get(COOKIE_NAME))
        response.set_cookie(COOKIE_NAME, token, max_age=sessions.lifetime, httponly=True,
                            secure=os.environ.get("AIDEFENDER_COOKIE_SECURE", "true").lower() == "true",
                            samesite="lax", path="/")
        response.delete_cookie(COOKIE_NAME, path="/auth")
        response.headers["Cache-Control"] = "no-store"
        return result
    except HTTPException:
        raise
    except Exception:
        logger.error("Password login operation failed")
        raise HTTPException(503, "登录服务暂时不可用，请稍后重试") from None


@router.get("/me")
def me(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        token = request.cookies.get(COOKIE_NAME)
        result = SessionService(service()).identity(token)
        # Migrate legacy /auth cookies. A session cookie preserves the database
        # expiry and does not renew the server-side session lifetime.
        response.set_cookie(COOKIE_NAME, token, httponly=True,
                            secure=os.environ.get("AIDEFENDER_COOKIE_SECURE", "true").lower() == "true",
                            samesite="lax", path="/")
        response.delete_cookie(COOKIE_NAME, path="/auth")
        return result
    except HTTPException as error:
        if error.status_code == 401:
            expired = JSONResponse({"detail": error.detail}, status_code=401,
                                   headers={"Cache-Control": "no-store"})
            expired.delete_cookie(COOKIE_NAME, path="/")
            expired.delete_cookie(COOKIE_NAME, path="/auth")
            return expired
        raise
    except Exception:
        raise HTTPException(503, "登录状态暂时无法读取") from None


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    check_origin(request)
    try:
        SessionService(service()).logout(request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"))
    except HTTPException as error:
        if error.status_code != 401:
            raise
    except Exception:
        raise HTTPException(503, "退出失败，请稍后重试") from None
    response.delete_cookie(COOKIE_NAME, path="/auth")
    response.delete_cookie(COOKIE_NAME, path="/")
    response.headers["Cache-Control"] = "no-store"


@router.post("/password/change", status_code=204)
async def change_password(request: Request, response: Response):
    check_origin(request)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 4096:
            raise HTTPException(413, "密码请求内容过大")
        raw.extend(chunk)
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError):
        raise HTTPException(422, "密码请求格式不正确") from None
    if not isinstance(payload, dict) or payload.keys() != {"current_password", "new_password"}:
        raise HTTPException(422, "请填写当前密码与新密码")
    current, new = payload["current_password"], payload["new_password"]
    if not isinstance(current, str) or not 1 <= len(current) <= 128 or not isinstance(new, str) or not 12 <= len(new) <= 128:
        raise HTTPException(422, "请填写当前密码，新密码需为 12 至 128 个字符")
    try:
        await run_in_threadpool(
            lambda: SessionService(service()).change_password(
                request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"), current, new
            )
        )
    except HTTPException:
        raise
    except Exception:
        logger.error("Password change operation failed")
        raise HTTPException(503, "暂时无法修改密码，请稍后重试") from None
    response.delete_cookie(COOKIE_NAME, path="/auth")
    response.delete_cookie(COOKIE_NAME, path="/")
    response.headers["Cache-Control"] = "no-store"


def require_capability(capability):
    def authorize(request: Request):
        try:
            return SessionService(service()).require_capability(request.cookies.get(COOKIE_NAME), capability)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(503, "权限服务暂时不可用，请稍后重试") from None
    return authorize


@router.get("/authorize")
def authorize(request: Request, response: Response,
              capability: str = Query(min_length=1, max_length=80, pattern=r"^[a-z]+\.[a-z0-9]+$")):
    response.headers["Cache-Control"] = "no-store"
    require_capability(capability)(request)
    return {"allowed": True, "capability": capability}


@router.get('/messages')
def list_messages(request: Request, response: Response):
    response.headers['Cache-Control'] = 'no-store'
    try:
        registration = service()
        user = SessionService(registration).identity(request.cookies.get(COOKIE_NAME))['user']
        is_admin = user['role'] == 'admin' and 'admin.users' in user['capabilities']
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT m.id,m.audience,m.body,m.created_at,(r.message_id IS NOT NULL) AS is_read "
                           "FROM platform_messages m LEFT JOIN platform_message_reads r "
                           "ON r.message_id=m.id AND r.user_id=%s "
                           "WHERE m.audience='all' OR (m.audience='admin' AND %s) "
                           "ORDER BY (r.message_id IS NOT NULL),m.id DESC LIMIT 50",
                           (user['id'], is_admin))
            messages = cursor.fetchall()
            cursor.execute("SELECT COUNT(*) AS n FROM platform_messages m LEFT JOIN platform_message_reads r "
                           "ON r.message_id=m.id AND r.user_id=%s WHERE r.message_id IS NULL "
                           "AND (m.audience='all' OR (m.audience='admin' AND %s))", (user['id'], is_admin))
            unread = cursor.fetchone()['n']
        return {'messages': messages, 'unread': unread}
    except HTTPException:
        raise
    except Exception:
        logger.exception('Could not load platform messages')
        raise HTTPException(503, '通知暂时无法读取，请稍后重试') from None


@router.post('/messages/{message_id}/read')
def read_message(message_id: int, request: Request, response: Response):
    check_origin(request)
    response.headers['Cache-Control'] = 'no-store'
    try:
        registration = service()
        user = SessionService(registration).require_csrf(
            request.cookies.get(COOKIE_NAME), request.headers.get('x-csrf-token'))['user']
        is_admin = user['role'] == 'admin' and 'admin.users' in user['capabilities']
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("INSERT IGNORE INTO platform_message_reads (message_id,user_id) "
                           "SELECT id,%s FROM platform_messages WHERE id=%s "
                           "AND (audience='all' OR (audience='admin' AND %s))", (user['id'], message_id, is_admin))
            connection.commit()
        return {'ok': True}
    except HTTPException:
        raise
    except Exception:
        logger.exception('Could not mark platform message read')
        raise HTTPException(503, '通知状态保存失败，请稍后重试') from None


@router.post('/messages', status_code=201)
def publish_message(body: AnnouncementRequest, request: Request, response: Response):
    check_origin(request)
    response.headers['Cache-Control'] = 'no-store'
    try:
        registration = service()
        user = AdminService(SessionService(registration)).authorize(
            request.cookies.get(COOKIE_NAME), request.headers.get('x-csrf-token') or '')
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("INSERT INTO platform_messages (audience,body,created_by) VALUES ('all',%s,%s)",
                           (body.body, user['id']))
            connection.commit()
        return {'ok': True}
    except HTTPException:
        raise
    except Exception:
        logger.exception('Could not publish platform message')
        raise HTTPException(503, '公告发布失败，请稍后重试') from None


@router.get("/notification-preferences")
def notification_preferences(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        registration = service()
        identity = SessionService(registration).identity(request.cookies.get(COOKIE_NAME))
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT single_email_enabled,batch_email_enabled "
                           "FROM user_detection_email_preferences WHERE user_id=%s",
                           (identity["user"]["id"],))
            preference = cursor.fetchone()
        single = bool(preference['single_email_enabled']) if preference else False
        batch = bool(preference['batch_email_enabled']) if preference else True
        return {'single_email_enabled': single, 'batch_email_enabled': batch,
                'detection_email_enabled': single or batch}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "通知设置暂时无法读取，请稍后重试") from None


@router.put("/notification-preferences")
def update_notification_preferences(body: NotificationPreferencesRequest, request: Request, response: Response):
    check_origin(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        registration = service()
        identity = SessionService(registration).require_csrf(
            request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"))
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("INSERT INTO user_detection_email_preferences "
                           "(user_id,single_email_enabled,batch_email_enabled) "
                           "VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE "
                           "single_email_enabled=%s,batch_email_enabled=%s,updated_at=UTC_TIMESTAMP(6)",
                           (identity["user"]["id"], body.single_email_enabled, body.batch_email_enabled,
                            body.single_email_enabled, body.batch_email_enabled))
            connection.commit()
        return {'single_email_enabled': body.single_email_enabled, 'batch_email_enabled': body.batch_email_enabled,
                'detection_email_enabled': body.single_email_enabled or body.batch_email_enabled}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "通知设置保存失败，请稍后重试") from None


@router.get("/tasks")
def list_user_tasks(request: Request, response: Response,
                    before_id: Annotated[int | None, Query(gt=0)] = None,
                    limit: Annotated[int, Query(ge=1, le=100)] = 50,
                    q: Annotated[str, Query(max_length=512)] = '',
                    status: Literal['', 'queued', 'running', 'completed', 'failed', 'cancelled'] = '',
                    date_from: date | None = None, date_to: date | None = None):
    response.headers["Cache-Control"] = "no-store"
    if date_from and date_to and date_from > date_to:
        raise HTTPException(422, '开始日期应早于或等于结束日期')
    if date_to == date.max:
        raise HTTPException(422, '结束日期超出支持范围')
    try:
        registration = service()
        identity = SessionService(registration).identity(request.cookies.get(COOKIE_NAME))
        user_id = identity["user"]["id"]
        conditions = ['user_id=%s']
        parameters = [user_id]
        if before_id is not None:
            conditions.append('id<%s')
            parameters.append(before_id)
        if q.strip():
            escaped = q.strip().replace('!', '!!').replace('%', '!%').replace('_', '!_')
            conditions.append("subject LIKE %s ESCAPE '!'")
            parameters.append(f'%{escaped}%')
        if status:
            conditions.append('status=%s')
            parameters.append(status)
        # Account history uses UTC. The UI selects inclusive Beijing dates.
        beijing = timezone(timedelta(hours=8))
        if date_from:
            conditions.append('created_at>=%s')
            parameters.append(datetime.combine(date_from, time.min, beijing).astimezone(timezone.utc).replace(tzinfo=None))
        if date_to:
            conditions.append('created_at<%s')
            parameters.append(datetime.combine(date_to + timedelta(days=1), time.min, beijing).astimezone(timezone.utc).replace(tzinfo=None))
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                'SELECT id,request_id,task_type,subject,status,created_at,updated_at '
                'FROM user_task_history WHERE ' + ' AND '.join(conditions) + ' ORDER BY id DESC LIMIT %s',
                (*parameters, limit),
            )
            tasks = cursor.fetchall()
        return {"tasks": tasks, "next_before_id": tasks[-1]["id"] if len(tasks) == limit else None}
    except HTTPException:
        raise
    except Exception:
        logger.exception("User task history could not be read")
        raise HTTPException(503, "任务记录暂时无法读取，请稍后重试") from None


@router.post("/tasks/search", status_code=201)
def record_user_search(body: SearchHistoryRequest, request: Request, response: Response):
    check_origin(request)
    response.headers["Cache-Control"] = "no-store"
    query = body.query.strip()
    if not query:
        raise HTTPException(422, "查询内容不能为空")
    try:
        registration = service()
        identity = SessionService(registration).require_csrf(
            request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"))
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO user_task_history (user_id,request_id,task_type,subject,status) "
                "VALUES (%s,%s,'search',%s,'completed') "
                "ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id)",
                (identity["user"]["id"], body.request_id, query),
            )
            cursor.execute("SELECT id,subject,task_type FROM user_task_history WHERE user_id=%s AND request_id=%s",
                           (identity["user"]["id"], body.request_id))
            row = cursor.fetchone()
            if row["subject"] != query or row["task_type"] != "search":
                raise HTTPException(409, "该请求编号已用于其他查询")
            connection.commit()
        return {"id": row["id"]}
    except HTTPException:
        raise
    except Exception:
        logger.exception("User search history could not be saved")
        raise HTTPException(503, "查询记录保存失败，请稍后重试") from None


@router.get("/community/me/comments")
def list_own_community_comments(request: Request, response: Response,
                                before_id: Annotated[int | None, Query(gt=0)] = None,
                                limit: Annotated[int, Query(ge=1, le=100)] = 20):
    response.headers["Cache-Control"] = "no-store"
    try:
        registration = service()
        identity = SessionService(registration).require_capability(
            request.cookies.get(COOKIE_NAME), "community.participate")
        user_id = identity["user"]["id"]
        conditions = ["user_id=%s"]
        parameters = [user_id]
        if before_id is not None:
            conditions.append("id<%s")
            parameters.append(before_id)
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) AS total FROM sample_community_comments WHERE user_id=%s",
                           (user_id,))
            total = cursor.fetchone()["total"]
            cursor.execute(
                "SELECT id,sha256,body,created_at FROM sample_community_comments WHERE "
                + " AND ".join(conditions) + " ORDER BY id DESC LIMIT %s",
                (*parameters, limit + 1),
            )
            rows = cursor.fetchall()
        comments = rows[:limit]
        return {"total": total, "comments": comments,
                "next_before_id": comments[-1]["id"] if len(rows) > limit else None}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Own community comments could not be read")
        raise HTTPException(503, "个人评论暂时无法读取，请稍后重试") from None


@router.get("/community/{sha256}")
def list_sample_community(sha256: str, request: Request, response: Response,
                          before_id: Annotated[int | None, Query(gt=0)] = None,
                          limit: Annotated[int, Query(ge=1, le=100)] = 50):
    response.headers["Cache-Control"] = "no-store"
    if not _is_sha256(sha256):
        raise HTTPException(422, "SHA256 格式不正确")
    try:
        registration = service()
        identity = SessionService(registration).require_capability(
            request.cookies.get(COOKIE_NAME), "community.participate")
        conditions = ["c.sha256=%s"]
        parameters = [sha256.lower()]
        if before_id is not None:
            conditions.append("c.id<%s")
            parameters.append(before_id)
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) AS total FROM sample_community_comments WHERE sha256=%s",
                (sha256.lower(),),
            )
            total = cursor.fetchone()["total"]
            cursor.execute(
                "SELECT c.id,c.sha256,c.body,c.created_at,u.id AS user_id,u.display_name AS author "
                "FROM sample_community_comments c JOIN users u ON u.id=c.user_id WHERE "
                + " AND ".join(conditions) + " ORDER BY c.id DESC LIMIT %s",
                (*parameters, limit),
            )
            comments = cursor.fetchall()
        return {"sha256": sha256.lower(), "total": total, "comments": comments,
                "next_before_id": comments[-1]["id"] if len(comments) == limit else None,
                "can_comment": True, "user_id": identity["user"]["id"]}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Sample community comments could not be read")
        raise HTTPException(503, "样本社区暂时无法读取，请稍后重试") from None


@router.post("/community/{sha256}", status_code=201)
def create_sample_community_comment(sha256: str, body: CommunityCommentRequest,
                                    request: Request, response: Response):
    check_origin(request)
    response.headers["Cache-Control"] = "no-store"
    if not _is_sha256(sha256):
        raise HTTPException(422, "SHA256 格式不正确")
    content = body.body.strip()
    if not content:
        raise HTTPException(422, "评论内容不能为空")
    try:
        registration = service()
        identity = SessionService(registration).require_csrf(
            request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"))
        if "community.participate" not in identity["user"]["capabilities"]:
            raise HTTPException(403, "当前账号没有参与社区讨论的权限")
        with registration.database.connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO sample_community_comments (sha256,user_id,body) VALUES (%s,%s,%s)",
                (sha256.lower(), identity["user"]["id"], content),
            )
            comment_id = cursor.lastrowid
            cursor.execute(
                "SELECT c.id,c.sha256,c.body,c.created_at,u.id AS user_id,u.display_name AS author "
                "FROM sample_community_comments c JOIN users u ON u.id=c.user_id WHERE c.id=%s",
                (comment_id,),
            )
            comment = cursor.fetchone()
            connection.commit()
        return {"comment": comment}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Sample community comment could not be saved")
        raise HTTPException(503, "评论保存失败，请稍后重试") from None


def _is_sha256(value):
    return len(value) == 64 and all(character in "0123456789abcdefABCDEF" for character in value)


@router.post("/ai/chat")
async def ai_chat(body: AiChatRequest, request: Request, response: Response):
    check_origin(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        sessions = SessionService(service())
        token = request.cookies.get(COOKIE_NAME)
        identity = sessions.require_csrf(token, request.headers.get("x-csrf-token"))
        if "ai.chat" not in identity["user"]["capabilities"]:
            raise HTTPException(403, "当前账号没有此项访问权限")
        if not question_in_scope(body.question, body.history, body.sample_sha256):
            return {"answer": SCOPE_HINT, "sample_sha256": body.sample_sha256,
                    "role": identity["user"]["role"], "sources": [], "reports": [],
                    "generated": False, "scope_restricted": True}
        evidence = {"sources": [], "reports": []}
        if body.sample_sha256:
            if "trace.public" not in identity["user"]["capabilities"]:
                raise HTTPException(403, "当前账号没有样本报告访问权限")
            try:
                evidence = await ReportEvidenceService().collect(body.sample_sha256, token)
            except TimeoutError:
                evidence = {"sources": [], "reports": [{"source": "all", "status": "timeout"}]}
            if any(item["status"] == "forbidden" for item in evidence["reports"]):
                raise HTTPException(403, "样本报告访问权限已失效，请刷新登录状态")
            if not evidence["sources"]:
                return {"answer": "当前样本报告缺失、读取失败或没有可用字段，请先查看报告状态，再重试分析。",
                        "sample_sha256": body.sample_sha256, "role": identity["user"]["role"],
                        **evidence, "generated": False}
        knowledge = get_attack_knowledge().context(body.question)
        result = await LocalAiService().answer(
            body.question, body.history, body.sample_sha256, evidence["sources"], knowledge)
        return {"answer": result, "sample_sha256": body.sample_sha256,
                "role": identity["user"]["role"], **evidence,
                "generated": not (knowledge.get("missing_ids") and not knowledge.get("sources")),
                "attack_knowledge": knowledge}
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(422, "问题、历史和报告超过模型上下文，请新建对话或缩短问题") from None
    except TimeoutError:
        raise HTTPException(504, "AI 模型响应超时，请稍后重试") from None
    except Exception:
        logger.error("Local AI chat request failed")
        raise HTTPException(503, "本地 AI 模型暂不可用，请确认模型服务已启动") from None


@router.get("/api-key")
def own_api_key(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        return SessionService(service()).key_metadata(request.cookies.get(COOKIE_NAME))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "Key 信息暂时无法读取，请稍后重试") from None


@router.post("/api-key/reveal")
def reveal_own_api_key(request: Request, response: Response):
    check_origin(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        return SessionService(service()).reveal_key(
            request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"))
    except HTTPException:
        raise
    except Exception:
        logger.error("Own API key disclosure failed")
        raise HTTPException(503, "Key 暂时无法显示，请稍后重试或联系管理员") from None


def service():
    try:
        return RegistrationService.from_configuration()
    except Exception:
        raise HTTPException(503, "注册服务配置尚未就绪") from None


def client_ip(request):
    # Trust the connected peer, never unvalidated forwarding headers.
    return request.client.host if request.client else "unknown"


@router.get("/admin/overview")
def admin_overview(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        return AdminService(SessionService(service())).overview(request.cookies.get(COOKIE_NAME))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "账号统计暂时无法读取") from None


@router.get("/admin/users")
def admin_users(request: Request, response: Response, page: int = Query(default=1, ge=1, le=1000000),
                page_size: int = Query(default=30, ge=1, le=100), search: str = Query(default="", max_length=254)):
    response.headers["Cache-Control"] = "no-store"
    try:
        return AdminService(SessionService(service())).list_accounts(
            request.cookies.get(COOKIE_NAME), page, page_size, search.strip())
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "用户列表暂时无法读取") from None


@router.get("/admin/users/{user_id}")
def admin_user(user_id: int, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        return AdminService(SessionService(service())).detail(request.cookies.get(COOKIE_NAME), user_id)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "账号设置暂时无法读取") from None


@router.put("/admin/users/{user_id}")
def update_admin_user(user_id: int, body: AccountSettings, request: Request, response: Response):
    check_origin(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        return AdminService(SessionService(service())).update(
            request.cookies.get(COOKIE_NAME), request.headers.get("x-csrf-token"), user_id, body)
    except HTTPException:
        raise
    except Exception:
        logger.error("Administrator account settings transaction failed")
        raise HTTPException(503, "账号设置保存失败，请刷新核对后重试") from None


@router.post("/email-code")
def email_code(body: EmailCodeRequest, request: Request):
    try:
        return service().issue_code(body.email, client_ip(request))
    except HTTPException:
        raise
    except Exception:
        logger.error("Registration code operation failed")
        raise HTTPException(503, "注册服务暂时不可用") from None


@router.post("/register", status_code=201)
def register(body: RegistrationRequest, request: Request):
    try:
        return service().register(body.email, body.display_name, body.password, body.challenge_id, body.code, client_ip(request))
    except HTTPException:
        raise
    except Exception:
        logger.error("Registration transaction failed")
        raise HTTPException(503, "注册服务暂时不可用，请稍后重试") from None


app = FastAPI(title="AIDefender 本地账号联调")
app.include_router(router)
