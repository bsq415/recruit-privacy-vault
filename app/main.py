"""数据安全与合规模块（任务 5/5），接口遵守「共用接口契约 v1」。"""
import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.exceptions import HTTPException

from . import audit, clock, privacy
from .auth import ApiError, User, current_candidate, current_user, deny, require
from .kms import make_kms
from .settings import Settings
from .store import Store

log = logging.getLogger("privacy-vault")
VaultType = Literal["name", "phone", "id_card", "bank_card", "address", "transcript"]
Kind = Literal["view", "correct", "delete", "copy"]
Status = Literal["new", "collecting", "complete", "booked", "interviewed", "hired", "rejected", "handoff"]
Token = Annotated[str, Field(min_length=8, max_length=120, pattern=r"^tok_[A-Za-z0-9_\-]+$")]
Short = Annotated[str, Field(min_length=1, max_length=64)]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ErrorOut(BaseModel):
    code: str
    message: str


class TokenizeIn(In):
    type: VaultType
    value: str = Field(min_length=1, max_length=20000)
    candidate_id: uuid.UUID | None = Field(None, description="可选。契约之外的扩展：直接绑定求职者")


class TokenOut(BaseModel):
    token: str


class TokenIn(In):
    token: Token


class DetokenizeIn(TokenIn):
    reason: str = Field("", max_length=300, description="必填；没写会被拒绝并记入审计")


class ValueOut(BaseModel):
    value: str


class MaskOut(BaseModel):
    masked: str


class ApprovalIn(In):
    kind: Literal["detokenize", "export"]
    target: str = Field(min_length=1, max_length=120, description="detokenize 填求职者 id 或令牌；export 填站点 id")
    reason: str = Field(min_length=2, max_length=300)


class DecisionIn(In):
    approve: bool


class ExportIn(In):
    station_id: Short
    reason: str = Field("", max_length=300)


class StationIn(In):
    city: Short


class RetentionIn(In):
    days: int = Field(ge=1, le=3650)
    action: Literal["delete", "anonymize"] = "delete"


class AlertRuleIn(In):
    threshold: int = Field(ge=1, le=100000)
    window_minutes: int = Field(ge=1, le=1440)


class ConsentIn(In):
    version: Short
    channel: Short


class RightsIn(In):
    kind: Kind
    field: Literal["name", "phone"] | None = None
    value: str | None = Field(None, min_length=1, max_length=200)


class CandidateData(BaseModel):
    """契约里的 candidate。多出的字段忽略，不存。"""
    id: uuid.UUID
    name_token: Token | None = None
    phone_token: Token | None = None
    other_tokens: list[Token] = Field(default=[], max_length=50, description="契约之外的扩展：要一并绑定的令牌，例如对话原文")
    birth_ym: str | None = Field(None, pattern=r"^\d{4}-(0[1-9]|1[0-2])$")
    station_id: Short | None = None
    status: Status = "new"
    source_channel: str | None = Field(None, max_length=64)
    consent_version: Short | None = None
    consent_at: datetime | None = None
    retention_until: datetime | None = None
    created_at: datetime | None = None


class EventIn(BaseModel):
    id: str = Field(min_length=8, max_length=80)
    event: Literal["candidate.created", "candidate.updated", "candidate.completed", "booking.created", "booking.cancelled", "handoff.requested"]
    data: dict


def mask(type_, v):
    if type_ == "phone":
        d = "".join(ch for ch in v if ch.isdigit())[-11:]
        return d[:3] + "****" + d[-4:] if len(d) == 11 else "****"
    if type_ == "name":
        return v[:1] + "**"
    return v[:3] + "****" + v[-4:] if type_ in ("id_card", "bank_card") and len(v) >= 12 else "****"


def create_app(settings=None, kms=None):
    s = settings or Settings()

    @contextlib.asynccontextmanager
    async def lifespan(app):
        app.state.st = Store(s, kms or make_kms(s))

        async def loop():
            while True:
                try:
                    await asyncio.to_thread(privacy.run_jobs, app.state.st)
                except Exception as e:                                       # 只记类型，不记内容
                    log.error("定时清理失败：%s", type(e).__name__)
                await asyncio.sleep(s.job_interval)
        task = asyncio.create_task(loop()) if s.job_interval > 0 else None
        yield
        if task:
            task.cancel()
        app.state.st.engine.dispose()

    errors = {k: {"model": ErrorOut} for k in (400, 401, 403, 404, 409, 422)}
    app = FastAPI(title="数据安全与合规模块", version="1.0.0", lifespan=lifespan, responses=errors)
    body = lambda st, code, msg: JSONResponse({"code": code, "message": msg}, st)

    @app.exception_handler(ApiError)
    async def _api(_, e):
        return body(e.status, e.code, e.message)

    @app.exception_handler(HTTPException)
    async def _http(_, e):
        return body(e.status_code, "not_found" if e.status_code == 404 else "http_error", "没有这个接口" if e.status_code == 404 else "请求方式不对")

    @app.exception_handler(RequestValidationError)
    async def _invalid(_, e):                                                 # 默认报错会把提交的原文带回来，这里只说哪一项不对
        return body(422, "invalid_request", "填写不正确：" + "、".join(sorted({str(x["loc"][-1]) for x in e.errors()})))

    @app.exception_handler(Exception)
    async def _crash(_, e):
        log.error("未处理的错误：%s", type(e).__name__)
        return body(500, "internal_error", "服务出错，请稍后再试")

    @app.middleware("http")
    async def _guard(request, call_next):
        n = request.headers.get("content-length", "0")
        if request.method in ("POST", "PUT") and (not n.isdigit() or int(n) > 131072 or "transfer-encoding" in request.headers):
            return body(413, "too_large", "内容过大")
        r = await call_next(request)
        r.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
        return r

    store = lambda: app.state.st

    def scope_of(st, c, target):
        """令牌、求职者或站点 -> (求职者 id, 站点, 城市, 令牌行)。"""
        item = st.item(c, target) if target.startswith("tok_") else None
        cid = item["candidate_id"] if item else None
        if not item:
            with contextlib.suppress(ValueError):
                cid = uuid.UUID(target)
        sub = st.one(c, "SELECT station_id FROM subject WHERE candidate_id = :i", i=cid) if cid else None
        station = sub["station_id"] if sub else None if (item or cid) else target
        city = st.one(c, "SELECT city FROM station_scope WHERE station_id = :s", s=station) if station else None
        return cid, station, city and city["city"], item, bool(item or sub or city)

    def check_scope(st, user, action, target):
        with st.tx() as c:
            cid, station, city, item, found = scope_of(st, c, target)
        if not found and user.role == "admin":
            raise ApiError(404, "not_found", "没有找到")
        if not user.covers(station, city) and not (item and not cid and item["created_by"] == user.id):
            deny(st, user, action, target, "out_of_scope", "不在你负责的城市或站点范围内")      # 不存在时也这样回答，避免被用来试探
        return cid, item

    def check_approval(st, user, kind, targets, action, target, reason):
        with st.tx() as c:
            for t in targets:
                a = st.one(c, "SELECT id FROM approval WHERE kind = :k AND target = :t AND requester = :u AND status = 'approved' AND expires_at > :n LIMIT 1", k=kind, t=t, u=user.id, n=clock.now())
                if a:
                    return str(a["id"])
        deny(st, user, action, target, "approval_required", "需要先申请并通过审批", reason=reason)

    # ---- 保险箱
    @app.post("/api/v1/vault/tokenize", response_model=TokenOut, tags=["保险箱"])
    def tokenize(b: TokenizeIn, user: User = Depends(require("vault.tokenize"))):
        st = store()
        if b.candidate_id and user.role not in ("service", "admin"):
            check_scope(st, user, "vault.tokenize", str(b.candidate_id))      # 不能往别的站点的档案里写
        with st.tx() as c:
            if b.candidate_id and privacy.erased(st, c, b.candidate_id):
                raise ApiError(409, "erased", "这位求职者的信息已删除，不能再写入")
            t = st.put(c, b.type, b.value, user.id, b.candidate_id)
            audit.write(st, c, user.id, user.role, "vault.tokenize", t, type=b.type)
        return {"token": t}

    @app.post("/api/v1/vault/detokenize", response_model=ValueOut, tags=["保险箱"])
    def detokenize(b: DetokenizeIn, user: User = Depends(require("vault.detokenize"))):
        st, act = store(), "vault.detokenize"
        if not b.reason.strip():
            deny(st, user, act, b.token, "reason_required", "请写明查看理由", 400)
        cid, _ = check_scope(st, user, act, b.token)
        with st.tx() as c:
            why = audit.scrub(st, c, cid, b.reason)
        ap = check_approval(st, user, "detokenize", [b.token] + [str(cid)] * bool(cid), act, b.token, why)
        with st.tx() as c:
            item = st.item(c, b.token)
            if not item:
                raise ApiError(404, "not_found", "没有找到")
            v = st.open(c, item)
            audit.write(st, c, user.id, user.role, act, b.token, reason=why, type=item["type"], approval=ap)
        return {"value": v}

    @app.post("/api/v1/vault/mask", response_model=MaskOut, tags=["保险箱"])
    def masked(b: TokenIn, user: User = Depends(require("vault.mask"))):
        st = store(); check_scope(st, user, "vault.mask", b.token)
        with st.tx() as c:
            item = st.item(c, b.token)
            audit.write(st, c, user.id, user.role, "vault.mask", b.token)
            return {"masked": mask(item["type"], st.open(c, item))}

    @app.post("/api/v1/vault/keys/rotate", tags=["保险箱"])
    def rotate(user: User = Depends(require("key.rotate"))):
        st = store()
        with st.tx() as c:
            v = st.rotate(c); audit.write(st, c, user.id, user.role, "key.rotate", f"data:v{v}")
        return {"version": v}

    # ---- 审批
    @app.post("/api/v1/approvals", status_code=201, tags=["审批"])
    def ask(b: ApprovalIn, user: User = Depends(require("approval.request"))):
        st = store(); cid, _ = check_scope(st, user, "approval.request", b.target)
        i = uuid.uuid4()
        with st.tx() as c:
            why = audit.scrub(st, c, cid, b.reason)
            st.run(c, "INSERT INTO approval (id, kind, target, requester, reason, created_at) VALUES (:i, :k, :t, :u, :r, :n)", i=i, k=b.kind, t=b.target, u=user.id, r=why, n=clock.now())
            audit.write(st, c, user.id, user.role, "approval.request", b.target, reason=why, kind=b.kind, approval=str(i))
        return {"id": str(i), "status": "pending"}

    @app.post("/api/v1/approvals/{approval_id}/decision", tags=["审批"])
    def decide(approval_id: uuid.UUID, b: DecisionIn, user: User = Depends(require("approval.decide"))):
        st = store()
        with st.tx() as c:
            a = st.one(c, "SELECT * FROM approval WHERE id = :i", i=approval_id)
        if not a:
            raise ApiError(404, "not_found", "没有找到")
        check_scope(st, user, "approval.decide", a["target"])
        if a["requester"] == user.id:
            deny(st, user, "approval.decide", str(approval_id), "self_approval", "不能审批自己的申请")
        status = "approved" if b.approve else "rejected"; exp = clock.now() + timedelta(minutes=s.approval_minutes)
        with st.tx() as c:
            if not st.run(c, "UPDATE approval SET status = :s, decided_by = :u, expires_at = :e WHERE id = :i AND status = 'pending'", s=status, u=user.id, e=exp, i=approval_id):
                raise ApiError(409, "already_decided", "这个申请已经处理过")
            audit.write(st, c, user.id, user.role, "approval.decide", str(approval_id), decision=status, requester=a["requester"])
        return {"id": str(approval_id), "status": status, "expires_at": exp.isoformat() if b.approve else None}

    # ---- 求职者列表（掩码）与导出（明文，须审批）
    def people(st, c, station_id):
        rows = st.all(c, "SELECT candidate_id, status FROM subject WHERE station_id = :s AND anonymized_at IS NULL ORDER BY created_at", s=station_id)
        items = st.all(c, "SELECT v.* FROM vault_item v JOIN subject s USING (candidate_id) WHERE s.station_id = :s AND v.type IN ('name', 'phone')", s=station_id)
        by = {}
        for i in items:
            by.setdefault(i["candidate_id"], {})[i["type"]] = i
        return rows, by

    @app.get("/api/v1/subjects", tags=["求职者"])
    def subjects(station_id: Short, user: User = Depends(require("subject.read"))):
        st = store(); check_scope(st, user, "subject.read", station_id)
        with st.tx() as c:
            rows, by = people(st, c, station_id)
            audit.write(st, c, user.id, user.role, "subject.read", station_id, n=len(rows))
            return {"items": [{"id": str(r["candidate_id"]), "status": r["status"], **{k: mask(k, st.open(c, i)) for k, i in by.get(r["candidate_id"], {}).items()}} for r in rows]}

    @app.post("/api/v1/exports", tags=["求职者"])
    def export(b: ExportIn, user: User = Depends(require("export"))):
        st = store()
        if not b.reason.strip():
            deny(st, user, "export", b.station_id, "reason_required", "请写明导出理由", 400)
        check_scope(st, user, "export", b.station_id)
        with st.tx() as c:
            _, by = people(st, c, b.station_id); why = audit.scrub(st, c, None, b.reason, [st.open(c, i) for d in by.values() for i in d.values()])
        ap = check_approval(st, user, "export", [b.station_id], "export", b.station_id, why)
        with st.tx() as c:
            rows, by = people(st, c, b.station_id)
            audit.write(st, c, user.id, user.role, "export", b.station_id, reason=why, n=max(1, len(rows)), rows=len(rows), approval=ap)
            return {"items": [{"id": str(r["candidate_id"]), "status": r["status"], **{k: st.open(c, i) for k, i in by.get(r["candidate_id"], {}).items()}} for r in rows]}

    # ---- 事件（契约里的 outbox + Webhook）
    @app.post("/api/v1/events", tags=["事件"])
    async def events(request: Request, x_signature: Annotated[str, Header(description="sha256=<请求体的 HMAC-SHA256 十六进制>")] = ""):
        raw = await request.body()
        want = "sha256=" + hmac.new(s.event_secret.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want.encode(), x_signature.encode()):
            raise ApiError(401, "bad_signature", "签名不对")
        try:
            e = EventIn.model_validate_json(raw)
            d = CandidateData.model_validate(e.data) if e.event.startswith("candidate.") else None
        except ValidationError as x:
            raise ApiError(422, "invalid_request", "填写不正确：" + "、".join(sorted({str(i["loc"][-1]) for i in x.errors()}))) from None
        return await asyncio.to_thread(apply_event, e, d)

    def apply_event(e, d):
        st, now = store(), clock.now()
        with st.tx() as c:
            if not st.run(c, "INSERT INTO event_seen VALUES (:i, :t) ON CONFLICT DO NOTHING", i=e.id, t=now):
                return {"status": "duplicate"}
            if not d:
                return {"status": "ignored"}
            if privacy.erased(st, c, d.id):
                return {"status": "erased"}                                      # 删除后迟到的事件不会让数据复活
            st.run(c, """INSERT INTO subject (candidate_id, station_id, status, birth_ym, retention_until, created_at, updated_at) VALUES (:i, :s, :st, :b, :r, :c, :n)
                ON CONFLICT (candidate_id) DO UPDATE SET station_id = coalesce(excluded.station_id, subject.station_id), status = excluded.status, birth_ym = coalesce(excluded.birth_ym, subject.birth_ym),
                retention_until = coalesce(excluded.retention_until, subject.retention_until), updated_at = excluded.updated_at""", i=d.id, s=d.station_id, st=d.status, b=d.birth_ym, r=d.retention_until, c=min(d.created_at or now, now) if not d.created_at or d.created_at.tzinfo else now, n=now)
            for t in filter(None, [d.name_token, d.phone_token, *d.other_tokens]):
                if not st.run(c, "UPDATE vault_item SET candidate_id = :i WHERE token = :t AND (candidate_id IS NULL OR candidate_id = :i)", i=d.id, t=t):
                    raise ApiError(409, "token_conflict", "令牌不存在或已属于别人")
            if d.consent_version and not st.one(c, "SELECT 1 FROM consent WHERE candidate_id = :i AND version = :v", i=d.id, v=d.consent_version):
                st.run(c, "INSERT INTO consent VALUES (:id, :i, :v, :ch, :t, NULL)", id=uuid.uuid4(), i=d.id, v=d.consent_version, ch=d.source_channel or "unknown", t=d.consent_at or now)
            audit.write(st, c, "event", "service", e.event, d.id, event_id=e.id)
            if privacy.is_minor(d.birth_ym, now, s.adult_age):
                privacy.erase(st, c, d.id, "未成年人信息", "system")
                return {"status": "minor_erased"}
        return {"status": "ok"}

    # ---- 同意与权利请求（求职者端）
    @app.post("/api/v1/privacy/consents", status_code=201, tags=["求职者权利"])
    def consent(b: ConsentIn, cid: str = Depends(current_candidate)):
        st = store()
        with st.tx() as c:
            if privacy.erased(st, c, cid):
                raise ApiError(409, "erased", "信息已删除，请重新报名")
            st.run(c, "INSERT INTO consent VALUES (:id, :i, :v, :ch, :t, NULL)", id=uuid.uuid4(), i=cid, v=b.version, ch=b.channel, t=clock.now())
            audit.write(st, c, cid, "candidate", "consent.grant", cid, version=b.version, channel=b.channel)
        return {"status": "ok"}

    @app.post("/api/v1/privacy/consents/withdraw", tags=["求职者权利"])
    def withdraw(cid: str = Depends(current_candidate)):
        st = store()
        with st.tx() as c:
            privacy.lock(st, c, cid)
            st.run(c, "UPDATE consent SET withdrawn_at = :t WHERE candidate_id = :i AND withdrawn_at IS NULL", t=clock.now(), i=cid)
            types = privacy.erase(st, c, uuid.UUID(cid), "撤回同意", cid, "candidate")
        return {"status": "erased", "fields": types}

    @app.post("/api/v1/privacy/requests", status_code=201, tags=["求职者权利"])
    def rights(b: RightsIn, cid: str = Depends(current_candidate)):
        if b.kind == "correct" and not (b.field and b.value):
            raise ApiError(422, "invalid_request", "更正需要写明哪一项和正确内容")
        st, i, now = store(), uuid.uuid4(), clock.now(); due = now + timedelta(days=s.rights_days)
        with st.tx() as c:
            if not st.one(c, "SELECT 1 FROM subject WHERE candidate_id = :i AND anonymized_at IS NULL", i=cid):
                raise ApiError(404, "not_found", "没有找到你的信息")
            t = st.put(c, "correction", b.value, cid, cid) if b.kind == "correct" else None
            st.run(c, "INSERT INTO rights_request (id, candidate_id, kind, field, value_token, created_at, due_at) VALUES (:id, :c, :k, :f, :v, :n, :d)", id=i, c=cid, k=b.kind, f=b.field, v=t, n=now, d=due)
            audit.write(st, c, cid, "candidate", "rights.request", str(i), kind=b.kind)
        return {"id": str(i), "status": "open", "due_at": due.isoformat()}

    @app.get("/api/v1/privacy/requests/{request_id}/result", tags=["求职者权利"])
    def rights_result(request_id: uuid.UUID, cid: str = Depends(current_candidate)):
        """查看给掩码，副本给完整内容；都要等工作人员处理完，且只能看自己的。"""
        st = store()
        with st.tx() as c:
            r = st.one(c, "SELECT * FROM rights_request WHERE id = :i AND candidate_id = :c", i=request_id, c=cid)
            if not r:
                raise ApiError(404, "not_found", "没有找到")
            out = {"kind": r["kind"], "status": r["status"], "due_at": r["due_at"].isoformat()}
            if r["status"] == "done" and r["kind"] in ("view", "copy"):
                items = st.all(c, "SELECT * FROM vault_item WHERE candidate_id = :c AND type <> 'correction' ORDER BY created_at", c=cid)
                sub = st.one(c, "SELECT station_id, status, birth_ym FROM subject WHERE candidate_id = :c", c=cid)
                cons = st.all(c, "SELECT version, channel, granted_at FROM consent WHERE candidate_id = :c", c=cid)
                show = st.open if r["kind"] == "copy" else lambda c_, i: mask(i["type"], st.open(c_, i))
                out["data"] = {"profile": sub, "items": [{"type": i["type"], "value": show(c, i)} for i in items], "consents": cons}
                audit.write(st, c, cid, "candidate", "rights.read", str(request_id), kind=r["kind"])
            return out

    # ---- 权利请求（员工端）
    @app.get("/api/v1/privacy/requests", tags=["合规管理"])
    def rights_list(overdue: bool = False, user: User = Depends(require("privacy.handle"))):
        st, now = store(), clock.now()
        with st.tx() as c:
            rows = st.all(c, "SELECT r.id, r.candidate_id, r.kind, r.field, r.status, r.created_at, r.due_at, s.station_id, g.city FROM rights_request r LEFT JOIN subject s USING (candidate_id) LEFT JOIN station_scope g USING (station_id) ORDER BY r.due_at")
        return {"items": [{**{k: r[k] for k in ("id", "candidate_id", "kind", "field", "status", "created_at", "due_at")}, "overdue": r["status"] == "open" and r["due_at"] < now}
                          for r in rows if user.covers(r["station_id"], r["city"]) and (not overdue or (r["status"] == "open" and r["due_at"] < now))]}

    @app.post("/api/v1/privacy/requests/{request_id}/complete", tags=["合规管理"])
    def rights_done(request_id: uuid.UUID, user: User = Depends(require("privacy.handle"))):
        st = store()
        with st.tx() as c:
            r = st.one(c, "SELECT * FROM rights_request WHERE id = :i", i=request_id)
        if not r:
            raise ApiError(404, "not_found", "没有找到")
        check_scope(st, user, "privacy.handle", str(r["candidate_id"]))
        with st.tx() as c:
            privacy.lock(st, c, r["candidate_id"])
            if not st.run(c, "UPDATE rights_request SET status = 'done', completed_at = :t, handled_by = :u WHERE id = :i AND status = 'open'", t=clock.now(), u=user.id, i=request_id):
                raise ApiError(409, "already_done", "这个请求已经处理过")
            if r["kind"] == "correct":
                new = st.item(c, r["value_token"]); v = st.open(c, new)
                old = st.all(c, "SELECT * FROM vault_item WHERE candidate_id = :i AND type = :f", i=r["candidate_id"], f=r["field"])
                for o in old:
                    st.replace(c, o, v)                                          # 令牌不变，其他任务不用改
                if not old:
                    st.put(c, r["field"], v, user.id, r["candidate_id"])
                st.run(c, "UPDATE rights_request SET value_token = NULL WHERE id = :i", i=request_id)
                st.run(c, "DELETE FROM vault_item WHERE token = :t", t=new["token"])
            if r["kind"] == "delete":
                privacy.erase(st, c, r["candidate_id"], "本人要求删除", user.id, user.role)
            audit.write(st, c, user.id, user.role, "rights.complete", str(request_id), kind=r["kind"])
        return {"status": "done"}

    @app.get("/api/v1/privacy/deletions", tags=["合规管理"])
    def deletions(after_id: int = 0, user: User = Depends(current_user)):
        """删除记录。其他任务按 after_id 轮询，同步删掉自己库里的数据。"""
        st = store()
        if user.role not in ("service", "admin", "auditor"):
            deny(st, user, "deletion.read", "", "forbidden", "没有这个权限")
        with st.tx() as c:
            return {"items": st.all(c, "SELECT * FROM deletion_log WHERE id > :a ORDER BY id LIMIT 500", a=after_id)}

    # ---- 配置，改动写审计
    def save(user, sql, action, target, **kw):
        st = store()
        with st.tx() as c:
            st.run(c, sql, k=target, **kw); audit.write(st, c, user.id, user.role, action, target, **kw)
        return {"status": "ok"}

    @app.put("/api/v1/config/stations/{station_id}", tags=["配置"])
    def set_station(station_id: str, b: StationIn, user: User = Depends(require("config.write"))):
        return save(user, "INSERT INTO station_scope VALUES (:k, :city) ON CONFLICT (station_id) DO UPDATE SET city = excluded.city", "config.station", station_id, city=b.city)

    @app.put("/api/v1/config/retention/{field}", tags=["配置"])
    def set_retention(field: Literal["subject", "unbound", "name", "phone", "id_card", "bank_card", "address", "transcript"], b: RetentionIn, user: User = Depends(require("config.write"))):
        if b.action == "anonymize" and field != "subject":
            raise ApiError(422, "invalid_request", "只有整份档案可以选匿名化")
        return save(user, "INSERT INTO retention_rule VALUES (:k, :days, :act) ON CONFLICT (field) DO UPDATE SET days = excluded.days, action = excluded.action", "config.retention", field, days=b.days, act=b.action)

    @app.put("/api/v1/config/alerts/{action}", tags=["配置"])
    def set_alert(action: Literal["vault.detokenize", "export", "subject.read"], b: AlertRuleIn, user: User = Depends(require("config.write"))):
        return save(user, "INSERT INTO alert_rule VALUES (:k, :threshold, :minutes) ON CONFLICT (action) DO UPDATE SET threshold = excluded.threshold, window_minutes = excluded.window_minutes", "config.alert", action, threshold=b.threshold, minutes=b.window_minutes)

    # ---- 审计
    @app.get("/api/v1/audit/logs", tags=["审计"])
    def logs(after_seq: int = 0, actor: str | None = None, user: User = Depends(require("audit.read"))):
        st = store()
        with st.tx() as c:
            return {"items": st.all(c, "SELECT * FROM audit_log WHERE seq > :a AND (CAST(:u AS text) IS NULL OR actor = :u) ORDER BY seq LIMIT 500", a=after_seq, u=actor)}

    @app.get("/api/v1/audit/verify", tags=["审计"])
    def verify(user: User = Depends(require("audit.read"))):
        st = store()
        with st.tx() as c:
            bad = audit.verify(st, c)
        return {"ok": not bad, "problems": bad}

    @app.get("/api/v1/audit/alerts", tags=["审计"])
    def alerts(user: User = Depends(require("audit.read"))):
        st = store()
        with st.tx() as c:
            return {"items": st.all(c, "SELECT * FROM alert ORDER BY id DESC LIMIT 200")}

    @app.post("/api/v1/jobs/retention", tags=["合规管理"])
    def run_now(user: User = Depends(require("job.run"))):
        return privacy.run_jobs(store())

    @app.get("/healthz", tags=["运维"])
    def health():
        with store().tx() as c:
            store().one(c, "SELECT 1 AS ok")
        return {"status": "ok"}

    return app
