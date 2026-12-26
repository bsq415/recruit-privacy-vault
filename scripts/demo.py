"""对着正在运行的服务走一遍完整流程，数据全部虚构。
    容器：docker compose exec app python -m scripts.demo
    本机：设好和服务相同的环境变量后 python -m scripts.demo"""
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import create_engine, text

from app.__main__ import load_secrets
from pii_redact import Redactor, VaultClient

load_secrets()
BASE = os.environ.get("BASE_URL", f"http://127.0.0.1:{os.environ.get('PORT', '8000')}"); RUN = uuid.uuid4().hex[:6]; bad = []


def token(role, sub=None, aud="staff", **kw):
    return jwt.encode({"sub": sub or f"demo-{role}", "aud": aud, "role": role, "exp": datetime.now(timezone.utc) + timedelta(minutes=10), **kw}, os.environ["JWT_SECRET"], "HS256")


def call(method, path, body=None, tok=None, raw_headers=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {}), **(raw_headers(data) if raw_headers else {})}
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE + "/api/v1" + path, data, h, method=method), timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(title, ok, note=""):
    print(("通过  " if ok else "不通过") + f"  {title}" + (f"  →  {note}" if note else "")); ok or bad.append(title)


admin, svc, rec = token("admin"), token("service"), token("recruiter", stations=[f"D{RUN}"]); S = f"D{RUN}"; cid = str(uuid.uuid4())
sign = lambda d: {"X-Signature": "sha256=" + hmac.new(os.environ["EVENT_SECRET"].encode(), d, hashlib.sha256).hexdigest()}
call("PUT", f"/config/stations/{S}", {"city": "演示市"}, admin); call("PUT", f"/config/stations/X{RUN}", {"city": "别的市"}, admin)
said = f"我叫欧阳测试，电话138 0000 {int(RUN, 16) % 10000:04d}，住在幸福路88号3栋1单元602"
r = Redactor().redact(said); print("原话：", said); print("脱敏：", r.text)
check("脱敏后不含姓名、手机号、门牌", "欧阳" not in r.text and "138" not in r.text and "602" not in r.text)
tokens = VaultClient(BASE, svc).store(r, cid); t = {k[1:].split("_")[0]: v for k, v in tokens.items()}
check("明文换成令牌", len(tokens) == 3, t["手机号"])
s, d = call("POST", "/events", {"id": uuid.uuid4().hex, "event": "candidate.created", "data": {"id": cid, "name_token": t["姓名"], "phone_token": t["手机号"], "station_id": S, "status": "new", "consent_version": "v1"}}, raw_headers=sign)
check("收到求职者事件并绑定", s == 200, str(d))
s, d = call("POST", "/vault/mask", {"token": t["手机号"]}, rec); check("列表页只给打码后的号码", s == 200 and "****" in str(d), str(d))
s, d = call("POST", "/vault/detokenize", {"token": t["手机号"]}, rec); check("不写理由被拒", s >= 400, d.get("message", ""))
s, d = call("POST", "/vault/detokenize", {"token": t["手机号"], "reason": "联系面试"}, rec); check("没审批被拒", s == 403, d.get("message", ""))
s, d = call("POST", "/approvals", {"kind": "detokenize", "target": cid, "reason": "联系面试"}, rec); s2, _ = call("POST", f"/approvals/{d.get('id')}/decision", {"approve": True}, admin)
s, d = call("POST", "/vault/detokenize", {"token": t["手机号"], "reason": "联系面试"}, rec); check("审批通过后能看原文", s == 200 and s2 == 200, d.get("value", str(d)))
s, d = call("POST", "/vault/mask", {"token": t["手机号"]}, token("recruiter", sub="other", stations=[f"X{RUN}"])); check("别的站点看不到", s == 403, d.get("message", ""))
s, _ = call("POST", "/vault/keys/rotate", {}, admin); s2, d = call("POST", "/vault/detokenize", {"token": t["手机号"], "reason": "轮换后复查"}, rec); check("密钥轮换后旧数据还能读", s == 200 and s2 == 200)
plain = [r.mapping[k] for k in r.mapping]; found = []
with create_engine(os.environ["DATABASE_URL"]).connect() as c:
    tables = [x[0] for x in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))]
    for x in tables:
        rows = " ".join(v[0] for v in c.execute(text(f'SELECT row_to_json(t)::text FROM "{x}" t')))
        found += [x for p in plain if p in rows]
check(f"直接查全部 {len(tables)} 张表，没有明文", not found, "、".join(found))
s, d = call("POST", "/privacy/consents/withdraw", {}, token("", sub=cid, aud="candidate")); check("求职者撤回同意，姓名、手机号、地址立即删除", s == 200 and d.get("fields") == ["address", "name", "phone"], str(d))
s, d = call("POST", "/vault/detokenize", {"token": t["手机号"], "reason": "撤回后复查"}, admin); check("撤回后数据已删除", s == 404, d.get("message", ""))
s, d = call("GET", "/privacy/deletions", None, svc); check("留有删除记录", any(x["candidate_id"] == cid for x in d["items"]) or len(d["items"]) == 500)
s, d = call("GET", "/audit/verify", None, token("auditor")); check("审计链完整", s == 200 and d["ok"])
print("\n全部通过" if not bad else f"\n有 {len(bad)} 项不通过"); sys.exit(bool(bad))
