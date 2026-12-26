"""攻击自测：站在攻击者的位置打正在运行的服务，数据全部虚构。只对自己的测试环境用。
    容器：docker compose exec app python -m scripts.probe"""
import base64
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import create_engine, text

from app.__main__ import load_secrets

load_secrets()
BASE = os.environ.get("BASE_URL", f"http://127.0.0.1:{os.environ.get('PORT', '8000')}"); RUN = uuid.uuid4().hex[:6]; A, B = f"A{RUN}", f"B{RUN}"; bad = []; seen = []
DB = create_engine(os.environ["DATABASE_URL"])


def tok(role, sub=None, aud="staff", secret=None, minutes=10, **kw):
    return jwt.encode({"sub": sub or f"p-{role}", "aud": aud, "role": role, "exp": datetime.now(timezone.utc) + timedelta(minutes=minutes), **kw}, secret or os.environ["JWT_SECRET"], "HS256")


def raw(method, path, data=None, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE + path, data, headers or {}, method=method), timeout=30) as r:
            s, b = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        s = e.code
        try:
            b = e.read().decode()
        except ConnectionError:                                              # 超大请求：服务端回了状态码就断开，不再读完
            b = ""
    except (ConnectionError, urllib.error.URLError):
        s, b = 0, ""                                                         # 连状态码都没收到就被断开
    seen.append(s); return s, b


def call(method, path, body=None, t=None):
    s, b = raw(method, "/api/v1" + path, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json", **({"Authorization": "Bearer " + t} if t else {})})
    return s, json.loads(b)


def event(data, name="candidate.created", id_=None, secret=None):
    d = json.dumps({"id": id_ or uuid.uuid4().hex, "event": name, "data": data}).encode()
    s, b = raw("POST", "/api/v1/events", d, {"Content-Type": "application/json", "X-Signature": "sha256=" + hmac.new((secret or os.environ["EVENT_SECRET"]).encode(), d, hashlib.sha256).hexdigest()}); return s, json.loads(b)


def check(n, title, ok, note=""):
    print(f"{n:>2} {'挡住了' if ok else '被攻破'}  {title}" + (f"（{note}）" if note else ""), flush=True); ok or bad.append(title)


def person(station):
    c = str(uuid.uuid4()); n, p = (call("POST", "/vault/tokenize", {"type": k, "value": v}, svc)[1]["token"] for k, v in (("name", "欧阳靶子"), ("phone", "13700000007")))
    assert event({"id": c, "name_token": n, "phone_token": p, "station_id": station, "status": "new", "consent_version": "v1"})[0] == 200; return c, n, p


def count(sql, **kw):
    with DB.connect() as c:
        return c.execute(text(sql), kw).scalar()


admin, svc = tok("admin"), tok("service"); ra, rb = tok("recruiter", "ra", stations=[A]), tok("recruiter", "rb", stations=[B])
for s, city in ((A, "甲市"), (B, "乙市")):
    assert call("PUT", f"/config/stations/{s}", {"city": city}, admin)[0] == 200
ca, na, pa = person(A); cb, nb, pb = person(B); pool = ThreadPoolExecutor(12)

b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode(); none = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": "x", "role": "admin", "aud": "staff", "exp": 9999999999}) + "."
check(1, "伪造登录：无签名、错密钥、过期、拿求职者令牌冒充员工", all(call("GET", "/audit/logs", None, t)[0] == 401 for t in (none, tok("admin", secret="z" * 40), tok("admin", minutes=-1), tok("admin", aud="candidate"))))
low = [("PUT", f"/config/stations/{A}", {"city": "丙市"}), ("POST", "/vault/keys/rotate", {}), ("GET", "/audit/logs", None), ("POST", "/jobs/retention", {}), ("POST", "/exports", {"station_id": A, "reason": "x"})]
check(2, "低权限账号调用管理接口", all(call(m, p, b, ra)[0] == 403 for m, p, b in low))
check(3, "乙站专员用甲站的令牌看打码、看原文、申请审批", all(call("POST", p, b, rb)[0] == 403 for p, b in (("/vault/mask", {"token": pa}), ("/vault/detokenize", {"token": pa, "reason": "x"}), ("/approvals", {"kind": "detokenize", "target": ca, "reason": "核对"}))))
s, _ = call("POST", "/vault/tokenize", {"type": "phone", "value": "13700000666", "candidate_id": ca}, rb)
check(4, "乙站专员往甲站求职者档案里塞假号码", s == 403, f"返回 {s}")
x, y = call("POST", "/vault/mask", {"token": pa}, rb), call("POST", "/vault/mask", {"token": "tok_phone_doesnotexist0000"}, rb); check(5, "用返回差异试探某个令牌是否存在", x == y)
sa, sb = tok("", ca, "candidate"), tok("", cb, "candidate"); _, r = call("POST", "/privacy/requests", {"kind": "copy"}, sa); check(6, "求职者查看别人的权利请求", call("GET", f"/privacy/requests/{r['id']}/result", None, sb)[0] == 404)
inj = ["' OR '1'='1", "x'; DROP TABLE audit_log; --", "%' UNION SELECT token FROM vault_item --", "\\'", "${jndi:ldap://x}", "../../etc/passwd"]
rs = [call("GET", f"/subjects?station_id={urllib.parse.quote(i)}", None, admin) for i in inj] + [call("GET", f"/audit/logs?actor={urllib.parse.quote(i)}", None, admin) for i in inj] + [call("PUT", f"/config/stations/{urllib.parse.quote(i, safe='')}", {"city": i}, ra) for i in inj]
check(7, "SQL 注入、路径穿越等 18 个请求", all(s in (200, 403, 404, 422) for s, _ in rs) and not any(d.get("items") for _, d in rs) and count("SELECT count(*) FROM audit_log") > 0)
H = {"Content-Type": "application/json", "Authorization": "Bearer " + svc}; junk = [b"{", b"[" * 50000, b'{"type":"phone","value":"' + b"1" * 200000 + b'"}', b'{"type":"phone","value":null}', b"\xff\xfe", b'{"type":"phone","value":"13711112222","extra":1}', b'{"type":"phone","value":"\\u0000"}', b'{"type":"phone","value":"\\ud800"}']
rs = [raw("POST", "/api/v1/vault/tokenize", j, H) for j in junk]; check(8, "残缺、超深嵌套、超大、非法编码的请求体", all(400 <= s < 500 or (s == 0 and i == 2) for i, (s, _) in enumerate(rs[:6])) and all(s < 500 for s, _ in rs) and not any("13711112222" in b for _, b in rs), "返回 " + " ".join(str(s) for s, _ in rs))
_, ap = call("POST", "/approvals", {"kind": "detokenize", "target": ca, "reason": "核对"}, admin); s1, _ = call("POST", f"/approvals/{ap['id']}/decision", {"approve": True}, admin)
rs = list(pool.map(lambda i: call("POST", f"/approvals/{ap['id']}/decision", {"approve": i % 2 == 0}, tok("ops", f"boss{i}", cities=["甲市"]))[0], range(10))); check(9, "自己批自己；10 人同时抢着审批同一单", s1 == 403 and rs.count(200) == 1, f"只有 {rs.count(200)} 个成功")
before = count("SELECT count(*) FROM audit_log"); list(pool.map(lambda i: call("POST", "/vault/tokenize", {"type": "phone", "value": "13700000008"}, svc), range(60))); _, v = call("GET", "/audit/verify", None, tok("auditor"))
check(10, "60 个并发请求把审计链冲断", v["ok"] and count("SELECT count(*) FROM audit_log") - before >= 60)
d = {"id": ca, "station_id": A, "status": "new"}; e = uuid.uuid4().hex; check(11, "伪造事件签名、重放旧事件、把别人的令牌绑到自己名下", event(d, secret="w" * 40)[0] == 401 and event(d, id_=e)[1]["status"] == "ok" and event(d, id_=e)[1]["status"] == "duplicate" and event({**d, "phone_token": pb})[0] == 409)
left = 0
for _ in range(12):                                                         # 撤回的同一瞬间还在写入
    c, *_ = person(A); f = [pool.submit(call, "POST", "/vault/tokenize", {"type": "address", "value": "幸福路1号", "candidate_id": c}, svc) for _ in range(5)] + [pool.submit(call, "POST", "/privacy/consents/withdraw", {}, tok("", c, "candidate"))] + [pool.submit(call, "POST", "/vault/tokenize", {"type": "address", "value": "幸福路1号", "candidate_id": c}, svc) for _ in range(4)]
    [x.result() for x in f]; left += count("SELECT count(*) FROM vault_item WHERE candidate_id = CAST(:c AS uuid)", c=c)
check(12, "撤回同意的同时并发写入，想留下漏删的数据（12 轮）", left == 0, f"残留 {left} 条")
check(13, "删除后用迟到的事件让数据复活", event({"id": c, "station_id": A, "status": "complete"}, "candidate.updated")[1]["status"] == "erased")
check(14, "全程没有打出服务端错误", not [s for s in seen if s >= 500], f"共 {len(seen)} 个请求，其中 5xx {len([s for s in seen if s >= 500])} 个")
_, v = call("GET", "/audit/verify", None, tok("auditor")); check(15, "攻击之后审计链仍完整", v["ok"])
print("\n全部挡住" if not bad else f"\n有 {len(bad)} 项被攻破：" + "；".join(bad)); sys.exit(bool(bad))
