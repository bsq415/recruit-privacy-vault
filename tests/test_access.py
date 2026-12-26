"""验收 6：每个角色、每种越权；审批；令牌与输入安全。"""
import base64
import json

import pytest

SCOPED = {"recruiter": {"stations": ["S1"]}, "station_manager": {"stations": ["S1"]}, "ops": {"cities": ["甲市"]}}


@pytest.mark.parametrize("role", SCOPED)
def test_scoped_roles_cannot_reach_other_city(a, role):
    mine, _, p1, _ = a.person("S1"); far, _, p9, _ = a.person("S9"); me = a.headers(role, **SCOPED[role])
    assert a.get("/subjects?station_id=S1", me).status_code == 200 and a.post("/vault/mask", me, {"token": p1}).status_code == 200
    for r in (a.get("/subjects?station_id=S9", me), a.post("/vault/mask", me, {"token": p9}), a.post("/vault/detokenize", me, {"token": p9, "reason": "看看"}),
              a.post("/approvals", me, {"kind": "detokenize", "target": far, "reason": "看看"})):
        assert r.status_code == 403 and r.json()["code"] == "out_of_scope"


@pytest.mark.parametrize("role,s2", [("recruiter", 403), ("station_manager", 403), ("ops", 200)])
def test_same_city_other_station(a, role, s2):
    a.person("S2"); assert a.get("/subjects?station_id=S2", a.headers(role, **SCOPED[role])).status_code == s2


def test_admin_sees_all_auditor_and_service_see_none(a):
    _, _, p, _ = a.person("S9")
    assert a.get("/subjects?station_id=S9", a.headers("admin")).status_code == 200
    for role in ("auditor", "service"):
        assert a.get("/subjects?station_id=S9", a.headers(role, cities=["乙市"], stations=["S9"])).json()["code"] == "forbidden"
        assert a.post("/vault/mask", a.headers(role, stations=["S9"]), {"token": p}).json()["code"] == "forbidden"
    assert a.get("/audit/logs", a.headers("auditor")).status_code == 200


# 每个角色对每类操作：True 表示能过权限这一关
MATRIX = {
    ("GET", "/audit/logs", None): {"admin", "auditor"}, ("GET", "/audit/verify", None): {"admin", "auditor"}, ("GET", "/audit/alerts", None): {"admin", "auditor"},
    ("PUT", "/config/retention/transcript", '{"days": 30}'): {"admin"}, ("POST", "/vault/keys/rotate", None): {"admin"}, ("POST", "/jobs/retention", None): {"admin"},
    ("GET", "/privacy/requests", None): {"admin", "ops"}, ("GET", "/privacy/deletions", None): {"admin", "auditor", "service"},
    ("POST", "/vault/tokenize", '{"type": "phone", "value": "13800000001"}'): {"admin", "recruiter", "service"},
    ("POST", "/exports", '{"station_id": "S1", "reason": "交接"}'): {"admin", "ops", "station_manager"},
    ("GET", "/subjects?station_id=S1", None): {"admin", "ops", "station_manager", "recruiter"},
}


@pytest.mark.parametrize("op", MATRIX, ids=lambda o: o[0] + o[1])
def test_role_matrix(a, op):
    m, path, body = op
    for role in ("recruiter", "station_manager", "ops", "admin", "auditor", "service"):
        r = a.req(m, path, a.headers(role, stations=["S1"], cities=["甲市"]), body and json.loads(body))
        assert (r.json().get("code") != "forbidden") == (role in MATRIX[op]), f"{role} {path} {r.status_code}"
    assert a.req(m, path, {}, body and json.loads(body)).status_code == 401


def test_view_needs_approval_and_it_expires(a, forward):
    cid, _, p, _ = a.person(); me = a.headers("recruiter", stations=["S1"], minutes=600); look = lambda: a.post("/vault/detokenize", me, {"token": p, "reason": "约面试"})
    assert look().json()["code"] == "approval_required"
    a.approve(me, "detokenize", cid, a.headers("station_manager", stations=["S1"])); assert look().status_code == 200
    other = a.headers("recruiter", "u2", stations=["S1"]); assert a.post("/vault/detokenize", other, {"token": p, "reason": "约面试"}).json()["code"] == "approval_required"      # 审批只对申请人有效
    forward(minutes=31); assert look().json()["code"] == "approval_required"


def test_cannot_approve_own_or_far_requests(a):
    cid, *_ = a.person(); adm = a.headers("admin"); i = a.post("/approvals", adm, {"kind": "detokenize", "target": cid, "reason": "核对"}).json()["id"]
    assert a.post(f"/approvals/{i}/decision", adm, {"approve": True}).json()["code"] == "self_approval"
    assert a.post(f"/approvals/{i}/decision", a.headers("station_manager", stations=["S9"]), {"approve": True}).json()["code"] == "out_of_scope"
    boss = a.headers("ops", cities=["甲市"]); assert a.post(f"/approvals/{i}/decision", boss, {"approve": False}).json()["status"] == "rejected"
    assert a.post(f"/approvals/{i}/decision", boss, {"approve": True}).status_code == 409


def test_export_needs_reason_and_approval(a):
    a.person(phone="13800000001"); me = a.headers("station_manager", stations=["S1"]); go = lambda **k: a.post("/exports", me, {"station_id": "S1", **k})
    assert go().json()["code"] == "reason_required" and go(reason="交接").json()["code"] == "approval_required"
    a.approve(me, "export", "S1"); assert go(reason="交接").json()["items"][0]["phone"] == "13800000001"


def test_bad_tokens_rejected(a):
    b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    none = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": "x", "role": "admin", "aud": "staff", "exp": 9999999999}) + "."
    for h in ({"Authorization": "Bearer " + none}, a.headers("admin", secret="z" * 40), a.headers("admin", minutes=-1), a.headers("admin", aud="candidate"), {"Authorization": "Bearer x"}):
        assert a.get("/audit/logs", h).status_code == 401
    assert a.get("/audit/logs", a.headers("root")).status_code == 403


def test_errors_do_not_echo_input(a):
    r = a.post("/vault/tokenize", a.headers("service"), {"type": "phone", "value": {"secret": "13800000001"}, "x": "欧阳测试"})
    assert r.status_code == 422 and set(r.json()) == {"code", "message"} and "13800000001" not in r.text and "欧阳测试" not in r.text


def test_sql_injection_is_inert(a):
    a.person(); adm = a.headers("admin"); bad = "S1' OR '1'='1"
    assert a.get(f"/subjects?station_id={bad}", adm).json()["code"] == "not_found"
    assert a.get("/audit/logs?actor=x' OR 1=1 --", adm).json()["items"] == []


def test_oversized_body(a):
    assert a.post("/vault/tokenize", a.headers("service"), {"type": "transcript", "value": "字" * 60000}).status_code == 413


def test_event_signature_and_replay(a):
    d = {"id": "11111111-1111-4111-8111-111111111111", "station_id": "S1", "status": "new"}
    assert a.event("candidate.created", d, secret="w" * 40).status_code == 401
    assert a.event("candidate.created", d, id_="evt-00000001").json()["status"] == "ok" and a.event("candidate.created", d, id_="evt-00000001").json()["status"] == "duplicate"
    _, _, p, _ = a.person(); assert a.event("candidate.updated", {**d, "phone_token": p}).json()["code"] == "token_conflict"      # 不能把别人的令牌绑到自己名下
