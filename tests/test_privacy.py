"""验收 5：保留期、匿名化、撤回同意、未成年人、权利请求。"""
import uuid
from datetime import datetime, timezone


def left(a, cid):
    with a.st.tx() as c:
        return a.st.one(c, "SELECT count(*) AS n FROM vault_item WHERE candidate_id = :i", i=cid)["n"]


def log(a, cid):
    return [x for x in a.get("/privacy/deletions", a.headers("service")).json()["items"] if x["candidate_id"] == cid]


def jobs(a):
    r = a.post("/jobs/retention", a.headers("admin")); assert r.status_code == 200, r.text
    return r.json()


def test_unhired_anonymized_after_90_days(a, forward):
    cid, _, p, _ = a.person(status="rejected")
    forward(days=89); jobs(a); assert left(a, cid) == 2
    forward(days=90, minutes=1); assert jobs(a)["expired"] == 1 and left(a, cid) == 0
    with a.st.tx() as c:
        s = a.st.one(c, "SELECT * FROM subject WHERE candidate_id = :i", i=cid)
    assert s["anonymized_at"] and s["birth_ym"] is None and s["station_id"] == "S1"          # 留一行供统计
    assert [(x["action"], x["reason"], x["fields"]) for x in log(a, cid)] == [("anonymize", "保留期已到", "name,phone,subject")]
    assert jobs(a)["expired"] == 0                                                            # 重复执行没有副作用


def test_unhired_deleted_when_rule_says_delete(a, forward):
    a.put("/config/retention/subject", a.headers("admin"), {"days": 10, "action": "delete"}); cid, *_ = a.person()
    forward(days=11); jobs(a)
    with a.st.tx() as c:
        assert not a.st.one(c, "SELECT 1 FROM subject WHERE candidate_id = :i", i=cid)


def test_hired_kept_but_transcript_removed_after_30_days(a, forward):
    t = a.post("/vault/tokenize", a.headers("service"), {"type": "transcript", "value": "求职者：想报名"}).json()["token"]
    cid, *_ = a.person(status="hired", other_tokens=[t]); assert left(a, cid) == 3
    forward(days=29); jobs(a); assert left(a, cid) == 3
    forward(days=31); assert jobs(a)["fields"] == 1 and left(a, cid) == 2
    forward(days=400); jobs(a); assert left(a, cid) == 2


def test_explicit_retention_until_wins(a, forward):
    cid, *_ = a.person(retention_until=datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()); jobs(a); assert left(a, cid) == 0


def test_unbound_tokens_removed(a, forward):
    a.post("/vault/tokenize", a.headers("service"), {"type": "phone", "value": "13800000001"})
    forward(days=6); assert jobs(a)["unbound"] == 0
    forward(days=8); assert jobs(a)["unbound"] == 1


def test_withdraw_deletes_immediately(a):
    cid, _, p, _ = a.person(); me = a.headers("recruiter", stations=["S1"]); a.approve(me, "detokenize", cid)
    r = a.post("/privacy/consents/withdraw", a.headers("x", cid, "candidate"))
    assert r.json() == {"status": "erased", "fields": ["name", "phone"]} and left(a, cid) == 0
    assert a.post("/vault/detokenize", me, {"token": p, "reason": "核对"}).status_code == 403
    assert log(a, cid)[0]["reason"] == "撤回同意"
    with a.st.tx() as c:
        assert a.st.one(c, "SELECT withdrawn_at FROM consent WHERE candidate_id = :i", i=cid)["withdrawn_at"]
    assert a.event("candidate.updated", {"id": cid, "station_id": "S1", "status": "complete"}).json() == {"status": "erased"}      # 迟到的事件不会让数据复活
    assert a.post("/vault/tokenize", a.headers("service"), {"type": "phone", "value": "13800000001", "candidate_id": cid}).status_code == 409


def test_minor_deleted_at_once(a):
    y = datetime.now().year - 16
    cid, *_, status = a.person(birth_ym=f"{y}-05"); assert status == "minor_erased" and left(a, cid) == 0
    assert log(a, cid)[0]["reason"] == "未成年人信息"


def test_minor_flagged_later_deleted_by_job(a):
    cid, *_ = a.person()
    with a.st.tx() as c:
        a.st.run(c, "UPDATE subject SET birth_ym = :b WHERE candidate_id = :i", b=f"{datetime.now().year - 15}-01", i=cid)
    assert jobs(a)["minor"] == 1 and left(a, cid) == 0


def test_adult_birthday_month_boundary():
    from app.privacy import is_minor
    now = datetime(2026, 5, 20)
    assert is_minor("2008-06", now) and is_minor("2008-05", now) and not is_minor("2008-04", now)


def test_rights_requests(a, forward):
    cid, n, p, _ = a.person(phone="13800000001"); who = a.headers("x", cid, "candidate"); ops = a.headers("ops", cities=["甲市"])
    ask = lambda **b: a.post("/privacy/requests", who, b).json()["id"]
    done = lambda i: a.post(f"/privacy/requests/{i}/complete", ops)
    res = lambda i: a.get(f"/privacy/requests/{i}/result", who).json()
    i = ask(kind="correct", field="phone", value="13800000002"); assert res(i)["status"] == "open"; assert done(i).status_code == 200 and done(i).status_code == 409
    i = ask(kind="view"); assert "data" not in res(i); done(i)
    assert [x["value"] for x in res(i)["data"]["items"]] == ["欧**", "138****0002"]
    i = ask(kind="copy"); done(i); assert [x["value"] for x in res(i)["data"]["items"]] == ["欧阳测试", "13800000002"]
    other = a.headers("x", str(uuid.uuid4()), "candidate"); assert a.get(f"/privacy/requests/{i}/result", other).status_code == 404
    i = ask(kind="delete"); forward(days=16)
    ops = a.headers("ops", cities=["甲市"], minutes=60 * 24 * 30); late = a.get("/privacy/requests?overdue=true", ops).json()["items"]
    assert [(x["id"], x["overdue"]) for x in late] == [(i, True)]
    assert done(i).status_code == 200 and left(a, cid) == 0
