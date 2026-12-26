"""攻击自测里打出来的问题，各留一条用例防止再犯。"""
from concurrent.futures import ThreadPoolExecutor


def test_cannot_write_into_another_stations_candidate(a):
    cid, *_ = a.person(station="S1"); body = {"type": "phone", "value": "13700000666", "candidate_id": cid}
    assert a.post("/vault/tokenize", a.headers("recruiter", "x", stations=["S9"]), body).json()["code"] == "out_of_scope"
    assert a.post("/vault/tokenize", a.headers("recruiter", "y", stations=["S1"]), body).status_code == 200


def test_nothing_survives_withdraw_under_concurrent_writes(a):
    svc = a.headers("service")
    with ThreadPoolExecutor(8) as pool:
        for _ in range(5):
            cid, *_ = a.person(); w = lambda: a.post("/vault/tokenize", svc, {"type": "address", "value": "幸福路1号", "candidate_id": cid})
            f = [pool.submit(w) for _ in range(4)] + [pool.submit(a.post, "/privacy/consents/withdraw", a.headers("x", cid, "candidate"))] + [pool.submit(w) for _ in range(3)]
            assert {x.result().status_code for x in f} <= {200, 409}
            with a.st.tx() as c:
                assert a.st.one(c, "SELECT count(*) AS n FROM vault_item WHERE candidate_id = CAST(:i AS uuid)", i=cid)["n"] == 0


def test_export_reason_is_scrubbed_in_audit(a):
    a.person(name="欧阳导出"); me = a.headers("station_manager", stations=["S1"]); a.approve(me, "export", "S1")
    assert a.post("/exports", me, {"station_id": "S1", "reason": "给欧阳导出补资料"}).status_code == 200
    assert "欧阳导出" not in str(a.get("/audit/logs", a.headers("auditor")).json())


def test_withdraw_before_profile_exists_still_blocks_revival(a):
    import uuid
    cid = str(uuid.uuid4()); assert a.post("/vault/tokenize", a.headers("service"), {"type": "phone", "value": "13800000001", "candidate_id": cid}).status_code == 200
    assert a.post("/privacy/consents/withdraw", a.headers("x", cid, "candidate"), {}).json()["fields"] == ["phone"]
    assert a.event("candidate.created", {"id": cid, "station_id": "S1", "status": "new"}).json()["status"] == "erased"
