"""OWASP 自测里能自动化的部分。"""
import logging
import re

ROUTES = lambda a: [(m, r.path) for r in a.c.app.routes if r.path.startswith("/api/v1") for m in r.methods - {"HEAD", "OPTIONS"}]
fill = lambda p: re.sub(r"\{(\w+)\}", lambda m: "11111111-1111-4111-8111-111111111111" if m[1].endswith("_id") else "subject", p)


def test_every_route_needs_login(a):
    rs = ROUTES(a); assert len(rs) >= 20
    for m, p in rs:
        assert a.c.request(m, fill(p), json={}).status_code == 401, (m, p)


def test_candidate_token_cannot_reach_staff_routes(a):
    who = a.headers("admin", aud="candidate")
    for m, p in ROUTES(a):
        if not re.search(r"/privacy/(consents|requests)|/events", p):
            assert a.c.request(m, fill(p), json={}, headers=who).status_code == 401, (m, p)


def test_security_headers_even_on_errors(a):
    for r in (a.c.get("/healthz"), a.c.get("/api/v1/nope"), a.c.get("/api/v1/audit/logs")):
        assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"


def test_logs_never_contain_plaintext(a, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG); cid, n, p, _ = a.person(name="欧阳日志", phone="13900000009"); adm = a.headers("admin")
    a.approve(adm, "detokenize", cid, a.headers("ops", "boss2", cities=["甲市"]))
    assert a.post("/vault/detokenize", adm, {"token": p, "reason": "核对欧阳日志 13900000009"}).json()["value"] == "13900000009"
    monkeypatch.setattr(a.st, "open", lambda *x, **k: (_ for _ in ()).throw(RuntimeError("13900000009")))      # 出错信息里带明文也不能进日志
    assert a.post("/vault/detokenize", adm, {"token": p, "reason": "核对"}).status_code == 500
    assert "13900000009" not in caplog.text and "欧阳日志" not in caplog.text


def test_missing_secret_refuses_to_start(monkeypatch):
    import pytest
    from app.settings import Settings
    monkeypatch.setenv("DATABASE_URL", "x"); monkeypatch.setenv("JWT_SECRET", "short"); monkeypatch.setenv("EVENT_SECRET", "y" * 40)
    with pytest.raises(RuntimeError):
        Settings()
