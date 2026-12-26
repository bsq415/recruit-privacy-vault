"""验收 8：对照「共用接口契约 v1」。"""
import json
from pathlib import Path

SPEC = Path(__file__).parents[1] / "docs" / "openapi.json"


def test_openapi_file_is_current(a):
    assert json.loads(SPEC.read_text(encoding="utf-8")) == a.c.get("/openapi.json").json(), "先运行 python -m scripts.export_openapi"


def test_contract_shapes(a):
    d = a.c.get("/openapi.json").json(); sch = d["components"]["schemas"]
    assert all(p.startswith("/api/v1/") or p == "/healthz" for p in d["paths"])
    ref = lambda path, part: sch[(part["requestBody"] if path == "req" else part["responses"]["200"])["content"]["application/json"]["schema"]["$ref"].split("/")[-1]]
    tok, det = d["paths"]["/api/v1/vault/tokenize"]["post"], d["paths"]["/api/v1/vault/detokenize"]["post"]
    assert set(ref("req", tok)["required"]) == {"type", "value"} and set(ref("res", tok)["properties"]) == {"token"}
    assert set(ref("req", det)["properties"]) == {"token", "reason"}
    assert set(sch["ErrorOut"]["required"]) == {"code", "message"}


def test_all_errors_use_contract_body(a):
    adm = a.headers("admin")
    for r in (a.get("/nope", adm), a.get("/audit/logs", {}), a.req("DELETE", "/audit/logs", adm), a.post("/vault/tokenize", adm, {}), a.post("/vault/detokenize", adm, {"token": "tok_phone_none", "reason": "x"})):
        assert r.status_code >= 400 and set(r.json()) == {"code", "message"}, r.text


def test_all_contract_events_accepted(a):
    import uuid
    for e in ("candidate.created", "candidate.updated", "candidate.completed", "booking.created", "booking.cancelled", "handoff.requested"):
        assert a.event(e, {"id": str(uuid.uuid4()), "station_id": "S1", "job_type": "fulltime", "has_ebike": None, "area_text": "某街道"}).status_code == 200
