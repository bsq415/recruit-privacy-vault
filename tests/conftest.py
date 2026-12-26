import itertools
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app import clock
from app.main import create_app

ROOT = Path(__file__).parents[1]
JWT_SECRET, EVENT_SECRET = "test-only-jwt-secret-" + "x" * 32, "test-only-event-secret-" + "y" * 32
_n = itertools.count()


@pytest.fixture(scope="session")
def server():
    """默认连 scripts.dev_db 起的本机测试库；容器里用 TEST_DATABASE_URL 指向 PostgreSQL 16。"""
    return os.environ.get("TEST_DATABASE_URL", "postgresql+pg8000://postgres@127.0.0.1:55432/postgres")


@pytest.fixture
def db_url(server):
    name = f"t{os.getpid()}_{next(_n)}"; admin = create_engine(server, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name}"))
    yield str(admin.url.set(database=name).render_as_string(hide_password=False))
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
    admin.dispose()


class Api:
    """测试用的小客户端：a.as_("recruiter", stations=["S1"]).post(...)"""

    def __init__(self, client):
        self.c = client

    def headers(self, role, sub=None, aud="staff", minutes=60, secret=JWT_SECRET, **claims):
        t = {"sub": sub or f"u-{role}", "aud": aud, "role": role, "exp": datetime.now(timezone.utc) + timedelta(minutes=minutes), **claims}
        return {"Authorization": "Bearer " + jwt.encode(t, secret, "HS256")}

    def req(self, method, path, who, body=None, **kw):
        return self.c.request(method, "/api/v1" + path, json=body, headers=who, **kw)

    def post(self, path, who, body=None):
        return self.req("POST", path, who, body)

    def get(self, path, who):
        return self.req("GET", path, who)

    def put(self, path, who, body):
        return self.req("PUT", path, who, body)

    def event(self, name, data, id_=None, secret=EVENT_SECRET):
        import hashlib, hmac, json
        raw = json.dumps({"id": id_ or uuid.uuid4().hex, "event": name, "data": data}).encode()
        return self.c.post("/api/v1/events", content=raw, headers={"Content-Type": "application/json", "X-Signature": "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()})

    # ---- 场景
    def person(self, station="S1", name="欧阳测试", phone="13800000001", **data):
        cid = str(uuid.uuid4()); svc = self.headers("service")
        n = self.post("/vault/tokenize", svc, {"type": "name", "value": name}).json()["token"]
        p = self.post("/vault/tokenize", svc, {"type": "phone", "value": phone}).json()["token"]
        r = self.event("candidate.created", {"id": cid, "name_token": n, "phone_token": p, "station_id": station, "status": "new", "consent_version": "v1", **data})
        assert r.status_code == 200, r.text
        return cid, n, p, r.json()["status"]

    def approve(self, who, kind, target, boss=None):
        i = self.post("/approvals", who, {"kind": kind, "target": target, "reason": "联系面试"}).json()["id"]
        r = self.post(f"/approvals/{i}/decision", boss or self.headers("admin", "boss"), {"approve": True})
        assert r.status_code == 200, r.text
        return i


@pytest.fixture
def a(db_url, tmp_path, monkeypatch):
    for k, v in {"DATABASE_URL": db_url, "JWT_SECRET": JWT_SECRET, "EVENT_SECRET": EVENT_SECRET, "KMS": "local", "KMS_FILE": str(tmp_path / "kek.json"), "ANCHOR_FILE": str(tmp_path / "anchor.jsonl"), "JOB_INTERVAL_SECONDS": "0"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(clock, "offset", timedelta(0))
    app = create_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        api = Api(c); api.st = app.state.st; api.db_url = db_url; admin = api.headers("admin")
        for s, city in (("S1", "甲市"), ("S2", "甲市"), ("S9", "乙市")):
            assert api.put(f"/config/stations/{s}", admin, {"city": city}).status_code == 200
        yield api


@pytest.fixture
def forward(monkeypatch):
    return lambda **kw: monkeypatch.setattr(clock, "offset", timedelta(**kw))
