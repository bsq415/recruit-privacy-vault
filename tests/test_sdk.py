"""任务 1、3 会用到的客户端：脱敏 → 存令牌 → 受控回填 → 撤回后全部删除。"""
import uuid

import pytest

from pii_redact import Redactor, VaultClient
from pii_redact.client import VaultError


def client(a, who, monkeypatch):
    v = VaultClient("http://vault", "x")

    def post(path, body):
        r = a.post(path, who, body)
        if r.status_code >= 400:
            raise VaultError(r.status_code, r.json()["code"], r.json()["message"])
        return r.json()
    monkeypatch.setattr(v, "_post", post)
    return v


def test_redact_store_restore_withdraw(a, monkeypatch):
    cid = str(uuid.uuid4()); said = "我叫欧阳测试，电话138 0000 0001，住在幸福路88号3栋1单元602"; r = Redactor().redact(said)
    t = client(a, a.headers("service"), monkeypatch).store(r, cid); assert set(t) == {"〔姓名_1〕", "〔手机号_1〕", "〔地址_1〕"}
    assert a.event("candidate.created", {"id": cid, "name_token": t["〔姓名_1〕"], "phone_token": t["〔手机号_1〕"], "station_id": "S1", "status": "new"}).status_code == 200
    me = a.headers("recruiter", stations=["S1"]); v = client(a, me, monkeypatch)
    with pytest.raises(VaultError) as e:
        v.restore(r.text, t, "联系面试")
    assert e.value.code == "approval_required"
    a.approve(me, "detokenize", cid); assert v.restore(r.text, t, "联系面试") == said
    d = a.post("/privacy/consents/withdraw", a.headers("x", cid, "candidate")).json(); assert d["fields"] == ["address", "name", "phone"]
    with a.st.tx() as c:
        assert a.st.one(c, "SELECT count(*) AS n FROM vault_item")["n"] == 0
