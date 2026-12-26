"""验收 1、3：保险箱、密钥轮换、查看明文的权限与理由。"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from sqlalchemy import text

from app.kms import VaultKMS


def dump(a):
    """把所有表的所有列转成文本，直接在数据库里查，不经过接口。"""
    with a.st.tx() as c:
        tables = [r["t"] for r in a.st.all(c, "SELECT table_name AS t FROM information_schema.tables WHERE table_schema = 'public'")]
        return {t: "\n".join(r[0] for r in c.execute(text(f'SELECT row_to_json(x)::text FROM "{t}" x'))) for t in tables}


def test_tokenize_detokenize_contract(a):
    cid, n, p, _ = a.person(name="欧阳测试", phone="13800000001")
    me = a.headers("recruiter", stations=["S1"]); a.approve(me, "detokenize", cid)
    for t, v in ((n, "欧阳测试"), (p, "13800000001")):
        r = a.post("/vault/detokenize", me, {"token": t, "reason": "电话约面试"})
        assert r.status_code == 200 and r.json() == {"value": v}


def test_mask_formats(a):
    _, n, p, _ = a.person(name="王测试", phone="138 0000 8000"); me = a.headers("recruiter", stations=["S1"])
    assert a.post("/vault/mask", me, {"token": p}).json() == {"masked": "138****8000"}
    assert a.post("/vault/mask", me, {"token": n}).json() == {"masked": "王**"}


def test_no_plaintext_in_database(a):
    cid, n, p, _ = a.person(name="欧阳测试", phone="13800000001")
    me = a.headers("recruiter", stations=["S1"])
    a.post("/approvals", me, {"kind": "detokenize", "target": cid, "reason": "给欧阳测试打 13800000001"})      # 理由里夹带个人信息
    a.post("/vault/detokenize", me, {"token": p, "reason": "联系人：欧阳测试 138-0000-0001"})
    a.post("/privacy/requests", a.headers("x", cid, "candidate"), {"kind": "correct", "field": "phone", "value": "13900000002"})
    d = dump(a)
    assert d["vault_item"] and d["audit_log"] and d["approval"] and d["rights_request"]
    for t, s in d.items():
        for secret in ("欧阳测试", "13800000001", "138-0000-0001", "13900000002", "欧阳测试".encode().hex(), b"13800000001".hex()):
            assert secret not in s, f"{t} 里出现明文 {secret}"


def test_key_not_in_database(a):
    raw = "\n".join(dump(a).values()); kek = json.load(open(a.st.s.kms_file))["keys"]
    assert all(k not in raw for k in kek.values())


def test_rotation_keeps_old_data_readable(a):
    cid, n, p, _ = a.person(); me = a.headers("recruiter", stations=["S1"]); a.approve(me, "detokenize", cid)
    read = lambda: a.post("/vault/detokenize", me, {"token": p, "reason": "核对"}).json().get("value")
    def ver():
        with a.st.tx() as c:
            return a.st.one(c, "SELECT key_version AS v FROM vault_item WHERE token = :t", t=p)["v"]

    assert ver() == 1
    assert a.post("/vault/keys/rotate", a.headers("admin")).json() == {"version": 2}
    a.st._keys.clear()                                                         # 清掉内存里的密钥，相当于重启
    assert ver() == 1 and read() == "13800000001"                             # 还没重新加密，也能读
    assert a.person(phone="13800000003") and a.post("/jobs/retention", a.headers("admin")).json()["reencrypted"] == 2
    a.st._keys.clear()
    assert ver() == 2 and read() == "13800000001"
    with a.st.tx() as c:
        assert [r["version"] for r in a.st.all(c, "SELECT version FROM dek WHERE purpose = 'data'")] == [2]      # 旧密钥已销毁
    assert a.get("/audit/verify", a.headers("auditor")).json()["ok"]


def test_ciphertext_cannot_be_swapped(a):
    """把别人的密文换到自己有权看的令牌上，解不开。"""
    cid, _, p1, _ = a.person(phone="13800000001"); _, _, p2, _ = a.person("S9", phone="13800000009")
    me = a.headers("recruiter", stations=["S1"]); a.approve(me, "detokenize", cid)
    with a.st.tx() as c:
        a.st.run(c, "UPDATE vault_item x SET nonce = y.nonce, ciphertext = y.ciphertext FROM vault_item y WHERE x.token = :a AND y.token = :b", a=p1, b=p2)
    r = a.post("/vault/detokenize", me, {"token": p1, "reason": "核对"})
    assert r.status_code == 500 and r.json() == {"code": "internal_error", "message": "服务出错，请稍后再试"}


def last_audit(a):
    with a.st.tx() as c:
        return a.st.one(c, "SELECT * FROM audit_log ORDER BY seq DESC LIMIT 1")


def test_detokenize_denied_without_permission_is_audited(a):
    _, _, p, _ = a.person()
    for role in ("auditor", "service"):
        r = a.post("/vault/detokenize", a.headers(role), {"token": p, "reason": "看看"})
        assert r.status_code == 403 and r.json()["code"] == "forbidden"
        row = last_audit(a)
        assert (row["actor"], row["action"], row["result"]) == (f"u-{role}", "vault.detokenize", "denied:forbidden")


def test_detokenize_denied_without_reason_is_audited(a):
    cid, _, p, _ = a.person(); me = a.headers("recruiter", stations=["S1"]); a.approve(me, "detokenize", cid)
    for body in ({"token": p}, {"token": p, "reason": "   "}):
        r = a.post("/vault/detokenize", me, body)
        assert r.status_code == 400 and r.json()["code"] == "reason_required"
        assert last_audit(a)["result"] == "denied:reason_required" and last_audit(a)["target"] == p


def test_vault_transit_adapter():
    """用假的 Vault 服务核对请求格式。没有连过真实的 Vault。"""
    import base64
    calls, ver = [], [1]

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            b = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}"); calls.append((self.path, self.headers["X-Vault-Token"])); out = b""
            if "/encrypt/" in self.path:
                out = json.dumps({"data": {"ciphertext": f"vault:v{ver[0]}:" + b["plaintext"][::-1]}}).encode()
            elif "/decrypt/" in self.path:
                out = json.dumps({"data": {"plaintext": b["ciphertext"].split(":", 2)[2][::-1]}}).encode()
            else:
                ver[0] += 1
            self.send_response(200 if out else 204); self.end_headers(); self.wfile.write(out)

        def log_message(self, *_):
            pass
    s = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
    k = VaultKMS(f"http://127.0.0.1:{s.server_port}", "tok", "rider-pii"); old = k.wrap(b"k" * 32); k.rotate(); new = k.wrap(b"k" * 32)
    assert old.startswith("vault:v1:") and new.startswith("vault:v2:") and k.unwrap(old) == k.unwrap(new) == b"k" * 32
    assert [c[0] for c in calls[:2]] == ["/v1/transit/encrypt/rider-pii", "/v1/transit/keys/rider-pii/rotate"] and all(c[1] == "tok" for c in calls)
    s.shutdown()
