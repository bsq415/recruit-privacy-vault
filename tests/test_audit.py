"""验收 4：篡改能被指出；只追加；异常告警。"""
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy.exc import DBAPIError


def tamper(a, sql):
    """模拟拿到数据库最高权限的人：先关掉触发器再改。"""
    with a.st.tx() as c:
        a.st.run(c, "ALTER TABLE audit_log DISABLE TRIGGER ALL"); assert a.st.run(c, sql) >= 1
        a.st.run(c, "ALTER TABLE audit_log ENABLE TRIGGER ALL")


def check(a):
    return a.get("/audit/verify", a.headers("auditor")).json()


def test_append_only(a):
    a.person()
    for sql in ("UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log", "DELETE FROM deletion_log"):
        with pytest.raises(DBAPIError, match="只允许追加"):
            with a.st.tx() as c:
                a.st.run(c, sql)


@pytest.mark.parametrize("field,value", [("actor", "别人"), ("result", "ok2"), ("reason", "改过"), ("n", 99), ("at", "2020-01-01T00:00:00.000000Z"), ("target", "t"), ("detail", "{}2"), ("action", "z"), ("role", "z")])
def test_any_changed_field_is_located(a, field, value):
    a.person(); assert check(a) == {"ok": True, "problems": []}
    tamper(a, f"UPDATE audit_log SET {field} = '{value}' WHERE seq = 4")
    r = check(a); assert not r["ok"] and r["problems"] == [{"seq": 4, "problem": "内容被改动"}]


def test_deleted_rows_are_located(a):
    a.person(); a.post("/jobs/retention", a.headers("admin")); assert check(a)["ok"]      # 定时任务把链尾记到库外
    tamper(a, "DELETE FROM audit_log WHERE seq = 3")
    assert {"seq": 3, "problem": "第 3 到 3 条缺失"} in check(a)["problems"]


def test_deleted_tail_is_found_by_anchor(a):
    a.person(); a.post("/jobs/retention", a.headers("admin"))
    with a.st.tx() as c:
        last = a.st.one(c, "SELECT max(seq) AS s FROM audit_log")["s"]
    tamper(a, f"DELETE FROM audit_log WHERE seq >= {last}")
    assert any(p["seq"] == last and "库外存底" in p["problem"] for p in check(a)["problems"])


def test_verify_script(a):
    run = lambda: subprocess.run([sys.executable, "-m", "scripts.verify_audit"], cwd=Path(__file__).parents[1], capture_output=True, text=True, encoding="utf-8", env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
    a.person(); r = run(); assert r.returncode == 0 and "完整" in r.stdout, r.stderr
    tamper(a, "UPDATE audit_log SET reason = 'x' WHERE seq = 5")
    r = run(); assert r.returncode == 1 and "第 5 条" in r.stdout


def test_alert_on_bulk_view(a):
    a.put("/config/alerts/vault.detokenize", a.headers("admin"), {"threshold": 5, "window_minutes": 10})
    cid, _, p, _ = a.person(); me = a.headers("recruiter", stations=["S1"]); a.approve(me, "detokenize", cid)
    get = lambda: a.get("/audit/alerts", a.headers("auditor")).json()["items"]
    for i in range(4):
        a.post("/vault/detokenize", me, {"token": p, "reason": "核对"})
    assert get() == []
    for i in range(3):
        a.post("/vault/detokenize", me, {"token": p, "reason": "核对"})
    assert [(x["actor"], x["action"], x["total"]) for x in get()] == [("u-recruiter", "vault.detokenize", 5)]      # 同一窗口只告警一次


def test_config_change_is_audited(a):
    a.put("/config/retention/transcript", a.headers("admin"), {"days": 20})
    logs = a.get("/audit/logs", a.headers("auditor")).json()["items"]
    assert any(x["action"] == "config.retention" and x["target"] == "transcript" and '"days": 20' in x["detail"] for x in logs)
