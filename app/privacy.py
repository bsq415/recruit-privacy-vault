"""删除、匿名化、保留期、定时清理。"""
from datetime import timedelta

from . import audit, clock


def is_minor(birth_ym, now, adult_age=18):
    """只知道出生年月，当月按还没过生日算，宁可多保护。"""
    if not birth_ym:
        return False
    y, m = map(int, birth_ym.split("-"))
    return (now.year - y) * 12 + now.month - m <= adult_age * 12


def lock(st, c, candidate_id):
    """同一个人的写入和删除排队进行：否则撤回的瞬间正在写入的那条会漏删。事务结束自动释放。"""
    st.one(c, "SELECT pg_advisory_xact_lock(hashtextextended(:i, 7304)) AS x", i=str(candidate_id))


def erase(st, c, candidate_id, reason, actor, role="system", action="delete"):
    """删掉一个人在保险箱里的全部内容。action=anonymize 时保留不含个人信息的一行，供统计用。"""
    lock(st, c, candidate_id)
    types = sorted({r["type"] for r in st.all(c, "DELETE FROM vault_item WHERE candidate_id = :i RETURNING type", i=candidate_id)})
    st.run(c, "DELETE FROM approval WHERE target = :i", i=str(candidate_id))
    st.run(c, "UPDATE rights_request SET value_token = NULL WHERE candidate_id = :i", i=candidate_id)
    now = clock.now()
    if action == "anonymize":
        n = st.run(c, "UPDATE subject SET birth_ym = NULL, retention_until = NULL, anonymized_at = :t, updated_at = :t WHERE candidate_id = :i AND anonymized_at IS NULL", t=now, i=candidate_id)
    else:
        n = st.run(c, "DELETE FROM subject WHERE candidate_id = :i", i=candidate_id)
    if types or n:
        st.run(c, "INSERT INTO deletion_log (candidate_id, fields, action, reason, actor, executed_at) VALUES (:i, :f, :a, :r, :u, :t)", i=candidate_id, f=",".join(types + ["subject"]), a=action, r=reason, u=actor, t=now)
        audit.write(st, c, actor, role, "privacy.erase", candidate_id, reason=reason, n=len(types), mode=action)
    return types


def erased(st, c, candidate_id):
    """写入前先问这一句；它会先排队，等正在进行的删除结束。"""
    lock(st, c, candidate_id)
    return bool(st.one(c, "SELECT 1 FROM deletion_log WHERE candidate_id = :i AND fields LIKE '%subject%'", i=candidate_id))


def _expire(st, i, now, rule):
    """处理一个人，单独一个事务：锁住后重新读一遍再判断，不和别的删除互相等待。"""
    with st.tx() as c:
        lock(st, c, i); s = st.one(c, "SELECT * FROM subject WHERE candidate_id = :i AND anonymized_at IS NULL", i=i)
        if not s:
            return ""
        last = st.one(c, "SELECT withdrawn_at FROM consent WHERE candidate_id = :i ORDER BY granted_at DESC LIMIT 1", i=i)
        if is_minor(s["birth_ym"], now, st.s.adult_age):
            erase(st, c, i, "未成年人信息", "system"); return "minor"
        if last and last["withdrawn_at"]:
            erase(st, c, i, "撤回同意", "system"); return "withdrawn"
        if s["status"] != "hired" and (s["retention_until"] or s["created_at"] + timedelta(days=rule["days"])) <= now:
            erase(st, c, i, "保留期已到", "system", action=rule["action"]); return "expired"
    return ""


def run_jobs(st):
    """定时清理，重复执行结果相同。返回各类处理数量。"""
    done = {"minor": 0, "withdrawn": 0, "expired": 0, "fields": 0, "unbound": 0, "reencrypted": 0, "": 0}
    with st.tx() as c:
        if not st.one(c, "SELECT pg_try_advisory_xact_lock(7303) AS ok")["ok"]:
            return {k: v for k, v in done.items() if k}                      # 另一个实例正在跑
        now = clock.now()
        rules = {r["field"]: r for r in st.all(c, "SELECT * FROM retention_rule")}
        for i in [r["candidate_id"] for r in st.all(c, "SELECT candidate_id FROM subject WHERE anonymized_at IS NULL")]:
            done[_expire(st, i, now, rules["subject"])] += 1
        done.pop("")
        for f, r in rules.items():                                          # 按字段配置的保留期；对话原文与是否录用无关
            if f in ("subject", "unbound"):
                continue
            rows = st.all(c, """DELETE FROM vault_item v WHERE type = :f AND created_at <= :t AND candidate_id IS NOT NULL
                AND (type = 'transcript' OR NOT EXISTS (SELECT 1 FROM subject s WHERE s.candidate_id = v.candidate_id AND s.status = 'hired')) RETURNING candidate_id""", f=f, t=now - timedelta(days=r["days"]))
            for i in {x["candidate_id"] for x in rows}:
                st.run(c, "INSERT INTO deletion_log (candidate_id, fields, action, reason, actor, executed_at) VALUES (:i, :f, 'delete', '字段保留期已到', 'system', :t)", i=i, f=f, t=now)
            done["fields"] += len(rows)
        done["unbound"] = st.run(c, "DELETE FROM vault_item WHERE candidate_id IS NULL AND created_at <= :t", t=now - timedelta(days=rules["unbound"]["days"]))
        if done["unbound"]:
            st.run(c, "INSERT INTO deletion_log (fields, action, reason, actor, executed_at) VALUES (:f, 'delete', '一直没有绑定求职者', 'system', :t)", f=f"unbound:{done['unbound']}", t=now)
        done["reencrypted"] = st.reencrypt(c)
        if any(done.values()):
            audit.write(st, c, "system", "system", "job.run", n=0, **done)
        audit.anchor(st, c)
    return done
