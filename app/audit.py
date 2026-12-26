"""审计日志：只追加，每条带前一条的哈希。哈希用 KMS 管理的密钥做 HMAC，只拿到数据库的人改了内容也算不出对的哈希。"""
import hashlib
import hmac
import json
from datetime import timedelta
from pathlib import Path

from pii_redact import Redactor

from . import clock

FIELDS = ("seq", "at", "actor", "role", "action", "target", "result", "reason", "n", "detail")
_clean = Redactor()


def scrub(st, c, candidate_id, text, known=()):
    """理由里可能夹带这位求职者的姓名电话。规则未必都认得出，所以先用保险箱里已有的值逐个比对遮盖，再走规则。"""
    known = list(known) + [st.open(c, i) for i in st.all(c, "SELECT * FROM vault_item WHERE candidate_id = :i AND type <> 'transcript'", i=candidate_id)] if candidate_id else list(known)
    return Redactor(extra_names=known).redact(text).text


def _hash(key, prev, row):
    body = json.dumps([row[f] for f in FIELDS], ensure_ascii=False, separators=(",", ":"))
    return hmac.new(key, (prev + body).encode(), hashlib.sha256).hexdigest()


def write(st, c, actor, role, action, target="", result="ok", reason="", n=1, **detail):
    st.run(c, "SELECT pg_advisory_xact_lock(7302)")               # 串行追加，保证链不分叉
    last = st.one(c, "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1") or {"seq": 0, "hash": ""}
    at = clock.now()
    row = {"seq": last["seq"] + 1, "at": at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "actor": actor, "role": role, "action": action, "target": str(target),
           "result": result, "reason": _clean.redact(reason).text, "n": n, "detail": json.dumps(detail, ensure_ascii=False, sort_keys=True)}
    h = _hash(st.key(c, "audit", 1), last["hash"], row)
    st.run(c, "INSERT INTO audit_log VALUES (:seq, :at, :actor, :role, :action, :target, :result, :reason, :n, :detail, :prev, :h)", **row, prev=last["hash"], h=h)
    if result == "ok":
        _alert(st, c, actor, role, action, at)


def _alert(st, c, actor, role, action, at):
    r = st.one(c, "SELECT * FROM alert_rule WHERE action = :a", a=action)
    if not r:
        return
    since = at - timedelta(minutes=r["window_minutes"])
    total = st.one(c, "SELECT coalesce(sum(n), 0) AS t FROM audit_log WHERE actor = :u AND action = :a AND result = 'ok' AND at >= :s", u=actor, a=action, s=since.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))["t"]
    if total >= r["threshold"] and not st.one(c, "SELECT 1 FROM alert WHERE actor = :u AND action = :a AND created_at >= :s", u=actor, a=action, s=since):
        st.run(c, "INSERT INTO alert (actor, action, total, window_minutes, created_at) VALUES (:u, :a, :t, :w, :at)", u=actor, a=action, t=total, w=r["window_minutes"], at=at)
        write(st, c, "system", "system", "alert.raised", actor, detail_action=action, total=int(total))


def anchor(st, c):
    """把当前链尾记到数据库之外的文件，用来发现「从尾部整段删除」。"""
    last = st.one(c, "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    if last:
        p = Path(st.s.anchor_file); p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"at": clock.now().isoformat(), **last}) + "\n")


def verify(st, c):
    """返回问题列表，空列表表示完整。"""
    key, prev, want, bad, seen = st.key(c, "audit", 1), "", 1, [], {}
    for r in st.all(c, "SELECT * FROM audit_log ORDER BY seq"):
        if r["seq"] != want:
            bad.append({"seq": want, "problem": f"第 {want} 到 {r['seq'] - 1} 条缺失"})
        elif r["prev_hash"] != prev:
            bad.append({"seq": r["seq"], "problem": "与前一条接不上"})
        if not hmac.compare_digest(_hash(key, r["prev_hash"], r), r["hash"]):
            bad.append({"seq": r["seq"], "problem": "内容被改动"})
        prev, want = r["hash"], r["seq"] + 1
        seen[r["seq"]] = r["hash"]
    p = Path(st.s.anchor_file)
    for line in (p.read_text(encoding="utf-8").splitlines() if p.exists() else []):
        a = json.loads(line)
        if seen.get(a["seq"]) != a["hash"]:
            bad.append({"seq": a["seq"], "problem": "与库外存底不一致：这条被删除或整条链被重写"})
    return bad
