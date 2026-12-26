"""校验审计链：python -m scripts.verify_audit   完整时退出码 0，有问题时列出位置并以 1 退出。"""
import sys

from app import audit
from app.kms import make_kms
from app.settings import Settings
from app.store import Store

s = Settings(); st = Store(s, make_kms(s))
with st.tx() as c:
    bad = audit.verify(st, c); n = st.one(c, "SELECT count(*) AS n FROM audit_log")["n"]
for b in bad:
    print(f"第 {b['seq']} 条：{b['problem']}")
print(f"共 {n} 条，" + (f"发现 {len(bad)} 处问题" if bad else "完整"))
sys.exit(bool(bad))
