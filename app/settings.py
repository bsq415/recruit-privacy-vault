"""全部配置来自环境变量。密钥类配置没有默认值，缺了就不启动。"""
import os


def secret(name):
    v = os.environ.get(name, "")
    if len(v) < 32:
        raise RuntimeError(f"环境变量 {name} 未设置或不足 32 个字符")
    return v


class Settings:
    def __init__(self):
        self.database_url = os.environ["DATABASE_URL"]          # postgresql+pg8000://用户:口令@主机/库
        self.jwt_secret = secret("JWT_SECRET")                  # 员工端与求职者端令牌
        self.event_secret = secret("EVENT_SECRET")              # 事件 Webhook 签名
        self.kms = os.environ.get("KMS", "local")               # local | vault
        self.kms_file = os.environ.get("KMS_FILE", "keys/kek.json")
        self.vault_addr = os.environ.get("VAULT_ADDR", "")
        self.vault_token = os.environ.get("VAULT_TOKEN", "")
        self.vault_key = os.environ.get("VAULT_KEY", "rider-pii")
        self.anchor_file = os.environ.get("ANCHOR_FILE", "keys/audit_anchor.jsonl")
        self.job_interval = int(os.environ.get("JOB_INTERVAL_SECONDS", "3600"))   # 0 表示不在本进程里跑定时清理
        self.approval_minutes = int(os.environ.get("APPROVAL_MINUTES", "30"))
        self.rights_days = int(os.environ.get("RIGHTS_REQUEST_DAYS", "15"))
        self.adult_age = 18
