"""启动服务：python -m app
没有配置 JWT_SECRET、EVENT_SECRET 时，在 SECRETS_FILE 指向的文件里生成并沿用，方便第一次启动；正式环境请用环境变量传入。"""
import json
import os
import secrets
from pathlib import Path

import uvicorn


def load_secrets():
    missing = [k for k in ("JWT_SECRET", "EVENT_SECRET") if not os.environ.get(k)]
    if not missing or not os.environ.get("SECRETS_FILE"):
        return
    p = Path(os.environ["SECRETS_FILE"]); d = json.loads(p.read_text()) if p.exists() else {}
    if new := [k for k in missing if k not in d]:
        d |= {k: secrets.token_urlsafe(48) for k in new}; p.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(d, f)
        print(f"已生成 {'、'.join(new)}，保存在 {p}", flush=True)
    os.environ.update({k: d[k] for k in missing})


if __name__ == "__main__":
    load_secrets()
    from .main import create_app
    uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")), access_log=False, server_header=False)
