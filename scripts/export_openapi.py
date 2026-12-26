"""导出接口文档：python -m scripts.export_openapi"""
import json
import os
from pathlib import Path

for k in ("DATABASE_URL", "JWT_SECRET", "EVENT_SECRET"):
    os.environ.setdefault(k, "x" * 40)
from app.main import create_app

p = Path(__file__).parents[1] / "docs" / "openapi.json"
p.write_text(json.dumps(create_app().openapi(), ensure_ascii=False, indent=1), encoding="utf-8")
print("已写入", p.name)
