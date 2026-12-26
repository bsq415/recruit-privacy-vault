"""没有 Docker 时，用 pgserver 自带的 PostgreSQL 起一个只监听本机的测试库。

    python -m scripts.dev_db start   打印 TEST_DATABASE_URL
    python -m scripts.dev_db stop
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pgserver

BIN = Path(pgserver.__file__).parent / "pginstall" / "bin"
DATA, PORT = Path(os.environ.get("DEV_DB_DIR", Path(tempfile.gettempdir()) / "privacy-vault-pg")), 55432
env = {**os.environ, "LC_ALL": "C", "LANG": "C", "LC_MESSAGES": "C"}


def run(tool, *args):
    r = subprocess.run([str(BIN / tool), *map(str, args)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode:
        sys.exit(f"{tool} 失败，退出码 {r.returncode}，日志见 {DATA}.log")


if sys.argv[1:] == ["stop"]:
    run("pg_ctl", "-D", DATA, "-m", "fast", "stop")
else:
    if not (DATA / "PG_VERSION").exists():
        run("initdb", "-D", DATA, "-U", "postgres", "--auth=trust", "--encoding=UTF8", "--locale=C")
    run("pg_ctl", "-D", DATA, "-l", f"{DATA}.log", "-w", "-o", f"-p {PORT} -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200", "start")
    print(f"postgresql+pg8000://postgres@127.0.0.1:{PORT}/postgres")
