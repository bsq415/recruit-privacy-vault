"""统一取时间，测试里把 offset 往后拨就能「时间快进」。"""
from datetime import datetime, timedelta, timezone

offset = timedelta(0)


def now():
    return datetime.now(timezone.utc) + offset
