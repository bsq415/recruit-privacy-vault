"""身份、角色权限、城市和站点范围。以 FastAPI 依赖项提供：Depends(require("export"))。"""
from dataclasses import dataclass

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import audit

ROLES = {
    "recruiter":       {"vault.tokenize", "vault.mask", "vault.detokenize", "approval.request", "subject.read"},                                          # 招聘专员
    "station_manager": {"vault.mask", "vault.detokenize", "approval.request", "approval.decide", "export", "subject.read"},                              # 站长
    "ops":             {"vault.mask", "vault.detokenize", "approval.request", "approval.decide", "export", "subject.read", "privacy.handle"},            # 运营
    "admin":           {"vault.tokenize", "vault.mask", "vault.detokenize", "approval.request", "approval.decide", "export", "subject.read", "privacy.handle", "config.write", "audit.read", "key.rotate", "job.run"},
    "auditor":         {"audit.read"},                                                                                                                    # 审计员：只看日志，看不到个人信息
    "service":         {"vault.tokenize", "deletion.read"},                                                                                               # 任务 1–4 的服务账号
}
NAMES = {"recruiter": "招聘专员", "station_manager": "站长", "ops": "运营", "admin": "管理员", "auditor": "审计员", "service": "服务账号"}


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


@dataclass(frozen=True)
class User:
    id: str
    role: str
    cities: tuple
    stations: tuple

    def covers(self, station_id, city):
        """管理员看全部；站点范围和城市范围满足其一即可；没有归属站点的数据只有管理员能看。"""
        return self.role == "admin" or bool(station_id and station_id in self.stations) or bool(city and city in self.cities)


bearer = HTTPBearer(auto_error=False, description="员工端 JWT")
session = HTTPBearer(auto_error=False, scheme_name="CandidateSession", description="求职者端会话令牌")


def _decode(request, cred, aud):
    if not cred:
        raise ApiError(401, "unauthenticated", "请先登录")
    try:
        return jwt.decode(cred.credentials, request.app.state.st.s.jwt_secret, algorithms=["HS256"], audience=aud, options={"require": ["exp", "sub", "aud"]})
    except jwt.PyJWTError:
        raise ApiError(401, "unauthenticated", "登录已失效，请重新登录") from None


def current_user(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> User:
    d = _decode(request, cred, "staff")
    if d.get("role") not in ROLES:
        raise ApiError(403, "forbidden", "没有可用的角色")
    return User(str(d["sub"]), d["role"], tuple(d.get("cities") or ()), tuple(d.get("stations") or ()))


def current_candidate(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(session)) -> str:
    return str(_decode(request, cred, "candidate")["sub"])


def deny(st, user, action, target, code, message, status=403, reason=""):
    """拒绝也要留痕：用单独的事务写审计，不受业务回滚影响。"""
    with st.tx() as c:
        audit.write(st, c, user.id, user.role, action, target, result="denied:" + code, reason=reason, n=0)
    raise ApiError(status, code, message)


def require(perm):
    def dep(request: Request, user: User = Depends(current_user)) -> User:
        if perm not in ROLES[user.role]:
            deny(request.app.state.st, user, perm, request.url.path, "forbidden", f"{NAMES[user.role]}没有这个权限")
        return user
    return dep
