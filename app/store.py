"""数据库连接、数据密钥、加解密。明文只在内存里出现，不进日志，不进报错。"""
import os
import secrets
import threading
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine, text

from . import clock


class Store:
    def __init__(self, settings, kms):
        self.s, self.kms = settings, kms
        self.engine = create_engine(settings.database_url, pool_pre_ping=True, hide_parameters=True)
        self._keys, self._lock = {}, threading.Lock()
        with self.engine.begin() as c:
            c.execute(text("SELECT pg_advisory_xact_lock(7301)"))     # 多个实例同时启动时只建一次表
            c.exec_driver_sql((Path(__file__).parent / "schema.sql").read_text(encoding="utf-8"))
            for p in ("data", "audit"):
                if not self.one(c, "SELECT 1 FROM dek WHERE purpose = :p", p=p):
                    self._new_dek(c, p, 1)

    # ---- 小工具
    def tx(self):
        return self.engine.begin()

    @staticmethod
    def all(c, sql, /, **kw):
        return [dict(r) for r in c.execute(text(sql), kw).mappings()]

    @staticmethod
    def one(c, sql, /, **kw):
        r = c.execute(text(sql), kw).mappings().first()
        return dict(r) if r else None

    @staticmethod
    def run(c, sql, /, **kw):
        return c.execute(text(sql), kw).rowcount

    # ---- 数据密钥
    def _new_dek(self, c, purpose, version):
        self.run(c, "INSERT INTO dek VALUES (:p, :v, :w, :t)", p=purpose, v=version, w=self.kms.wrap(AESGCM.generate_key(256)), t=clock.now())

    def key(self, c, purpose, version):
        with self._lock:
            if (purpose, version) not in self._keys:
                r = self.one(c, "SELECT wrapped FROM dek WHERE purpose = :p AND version = :v", p=purpose, v=version)
                self._keys[purpose, version] = self.kms.unwrap(r["wrapped"])
            return self._keys[purpose, version]

    def latest(self, c, purpose="data"):
        return self.one(c, "SELECT max(version) AS v FROM dek WHERE purpose = :p", p=purpose)["v"]

    def rotate(self, c):
        """换主密钥，重新包裹全部数据密钥，再启用新版本数据密钥。旧密文照常可读，由定时任务逐批改用新密钥。"""
        self.run(c, "LOCK TABLE dek IN EXCLUSIVE MODE")
        self.kms.rotate()
        for r in self.all(c, "SELECT * FROM dek"):
            self.run(c, "UPDATE dek SET wrapped = :w WHERE purpose = :p AND version = :v", w=self.kms.wrap(self.kms.unwrap(r["wrapped"])), p=r["purpose"], v=r["version"])
        v = self.latest(c) + 1
        self._new_dek(c, "data", v)
        return v

    # ---- 保险箱
    def seal(self, c, token, type_, value):
        v = self.latest(c); nonce = os.urandom(12)
        return nonce, AESGCM(self.key(c, "data", v)).encrypt(nonce, value.encode(), f"{token}|{type_}".encode()), v

    def open(self, c, item):
        return AESGCM(self.key(c, "data", item["key_version"])).decrypt(bytes(item["nonce"]), bytes(item["ciphertext"]), f"{item['token']}|{item['type']}".encode()).decode()

    def put(self, c, type_, value, actor, candidate_id=None):
        token = f"tok_{type_}_{secrets.token_urlsafe(18)}"
        n, ct, v = self.seal(c, token, type_, value)
        self.run(c, "INSERT INTO vault_item VALUES (:t, :ty, :n, :ct, :v, :cid, :by, :at)", t=token, ty=type_, n=n, ct=ct, v=v, cid=candidate_id, by=actor, at=clock.now())
        return token

    def replace(self, c, item, value):
        n, ct, v = self.seal(c, item["token"], item["type"], value)
        self.run(c, "UPDATE vault_item SET nonce = :n, ciphertext = :ct, key_version = :v WHERE token = :t", n=n, ct=ct, v=v, t=item["token"])

    def item(self, c, token):
        return self.one(c, "SELECT * FROM vault_item WHERE token = :t", t=token)

    def reencrypt(self, c, limit=500):
        """把旧版本密文改用最新数据密钥；某个旧密钥不再被使用时删掉它。"""
        v = self.latest(c)
        rows = self.all(c, "SELECT * FROM vault_item WHERE key_version < :v ORDER BY token LIMIT :l FOR UPDATE SKIP LOCKED", v=v, l=limit)
        for r in rows:
            self.replace(c, r, self.open(c, r))
        self.run(c, "DELETE FROM dek d WHERE purpose = 'data' AND version < :v AND NOT EXISTS (SELECT 1 FROM vault_item i WHERE i.key_version = d.version)", v=v)
        return len(rows)
