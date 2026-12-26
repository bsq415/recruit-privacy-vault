"""KMS 适配层：只负责包裹（wrap）和解开（unwrap）数据密钥。换 KMS 只要再写一个同样三方法的类。"""
import base64
import json
import os
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode


class LocalKMS:
    """主密钥放在本地文件，和数据库分开存放。开发、测试和单机部署用。"""

    def __init__(self, path):
        self.path = Path(path)
        if not self.path.exists():
            self._save({"current": 1, "keys": {"1": b64(AESGCM.generate_key(256))}})

    def _load(self):
        return json.loads(self.path.read_text())

    def _save(self, d):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(d))
        os.replace(tmp, self.path)

    def wrap(self, key: bytes) -> str:
        d = self._load(); v = str(d["current"]); nonce = os.urandom(12)
        return f"local:v{v}:" + b64(nonce + AESGCM(unb64(d["keys"][v])).encrypt(nonce, key, b"dek"))

    def unwrap(self, blob: str) -> bytes:
        _, v, body = blob.split(":", 2); raw = unb64(body)
        return AESGCM(unb64(self._load()["keys"][v[1:]])).decrypt(raw[:12], raw[12:], b"dek")

    def rotate(self):
        d = self._load(); d["current"] += 1
        d["keys"][str(d["current"])] = b64(AESGCM.generate_key(256)); self._save(d)


class VaultKMS:
    """HashiCorp Vault 的 transit 引擎：主密钥不出 Vault。"""

    def __init__(self, addr, token, key):
        if not addr.startswith(("https://", "http://")):
            raise RuntimeError("VAULT_ADDR 必须是 http(s) 地址")
        self.addr, self.token, self.key = addr.rstrip("/"), token, key

    def _post(self, path, body):
        r = urllib.request.Request(f"{self.addr}/v1/transit/{path}", json.dumps(body).encode(),
                                   {"X-Vault-Token": self.token, "Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(r, timeout=10) as f:
            raw = f.read()
        return json.loads(raw)["data"] if raw else {}

    def wrap(self, key):
        return self._post(f"encrypt/{self.key}", {"plaintext": b64(key)})["ciphertext"]

    def unwrap(self, blob):
        return unb64(self._post(f"decrypt/{self.key}", {"ciphertext": blob})["plaintext"])

    def rotate(self):
        self._post(f"keys/{self.key}/rotate", {})


def make_kms(s):
    return VaultKMS(s.vault_addr, s.vault_token, s.vault_key) if s.kms == "vault" else LocalKMS(s.kms_file)
