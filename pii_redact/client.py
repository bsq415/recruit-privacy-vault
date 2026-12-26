"""给任务 1、3 用的保险箱客户端，只用标准库。"""
import json
import urllib.error
import urllib.request

TYPES = {"姓名": "name", "手机号": "phone", "身份证": "id_card", "银行卡": "bank_card", "地址": "address"}


class VaultError(Exception):
    def __init__(self, status, code, message):
        super().__init__(f"{status} {code}: {message}"); self.status, self.code = status, code


class VaultClient:
    def __init__(self, base_url, jwt, timeout=10):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url 必须是 http(s) 地址")
        self.base, self.jwt, self.timeout = base_url.rstrip("/"), jwt, timeout

    def _post(self, path, body):
        r = urllib.request.Request(self.base + "/api/v1" + path, json.dumps(body).encode(), {"Authorization": f"Bearer {self.jwt}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=self.timeout) as f:
                return json.load(f)
        except urllib.error.HTTPError as e:
            d = json.load(e); raise VaultError(e.code, d.get("code"), d.get("message")) from None

    def tokenize(self, type_, value, candidate_id=None):
        return self._post("/vault/tokenize", {"type": type_, "value": value, **({"candidate_id": str(candidate_id)} if candidate_id else {})})["token"]

    def detokenize(self, token, reason):
        return self._post("/vault/detokenize", {"token": token, "reason": reason})["value"]

    def store(self, redacted, candidate_id=None):
        """把一次脱敏的明文全部换成令牌，返回 {占位符: 令牌}，这个对照表可以落库。

        请带上 candidate_id：契约的事件里只有姓名和手机号两个令牌，地址、身份证等只有绑到人，撤回同意时才能一起立即删除。
        """
        return {ph: self.tokenize(TYPES[ph[1:].split("_")[0]], v, candidate_id) for ph, v in redacted.mapping.items()}

    def restore(self, text, tokens, reason):
        """受控回填：逐个 detokenize，权限、审批和审计都由保险箱把关。"""
        for ph, t in tokens.items():
            if ph in text:
                text = text.replace(ph, self.detokenize(t, reason))
        return text
