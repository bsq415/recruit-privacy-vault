"""中文脱敏库：识别姓名、手机号、身份证号、银行卡号、详细地址，换成〔类型_序号〕。

    from pii_redact import Redactor
    r = Redactor().redact("我叫张伟，电话 138 0013 8000")
    r.text      # 我叫〔姓名_1〕，电话 〔手机号_1〕
    r.restore() # 还原（只应在受控环境调用）

纯规则加词典，不联网，不调用大模型。r.mapping 含明文，不要写日志或落盘；需要长期保存时用 VaultClient 换成令牌。
"""
from .core import Redacted, Redactor
from .client import VaultClient

__all__ = ["Redactor", "Redacted", "VaultClient"]
