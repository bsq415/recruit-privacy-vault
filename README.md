# 数据安全与合规模块（任务 5/5）

个人信息保险箱、脱敏工具库、权限与审批、防篡改审计、到期删除、求职者权利请求。接口遵守「共用接口契约 v1」，可以单独运行，不依赖任务 1–4。

技术栈：Python 3.12、FastAPI、PostgreSQL 16。本模块没有用到 Redis，所以没有引入。

[![verify](https://github.com/bsq415/recruit-privacy-vault/actions/workflows/verify.yml/badge.svg)](https://github.com/bsq415/recruit-privacy-vault/actions/workflows/verify.yml) 每次提交都会在干净的 Linux 机器上重新跑：一键启动、完整流程、攻击自测、全部测试、依赖扫描。

## 启动

```
docker compose up --build
```

第一次启动不用配置，服务在 http://127.0.0.1:8000 ，接口文档在 `/docs`。登录密钥和事件密钥会自动生成在 `data` 卷里；正式使用前把 `.env.example` 复制成 `.env`，改掉数据库口令并填好密钥。

走一遍完整流程、站在攻击者位置打一遍、跑全部测试：

```
docker compose exec app python -m scripts.demo
docker compose exec app python -m scripts.probe
docker compose run --rm test
```

没有 Docker 时：

```
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt pgserver      # Linux 用 .venv/bin/pip
.venv/Scripts/python -m scripts.dev_db start                    # 起一个只监听本机的 PostgreSQL 16
.venv/Scripts/python -m pytest -n 4
```

## 接入

任务 1、3 用 Python 客户端，只依赖标准库和 jieba：

```python
from pii_redact import Redactor, VaultClient

r = Redactor().redact("我叫欧阳测试，电话138 0000 0001")
r.text                                   # 我叫〔姓名_1〕，电话〔手机号_1〕   ← 只把这个送进大模型
vault = VaultClient("http://app:8000", jwt)
tokens = vault.store(r, candidate_id)    # {'〔姓名_1〕': 'tok_name_…'}      ← 只把这个落库
vault.restore(text, tokens, reason="联系面试")   # 受控回填，权限、审批、审计都由服务端把关
```

`candidate_id` 请务必带上：契约的事件里只有姓名和手机号两个令牌，地址、身份证等只有绑到人，撤回同意时才能一起立即删除。没绑定的令牌 7 天后清理。

| 角色 | 能做什么 |
|---|---|
| 招聘专员 | 存令牌、看打码信息；看原文要先申请并获批 |
| 站长 | 看打码信息、审批、导出（导出也要别人批）；只限自己的站点 |
| 运营 | 同站长，另可处理权利请求；按城市 |
| 管理员 | 全部，但不能批自己的申请 |
| 审计员 | 只看审计日志，看不到个人信息 |
| 服务账号 | 任务 1–4 用：存令牌、读删除记录 |

员工令牌是 HS256 的 JWT，要有 `sub`、`exp`、`aud=staff`、`role`，以及 `cities` 或 `stations`。求职者会话令牌用 `aud=candidate`，`sub` 为候选人 id。

其他任务同步删除：定期取 `GET /api/v1/privacy/deletions?after_id=上次的编号`，删掉自己库里对应的数据。

## 主要设置

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `KMS` | `local` | `vault` 时用 HashiCorp Vault 的 transit 引擎 |
| `JOB_INTERVAL_SECONDS` | 3600 | 定时清理间隔 |
| `APPROVAL_MINUTES` | 30 | 审批通过后多久内有效 |
| `RIGHTS_REQUEST_DAYS` | 15 | 权利请求的处理时限 |

保留期和告警阈值存在数据库里，用 `/api/v1/config/…` 修改，每次改动都有审计。默认：未录用 90 天后匿名化，对话原文 30 天后删除，10 分钟内看 20 次原文或 1 小时内导出 200 人触发告警。

## 目录

- `app/` 服务；`pii_redact/` 脱敏库和客户端；`scripts/` 演示、攻击自测、审计校验、脱敏评测
- `tests/samples/` 1088 条合成样本
- `docs/` 接口文档、验证记录、脱敏评测、安全自测报告、依赖许可证

## 契约没写明、按下面理解实现的地方

1. 事件体是 `{id, event, data}`，签名放在 `X-Signature: sha256=<请求体的 HMAC>`。
2. 令牌接口多了一个可选的 `candidate_id`，事件里多了可选的 `other_tokens`，都不影响按原契约调用。
3. 「录用后的保留期」契约没给，录用者的资料不自动删，只有对话原文照样 30 天清理。
4. 出生信息只到月份，满 18 岁当月仍按未成年处理，宁可多保护。

## 已知限制

- Vault 适配层只对着模拟的 Vault 接口测过。
- 数据库备份不在删除范围内，备份的保留期要由部署方设置。
- 拥有数据库管理员权限的人可以停掉触发器去改审计表。拦不住，但校验会指出哪一条被改；审计存底文件应放到另一台机器。
- 没有做请求限速和 HTTPS，应由前面的网关负责。
