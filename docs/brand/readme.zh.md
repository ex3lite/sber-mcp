<p align="center"><img src="{{IMG}}/banner.svg" alt="SBER-MCP —— 面向 SberBank Online 的非官方 MCP 服务器与 async SDK" width="900"></p>

<p align="center">
  面向 SberBank Online 的非官方 <b>MCP 服务器</b>与 async <b>SDK</b>：
  登录、读取产品与交易、在本人产品之间转账 ——
  <b>直连，client&nbsp;↔&nbsp;Sber</b>。
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-1B7A2C.svg" alt="MIT"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-2C4E6B.svg" alt="Python 3.11+">
  <a href="https://pypi.org/project/sber-unofficial-mcp/"><img src="https://img.shields.io/pypi/v/sber-unofficial-mcp?label=mcp&color=21A038" alt="PyPI · sber-unofficial-mcp"></a>
  <a href="https://pypi.org/project/sber-unofficial-sdk/"><img src="https://img.shields.io/pypi/v/sber-unofficial-sdk?label=sdk&color=21A038" alt="PyPI · sber-unofficial-sdk"></a>
  <a href="https://github.com/{{REPO}}/actions/workflows/ci.yml"><img src="https://github.com/{{REPO}}/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  {{LANG_NAV}}
  &nbsp;·&nbsp;
  <a href="docs/mcp/README.zh.md">MCP 文档</a> ·
  <a href="docs/SDK.en.md">SDK 参考手册（英文）</a>
</p>

> **非官方项目。** 与俄罗斯联邦储蓄银行（ПАО Сбербанк）无关。使用本项目可能违反服务
> 条款并导致账户封禁；它涉及真实资金与真实凭据。不提供任何担保，也不承担任何责任 ——
> 见 [DISCLAIMER.md](DISCLAIMER.md) · [LICENSE](LICENSE)。

## 无需银行账户即可试用

```bash
claude mcp add sber-demo -- uvx sber-unofficial-mcp --demo
```

问智能体“我的卡里有多少钱”，它会基于一份合成的资产组合作答。演示模式**不会联系任何
银行**：没有登录名，没有密码，没有任何一次网络请求。在决定是否托付真实数据之前，先看
看它是怎么工作的。

## 一条命令完成登录

<p align="center"><img src="{{IMG}}/hero-login.svg" alt="sber-unofficial-mcp login —— 交互式登录，配置档以 0600 权限保存" width="900"></p>

<p align="center"><sub>它会交互式询问登录名、密码、短信验证码和新 PIN，自行生成设备指纹，
并把配置档保存为 <code>0600</code>。无需 cookie、无需 HAR、无需手动编辑文件。</sub></p>

## 这是什么

一个项目 —— **两种同等的使用方式**；两者都以直接的 HTTP 请求工作，无需 Chrome、
WebDriver 与 HAR。

| | |
|---|---|
| **SBER-MCP** —— 智能体（Claude、Codex、Cursor）读取产品与交易，并在人明确确认后在你本人的产品之间转账。<br><br>`uv tool install sber-unofficial-mcp` | **SBER-SDK** —— 同样的能力，可用在你的 Python 代码里或终端中，无需智能体、无需 MCP。仅依赖 `certifi`+`curl-cffi`。<br><br>`uv add sber-unofficial-sdk` |

## 机密存放在哪里

<p align="center"><img src="{{IMG}}/flow.svg" alt="数据流：智能体 → 你机器上的 MCP 服务器 → Sber" width="900"></p>

- **直连 client ↔ Sber。** 链路中没有任何第三方服务、代理或云 —— 流量直接从你的机器
  发往 Sber 的服务器。数据不会流经本项目的基础设施，因为它并不存在。
- **机密绝不会流经智能体。** 没有任何工具接收或返回登录名、密码、PIN、OTP、
  deviceprint、cookie 或令牌。一次性机密由人写入 `0600` 文件，服务器读取它并在发起
  网络请求之前删除。详见 [MCP 文档 §1](docs/mcp/README.zh.md)。
- **默认只读。** 会更改账户的工具在启动时根本不会注册 —— 它们不在智能体的
  schema 中，因此既不会被误调用，也无法被诱导调用。转账与卡片改名需通过显式的
  `--allow-writes` 开启。
- **智能体不管理会话。** 登录一次 —— 此后 `sber_products()` 等调用都不带
  `session_id`；活动会话由服务器持有。
- **转账由人掌控。** `prepare` 负责定价，`confirm` 只在得到明确的“是”之后才执行；
  令牌在网络请求之前即被烧毁，重复调用不会把钱转两次。

## 快速开始

**1. 安装**（命令为 `sber-unofficial-mcp`）：

```bash
uv tool install sber-unofficial-mcp     # 或：pipx install sber-unofficial-mcp
```

**2. 用一条命令登录。** 它会交互式（隐藏输入）询问登录名、密码、短信验证码和新 PIN，
自行生成设备指纹，并把配置档保存为 `0600`：

```bash
sber-unofficial-mcp login
sber-unofficial-mcp status      # 检查配置档是否已保存
```

**3. 接入你的智能体。** 此后服务器会依据已保存的配置档自行登录。

<details open>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add sber -- sber-unofficial-mcp
```
</details>

<details>
<summary><b>Claude Desktop</b> —— <code>claude_desktop_config.json</code></summary>

```json
{
  "mcpServers": {
    "sber": { "command": "sber-unofficial-mcp" }
  }
}
```
</details>

<details>
<summary><b>Codex</b> —— <code>~/.codex/config.toml</code></summary>

```toml
[mcp_servers.sber]
command = "sber-unofficial-mcp"
```
</details>

<details>
<summary><b>Cursor</b> —— <code>~/.cursor/mcp.json</code></summary>

```json
{
  "mcpServers": {
    "sber": { "command": "sber-unofficial-mcp" }
  }
}
```
</details>

这样启动的服务器是**只读**的。要允许转账和卡片改名，请加上标志：
`claude mcp add sber -- sber-unofficial-mcp --allow-writes`。

> `sber_transfer_confirm` 会转移真实资金。**请勿**将其加入自动允许（allow）列表。

## 在智能体中的效果

<p align="center"><img src="{{IMG}}/agent-chat.svg" alt="智能体调用 sber_products() 后作答" width="760"></p>

## 工具

<p align="center"><img src="{{IMG}}/tools.svg" alt="{{TOOL_COUNT}} 个 MCP 工具，按分组排列" width="900"></p>

{{TOOL_COUNT}} 个工具：{{TOOL_LIST}}。完整参考、结果信封与
`next_action`、智能体操作指南（runbook）—— 见 [MCP 文档](docs/mcp/README.zh.md)。

## 作为 SDK 或 CLI 使用（无需智能体）

MCP 服务器只是 `sber_unofficial` 之上的一层薄封装 —— 后者是一个独立的 async SDK
（SRP 登录、RSA-OAEP 加密 PIN、两阶段转账、无浏览器的 PIN 重新登录）。
SDK **不会**引入 MCP 的依赖：

```bash
uv add sber-unofficial-sdk              # 或：pip install sber-unofficial-sdk
```

**整条流程都在代码里 —— 无需 CLI，也无需浏览器。** deviceprint 由 SDK 自行生成。
第 1 步 —— 首次登录，只需一次（完整示例：[examples/first_login.py](examples/first_login.py)）：

```python
from sber_unofficial import (AsyncPrimaryAuth, PinOtpRequired,
                             generate_deviceprint, generate_antifraud_deviceprint)

dp = generate_deviceprint()                                    # 无需浏览器
auth = AsyncPrimaryAuth.new(deviceprint=dp,
                            antifraud_deviceprint=generate_antifraud_deviceprint(dp))
async with auth:
    try:
        bundle = await auth.login(login, password, store_login=True)
    except PinOtpRequired:                                     # Sber 发来了短信
        bundle = await auth.confirm_otp(sms_code)
    if bundle is None:                                         # 需要设置新 PIN
        bundle = await auth.create_pin("12345")
    bundle.save("profile.json")                                # 原子写入，mode 0600
```

第 2 步 —— 此后凭 PIN 直接读取（示例：[examples/quickstart.py](examples/quickstart.py)）：

```python
from sber_unofficial import AsyncSberClient

async with await AsyncSberClient.from_pin_profile("profile.json", pin="12345") as sber:
    portfolio = await sber.portfolio()                         # 一次请求取回卡 + 账户
    for card in portfolio.cards:
        print(card.name, card.last4, card.balance)             # Money(amount, currency)
    for op in await sber.operations.list(limit=20):
        print(op.date, op.amount, op.description)
```

**可选** —— 如果你更习惯终端，SDK 自带一个无需智能体的 CLI：
`sber-unofficial enroll` → `sber-unofficial balances/operations`（见 [docs/SDK.en.md](docs/SDK.en.md)，英文）。

完整参考（构造器、认证、实体、错误、转账、CLI）——
[docs/SDK.en.md](docs/SDK.en.md)（英文，暂无中文版）；认证细节与
证据见 [AUTHENTICATION.md](AUTHENTICATION.md)。

## 检查一切是否就位

<p align="center"><img src="{{IMG}}/status.svg" alt="sber-unofficial-mcp status" width="560"></p>

- 机密防护模型及其具体保障机制 —— 见 [MCP 文档 §1 与 §8](docs/mcp/README.zh.md)。
- 发现漏洞 —— 见 [SECURITY.md](SECURITY.md)（不要通过公开 issue 提交）。
- 欢迎提交 PR 与 issue —— 见 [CONTRIBUTING.md](CONTRIBUTING.md)。最重要的规则：
  **绝不提交真实凭据、cookie、deviceprint、会话、HAR 与余额。**
{{STARS_SECTION}}{{CONTRIBUTORS_SECTION}}
## 许可证

[MIT](LICENSE)。完整免责声明见 [DISCLAIMER.md](DISCLAIMER.md)。
本项目为非官方项目，与俄罗斯联邦储蓄银行（ПАО Сбербанк）无关；
使用产生的一切责任由使用者自负。

<p align="center"><sub>图形与 README 由脚本生成：<code>python tools/render_brand.py</code> → <code>docs/img/</code> · 版本 {{VERSION}}</sub></p>
