<p align="center"><img src="docs/mcp/img/banner.svg" alt="SBER MCP" width="640"></p>

<h1 align="center">sber-mcp</h1>

<p align="center">
  Неофициальный <b>MCP-сервер</b> и async <b>SDK</b> для СберБанк Онлайн:
  вход, чтение продуктов и операций, перевод между своими продуктами —
  <b>напрямую, client&nbsp;↔&nbsp;Сбербанк</b>.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue.svg" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/MCP-server-21A038.svg" alt="MCP server">
  <a href="https://github.com/ex3lite/sber-mcp/actions/workflows/ci.yml"><img src="https://github.com/ex3lite/sber-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  Документация: <a href="docs/mcp/README.ru.md"><b>RU</b></a> ·
  <a href="docs/mcp/README.en.md">EN</a> ·
  <a href="docs/mcp/README.zh.md">中文</a>
</p>

> **Неофициальный проект.** Не связан с ПАО Сбербанк. Использование может нарушать
> условия сервиса и привести к блокировке аккаунта; работает с реальными деньгами и
> учётными данными. Никаких гарантий и никакой ответственности —
> [DISCLAIMER.md](DISCLAIMER.md) · [LICENSE](LICENSE).

Агент отвечает на вопрос пользователя, вызвав инструмент MCP:

<p align="center"><img src="docs/mcp/img/claude-chat.svg" alt="Агент отвечает через MCP" width="720"></p>

## Что это

Дайте своему агенту (Claude, Codex, Cursor) доступ к СберБанк Онлайн. Сервер
поднимает сохранённую сессию, отдаёт продукты и операции и проводит переводы между
своими продуктами через явное подтверждение человеком. Под капотом — async SDK,
работающий прямыми HTTP-запросами, без Chrome, WebDriver и HAR.

- **Прямо client ↔ Сбербанк.** Никаких сторонних сервисов, прокси или облаков в
  цепочке — трафик идёт с вашей машины напрямую на сервера Сбербанка. Данные не
  проходят через инфраструктуру проекта, потому что её нет.
- **Секреты никогда не проходят через агента.** Ни один инструмент не принимает и
  не возвращает логин, пароль, PIN, OTP, deviceprint, cookie или токен. Разовые
  секреты человек записывает в файл `0600`, сервер читает его и удаляет до сетевого
  вызова. Подробно — [док MCP §1](docs/mcp/README.ru.md).
- **Агент не управляет сессиями.** Логин один раз — дальше `sber_products()` и
  прочее без `session_id`; активную сессию держит сервер.
- **Переводы под контролем человека.** `prepare` рассчитывает, `confirm` исполняет
  только после явного «да»; токен прожигается до сети, повтор не отправляет деньги дважды.

## Быстрый старт

**1. Установка** (команда `sber-unofficial-mcp`):
```bash
git clone https://github.com/ex3lite/sber-mcp && cd sber-mcp
uv tool install ".[mcp]"        # или: pip install ".[mcp]"
```

**2. Вход одной командой.** Интерактивно (скрытым вводом) спросит логин, пароль,
SMS-код и новый PIN, сам сгенерирует device-отпечаток, сохранит профиль в `0600`.
Ни кук, ни HAR, ни ручного редактирования файлов:
```bash
sber-unofficial-mcp login
sber-unofficial-mcp status      # проверить, что профиль сохранён
```

**3. Подключите к агенту** (см. ниже). Дальше сервер входит сам по сохранённому профилю.

> `sber_transfer_confirm` двигает реальные деньги. **Не** добавляйте её в авто-разрешения.

## Подключение агента

<details open>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add sber -- sber-unofficial-mcp
```
</details>

<details>
<summary><b>Claude Desktop</b> — <code>claude_desktop_config.json</code></summary>

```json
{
  "mcpServers": {
    "sber": { "command": "sber-unofficial-mcp" }
  }
}
```
</details>

<details>
<summary><b>Codex</b> — <code>~/.codex/config.toml</code></summary>

```toml
[mcp_servers.sber]
command = "sber-unofficial-mcp"
```
</details>

<details>
<summary><b>Cursor</b> — <code>~/.cursor/mcp.json</code></summary>

```json
{
  "mcpServers": {
    "sber": { "command": "sber-unofficial-mcp" }
  }
}
```
</details>

## Как это выглядит

<p align="center"><img src="docs/mcp/img/login.svg" alt="Вход одной командой" width="720"></p>
<p align="center"><img src="docs/mcp/img/status.svg" alt="Статус профиля" width="520"></p>

## Инструменты

14 инструментов: `sber_setup_status`, `sber_auth_start/continue/resend_otp`,
`sber_session_info/close`, `sber_products`, `sber_operations`,
`sber_operations_page`, `sber_card_rename`, `sber_transfer_start/prepare/confirm`,
`sber_transfer_resolve_uncertain`. Полный справочник, конверт результата и
`next_action`, runbook для агента — в [документации MCP](docs/mcp/README.ru.md).

## Под капотом: async SDK

MCP-сервер — тонкая обёртка над `sber_unofficial` — async SDK прямых HTTP-запросов
(SRP-логин, RSA-OAEP шифрование PIN, двухфазный перевод, PIN-релогин без браузера).
Его можно использовать и без MCP. Справочник SDK: [docs/SDK.ru.md](docs/SDK.ru.md);
детали авторизации и доказательства — [AUTHENTICATION.md](AUTHENTICATION.md).

## Безопасность и вклад

- Модель защиты секретов и что именно её обеспечивает — [док MCP §1 и §8](docs/mcp/README.ru.md).
- Нашли уязвимость — [SECURITY.md](SECURITY.md) (не через публичный issue).
- PR и issue приветствуются — [CONTRIBUTING.md](CONTRIBUTING.md). Главное правило:
  **никогда не коммитить реальные креды, куки, deviceprint, сессии, HAR и балансы.**

## Лицензия

[MIT](LICENSE). Полный отказ от ответственности — [DISCLAIMER.md](DISCLAIMER.md).
Неофициальный проект, не связан с ПАО Сбербанк; вся ответственность за
использование — на пользователе.
