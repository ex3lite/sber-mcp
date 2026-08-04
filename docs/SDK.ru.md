# Неофициальный async SDK СберБанк Онлайн

> Языки SDK-дока: **RU** · [EN](SDK.en.md). Обзор проекта, MCP-сервер и
> подключение агентов — в [главном README](../README.md). Документация MCP:
> [RU](mcp/README.ru.md) · [EN](mcp/README.en.md) · [中文](mcp/README.zh.md).

Python SDK работает прямыми HTTP-запросами, без Chrome, WebDriver, CDP и без HAR.
Ставится с одним `certifi`+`curl-cffi` (зависимости MCP не требуются). Возможности:

- карты, счета и текущие доступные балансы;
- историю операций по всем продуктам или конкретному `card:<id>`,
  `ct-account:<id>` либо `account:<id>`;
- пользовательское название карты;
- перевод между собственными картами/счетами через двухфазный workflow.

Read-запросы и мутации имеют разные allowlist и replay-политику. Перевод сначала
готовится до экрана summary и выполняется только отдельным `confirm()`.
Mutation POST никогда автоматически не повторяется; PIN-релогин с единичным
повтором разрешён только для безопасных read-запросов.
Отмена asyncio-задачи после начала mutation POST возвращается как
`MutationUncertain`, а не маскируется обычным `CancelledError`.

> **Неофициальный проект.** Не связан с ПАО Сбербанк. Использование может нарушать
> условия сервиса и привести к блокировке аккаунта; работает с реальными деньгами и
> учётными данными. Никаких гарантий и никакой ответственности —
> [DISCLAIMER.md](../DISCLAIMER.md) · [LICENSE](../LICENSE).

**MCP-сервер** (отдельный пакет `sber-unofficial-mcp`) даёт агенту авторизацию, чтение и переводы,
причём секреты никогда не проходят через агента. Документация на трёх языках:
[RU](mcp/README.ru.md) · [EN](mcp/README.en.md) · [中文](mcp/README.zh.md).

## Что является access token

Для актуальных web-запросов products/operations отдельного OAuth
`access_token`, `refresh_token` или `Authorization: Bearer` не найдено.
Авторизация основана на post-login cookie-сессии:

- `UFS-TOKEN` — Secure/HttpOnly cookie, а не Bearer;
- актуальный Android-клиент моделирует UFS auth ровно как `UFS-SESSION`,
  `UFS-TOKEN`, `SWJSESSIONID`;
- `/web/auth/api/v2/token` синхронизирует CBRO settings/session marker и не
  выдаёт SDK-visible access token;
- legacy `/api/warmUpSession` не является refresh-token flow; текущие
  products/operations работают без него.

Live leave-one-out тест read-only web API подтвердил минимальный набор из двух значений:
`UFS-SESSION` и `UFS-TOKEN`. `SWJSESSIONID` для products/operations не нужен.
Публичный `SberCredentials` принимает только эти два значения. SDK сам
назначает им domain `.online.sberbank.ru`, path `/`, Secure и HttpOnly.
`SessionBundle` оставлен как совместимый fallback для полного browser jar и
миграции старых экспортов. Подробные доказательства и текущий статус live-
проверки: [AUTHENTICATION.md](../AUTHENTICATION.md).

## Установка

SDK ставится без зависимостей MCP (`certifi`+`curl-cffi`+`tzdata`):

```bash
pip install sber-unofficial-sdk         # чистый SDK
# из исходников: git clone https://github.com/ex3lite/sber-mcp && cd sber-mcp && uv sync
```

Пакет даёт модуль `sber_unofficial` и console-script `sber-unofficial` (SDK CLI,
ниже). MCP-сервер — отдельный пакет: `pip install sber-unofficial-mcp`.

## Быстрый старт

Весь пайплайн — **в коде, без CLI и без браузера**: `deviceprint` генерирует сам
SDK (`generate_deviceprint()`). Первый вход (один раз) — полный пример в
[examples/first_login.py](../examples/first_login.py):

```python
from sber_unofficial import (AsyncPrimaryAuth, PinOtpRequired,
                             generate_deviceprint, generate_antifraud_deviceprint)

dp = generate_deviceprint()
auth = AsyncPrimaryAuth.new(deviceprint=dp,
                            antifraud_deviceprint=generate_antifraud_deviceprint(dp))
async with auth:
    try:
        bundle = await auth.login(login, password, store_login=True)
    except PinOtpRequired:
        bundle = await auth.confirm_otp(sms_code)
    if bundle is None:                    # сервер просит новый PIN
        bundle = await auth.create_pin("12345")
    bundle.save("profile.json")
```

Дальше — чтение по сохранённому профилю (`sber-unofficial enroll` /
`sber-unofficial-mcp login` — опциональные альтернативы первого шага):

```python
import asyncio
from pathlib import Path
from sber_unofficial import AsyncSberClient

async def main():
    async with await AsyncSberClient.from_pin_profile(
        Path("~/sber/profile.json").expanduser(), pin="12345",
    ) as sber:
        portfolio = await sber.portfolio()          # один запрос: карты + счета
        for card in portfolio.cards:
            print(card.name, card.last4, card.balance)     # balance: Money | None
        for op in await sber.operations.list(limit=20):
            print(op.date, op.amount, op.description)

asyncio.run(main())
```

Запускаемый вариант — [examples/quickstart.py](../examples/quickstart.py). Тот же
результат из терминала, без агента:

```bash
sber-unofficial balances   ~/sber/profile.json --output ~/sber/balances.json
sber-unofficial operations ~/sber/profile.json --output ~/sber/ops.json --resource card:12345
```

## Авторизация без HAR

HAR не нужен ни для одного из способов входа. Он импортирует только
наблюдавшиеся User-Agent и Client Hints; без него transport использует свой
согласованный Chromium TLS/header profile (`chrome146`), сам вычисляет endpoints
и проходит auth. HAR обязателен единственно в legacy-команде `import-session`
(миграция старого browser-jar).

Каждый способ требует своих входных данных из браузера (см. таблицу): `enroll`
достаточно логина/пароля плюс `deviceprint`; `pin-login` нужен полный Chrome
cookie export; `from_credentials` — пара `UFS-SESSION`/`UFS-TOKEN`. Общее одно:
HAR не нужен. Отдельно стоит `deviceprint` (строка `window.bfd.getData()`) — это
не HAR и не секрет сессии, а antifraud-отпечаток устройства; он снимается из
браузера один раз и хранится в приватном файле `mode 0600`.

Выберите точку входа по тому, что у вас уже есть:

| Что уже есть | Способ | HAR |
|---|---|---|
| логин + пароль (первый вход) | `AsyncPrimaryAuth` / CLI `enroll` | не нужен |
| браузер уже помнит PIN (Chrome cookie export) | `AsyncPinAuth.from_browser_cookies` / CLI `pin-login` | не нужен |
| сохранённый профиль/сессия | `AsyncSberClient.from_session_file` / `from_pin_profile` | не нужен |
| только `UFS-SESSION` + `UFS-TOKEN` | `AsyncSberClient.from_credentials` | не нужен |

Полные примеры первичного входа и remembered-PIN — в разделах ниже (`--har` в
обеих командах опционален). Повторный вход без всякого браузера:

```python
import os
from pathlib import Path
from sber_unofficial import AsyncSberClient, SberCredentials

# (в) по сохранённому профилю (клиент — контекст-менеджер, закрывает транспорт)
async with AsyncSberClient.from_session_file(Path("~/sber/profile.json").expanduser()) as sber:
    products = await sber.products.get()

# (г) только по двум cookie-значениям — api_base клиент найдёт сам через bootstrap
credentials = SberCredentials(
    ufs_session=os.environ["SBER_UFS_SESSION"],
    ufs_token=os.environ["SBER_UFS_TOKEN"],
)
async with AsyncSberClient.from_credentials(credentials) as sber:
    products = await sber.products.get()
```

## Вход по PIN без браузера

PIN-вход работает прямыми HTTP-запросами. Нужен полный Chrome JSON cookie
export того браузера, для которого сайт уже показывает пятизначный PIN. Одна
пара `UFS-SESSION`/`UFS-TOKEN` для нового PIN-входа недостаточна: remembered-
browser и активные auth cookies должны вращаться одним jar.

CLI принимает PIN и возможный SMS-код через скрытый интерактивный prompt — не
через аргументы или environment:

```bash
chmod 600 /path/to/sber-cookies.json /path/to/deviceprint.txt

uv run sber-unofficial pin-login /path/to/sber-cookies.json \
  --deviceprint-file /path/to/deviceprint.txt \
  --output /path/to/sber.session.json
```

Если сервер запросит captcha, CLI сохранит картинку в приватный временный файл,
покажет путь и запросит ответ. Итоговый `SessionBundle` создаётся атомарно с
mode `0600` и содержит весь обновлённый jar, необходимый как для фоновых API-
запросов, так и для следующего PIN-входа.

Тот же flow через Python API:

```python
import asyncio
from getpass import getpass
from pathlib import Path

from sber_unofficial import AsyncPinAuth, PinOtpRequired


async def login():
    cookies = Path("/path/to/sber-cookies.json")
    deviceprint = Path("/path/to/deviceprint.txt").read_text().rstrip("\r\n")
    async with AsyncPinAuth.from_browser_cookies(cookies, deviceprint=deviceprint) as auth:
        try:
            return await auth.login(getpass("PIN: "))
        except PinOtpRequired:
            return await auth.confirm_otp(getpass("SMS-код: "))


bundle = asyncio.run(login())
bundle.save(Path("/path/to/sber.session.json"))
```

`AsyncPinAuth` каждый раз получает актуальные `baseApiUrl`, `processId` и SRP-
параметры из `window.config`, выполняет точный SHA-512 SRP фронтенда, проверяет
серверный `srp_R`, вращает CSRF/cookies и учитывает текущий seamless POST-
redirect с последующим `/api/front/ready`. `PinCaptchaRequired` содержит только безопасные URL captcha; байты
загружаются методом `fetch_captcha()`. PIN не записывается в объект или bundle.
Неясные transport failures не повторяются автоматически, потому что сервер мог
уже засчитать попытку.

`--har` необязателен: он импортирует только наблюдавшиеся User-Agent, Client
Hints и fetch headers. Без него transport использует свой согласованный
Chromium TLS/header profile; HAR не нужен для вычисления endpoints или auth.

### Полный профиль и автоматический PIN-релогин

Для фонового клиента нужен `SessionBundle` версии 3: полный remembered-cookie
jar, browser headers, raw `deviceprint`, опциональный opaque
`antifraud_deviceprint` и последние динамические UFS hosts. После
первого успешного PIN-входа это один приватный файл, а не набор Netscape cookies.

```python
import asyncio
import subprocess
from pathlib import Path

from sber_unofficial import AsyncSberClient


def pin_from_keychain() -> str:
    return subprocess.run(
        [
            "security", "find-generic-password",
            "-s", "sber-unofficial-pin",
            "-a", "online.sberbank.ru",
            "-w",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.rstrip("\r\n")


async def main() -> None:
    profile = Path.home() / ".config/sber-unofficial/profile.json"
    client = await AsyncSberClient.from_pin_profile(profile, pin=pin_from_keychain)
    async with client:
        products = await client.products.get()
        print([(card.name, card.balance) for card in products.cards])


asyncio.run(main())
```

Клиент сначала использует текущую UFS-сессию. При первом redirect/`401`/`403`
он под одним async-lock выполняет ровно один remembered-PIN flow, атомарно
сохраняет полный обновлённый профиль, заменяет transport и повторяет исходный
read-only запрос один раз. Конкурентные запросы используют результат того же
входа. Для production рекомендуется callback к Keychain, чтобы PIN не лежал
строкой в конфиге или environment.

### Первичный вход и создание PIN

`AsyncPrimaryAuth` воспроизводит cold-browser ветку (HAR нужен лишь как источник
наблюдаемых заголовков): login/password SRP, SMS challenge, RSA-OAEP шифрование нового PIN,
`/api/v1/auth`, seamless redirect и UFS ready-check. Логин/пароль, SMS и PIN
должны поступать из интерактивного prompt или secret store; в bundle они не
сохраняются. Точная форма запросов покрыта контрактным HAR-тестом, а RSA-OAEP
проверен на реальном 2048-bit публичном ключе из capture.

Интерактивный CLI не принимает секреты аргументами:

```bash
uv run sber-unofficial enroll \
  --deviceprint-file /path/to/deviceprint.txt \
  --captcha-output /private/tmp/sber-enroll-captcha.png \
  --output ~/.config/sber-unofficial/profile.json
```

CLI запросит login, пароль, SMS и новый PIN, сохранит профиль атомарно с mode
`0600`. При captcha он сохранит файл с mode `0600`, запросит код и продолжит тот
же auth-процесс с вращаемым token. Если сервер завершит вход без enrollment
нового PIN, готовый профиль сохраняется сразу.

## Auth без Netscape cookies

```python
import asyncio
import os
from pathlib import Path

from sber_unofficial import AsyncSberClient, SberCredentials


async def main() -> None:
    credentials = SberCredentials(
        ufs_session=os.environ["SBER_UFS_SESSION"],
        ufs_token=os.environ["SBER_UFS_TOKEN"],
    )

    async with AsyncSberClient.from_credentials(
        credentials,
        session_path=Path.home() / ".config/sber-unofficial/session.json",
    ) as sber:
        products = await sber.products.get()

        # Также доступна актуальная пара после Set-Cookie rotation.
        rotated = sber.session.credentials()


asyncio.run(main())
```

Не логируйте поля `SberCredentials` и храните их в Keychain/secret manager.
`repr()` объекта всегда скрывает значения. User-Agent и Client Hints не входят
в credentials: это transport profile, а не банковские секреты.
`session_path` включает атомарное автосохранение после каждого успешного
business/warm-up запроса. Если secret manager обновляется самим приложением,
параметр можно не задавать и забирать новые значения через `session.credentials()`.

`api_base` не является частью credentials и не является постоянной константой
протокола. При первом business-запросе `from_credentials()` повторяет frontend
bootstrap: получает `/app/main`, извлекает `ufsHost`, затем читает
`ufs.block.root.url` из `{ufsHost}/main`. Discovery выполняется один раз на
клиент даже при конкурентных запросах и использует тот же cookie jar.

Явный override парой `api_base` + `web_base` отключает discovery и оставлен для
диагностики/тестов:

```python
client = AsyncSberClient.from_credentials(
    credentials,
    api_base="https://web-standin2.online.sberbank.ru",
    web_base="https://web2.online.sberbank.ru",
)
```

Redirect/`401`/`403` во время discovery считаются истёкшей сессией. Некорректный,
конфликтующий или внешний host отклоняется без fallback на старый stand-in.

## Миграция старого browser export

Сначала сделайте оба файла приватными: HAR может содержать финансовые ответы,
даже если auth headers были санитизированы.

```bash
chmod 600 ~/sber/capture.har \
  ~/sber/cookies.txt
```

Затем соберите версионированный bundle. Команда полностью офлайн и не отправляет
запросов в Сбер:

```bash
uv run sber-unofficial import-session \
  ~/sber/capture.har \
  --cookies ~/sber/cookies.txt \
  --output ~/sber/profile.json
```

После этого SDK может загрузить `sber.session.json` или извлечь из него только
два значения через `SberCredentials.from_bundle(bundle)`. Bundle создаётся
атомарно с правами `0600`, но остаётся незашифрованным банковским секретом.
Не коммитьте его и по возможности храните в Keychain/secret store.

Проверить metadata без вывода значений:

```bash
uv run sber-unofficial inspect-session ~/sber/profile.json
```

## Async SDK

```python
import asyncio
from datetime import date
from pathlib import Path

from sber_unofficial import AsyncSberClient, SessionBundle


async def main() -> None:
    session_path = Path("~/sber/profile.json")
    bundle = SessionBundle.load(session_path)

    async with AsyncSberClient(bundle) as sber:
        products = await sber.products.get(force_update=False)

        card = products.cards[0]
        operations = await sber.operations.list(
            resource=f"card:{card.id}",
            from_=date(2026, 1, 1),
            to=date(2026, 7, 13),
        )

        # Сохраняет cookie rotation из Set-Cookie; значения не логируются.
        sber.session.export(session_path)


asyncio.run(main())
```

Для потоковой обработки страниц без накопления всей истории:

```python
async for operation in sber.operations.iter(resource=f"card:{card.id}"):
    print(operation.id, operation.date, operation.amount, operation.balance_after)
```

### Детали операции, лимиты карты, аналитика (PFM)

```python
from datetime import date

# Детали одной операции по её uohId (из operations.list / .iter)
detail = await sber.operations.details(operation.id)
print(detail.title, detail.state, detail.amount)
for field in detail.fields:
    print(field.name, field.value)

# Лимиты и кредитные условия карты (полный PAN не хранится — только last4)
info = await sber.cards.info(card.id)          # tuple[CardInfo, ...]
c = info[0]
print(c.last4, c.card_holder, c.expire_date)
print(c.limits.available, c.limits.purchase, c.limits.available_total)
if c.credit:
    print(c.credit.limit, c.credit.debt, c.credit.min_payment, c.credit.min_payment_date)

limits = await sber.cards.limits(card.id)      # быстрый доступ к CardLimits | None

# PFM-аналитика: траты по категориям за период
amounts = await sber.analytics.amounts(
    from_=date(2026, 8, 1), to=date(2026, 8, 31), income_type="outcome",
)
for period in amounts.periods:
    print(period.income_type, period.national_amount)
    for cat in period.categories:
        print(" ", cat.name, cat.national_amount, cat.count_operations)
```

Эти три read-эндпоинта восстановлены из реального трафика и входят в read-only
allowlist наравне с `products`/`operations`.

### Объекты карт и счетов

`products.get()` по-прежнему возвращает чистые frozen-модели для сериализации и
офлайн-анализа. Для прикладного кода есть client-bound snapshot с методами:

```python
from datetime import date

portfolio = await sber.portfolio()

card = portfolio.cards[0]                 # BankCard, одновременно isinstance(Card)
print(card.balance, card.operation_resource)
await card.operations(from_=date(2026, 1, 1))
await card.rename("Основная карта")

account = card.account                    # BankAccount | None
if account is not None:
    print(account.balance, account.cards) # у счёта может быть 0..N карт
    await account.operations()
```

Короткие способы получить те же bound-объекты (каждый делает новый запрос
products):

```python
cards = await sber.cards.list()
accounts = await sber.accounts.list()
```

Связи вычисляются внутри одного snapshot строго по правилу фронтенда
`card.isCTA && card.cardAccount == ctaccount.number`. Поэтому `card.account is
None` означает «счёт не удалось разрешить из этого ответа», а не обязательно
«счёта в банке нет». После переименования или изменения баланса получите новый
snapshot через `await sber.portfolio(force_update=True)`.

У `BankAccount.kind` сейчас два наблюдаемых значения: `ctaccount` использует для
истории `ct-account:<id>`, а `account` — `account:<id>`. Для перевода bound-объекты
сопоставляются точно: карта — `card:<id>`, платёжный счёт —
`transactionAccount:<id>`, обычный счёт — `account:<id>`. `transfer_to()` каждый
раз получает свежий `START.references` и вызывает только `prepare()`: деньги не
переводятся, пока приложение отдельно не вызовет `confirm()`.

## Переименование карты и перевод между своими картами/счетами

Write-запросы требуют точное значение `window.bfd.getEncodedData()`, которое
фронтенд кладёт в `rsa-antifraud-device-print`. Это отдельное значение: raw
`window.bfd.getData()`, используемое PIN-входом, нельзя вместо него URL-кодировать
наугад. Его можно импортировать из приватного HAR без вывода значения:

```python
from pathlib import Path

from sber_unofficial import SessionBundle

profile_path = Path.home() / ".config/sber-unofficial/profile.json"
profile = SessionBundle.load(profile_path).with_antifraud_from_har(
    Path("/private/path/ChangeCardName.har")
)
profile.save(profile_path)  # атомарно, mode 0600; значение в repr скрыто
```

Переименование — один подтверждённый HAR endpoint. Имя проверяется так же, как
во фронтенде: 1–56 символов, русские/латинские буквы, цифры, пробел, `-`, `,`,
`.`. Валидный ответ `success=false` возвращается как `ApiRejected` с полями
`code/title/text/uuid/system`; наблюдаемые фронтендом специальные коды — `3` и `5`.

```python
client = await AsyncSberClient.from_pin_profile(profile_path, pin=pin_provider)
async with client as sber:
    # Безопасный read preflight при необходимости обновит истёкшую PIN-сессию.
    products = await sber.products.get()
    card = next(card for card in products.cards if card.name == "Старая карта")
    await sber.cards.rename(card.id, "Основная карта")
    products = await sber.products.get(force_update=True)
```

Перевод воспроизводит пять captured workflow-вызовов. В серверном списке могут
быть платёжные счета, обычные счета и карты любого типа; SDK не фильтрует их по
`Card.type` или признаку business. Удобный объектный API сам открывает свежий
draft и вернёт ошибку до `EVENT next`, если точного ID продукта нет в разрешённых
сервером источниках или получателях:

```python
from decimal import Decimal

async with client as sber:
    portfolio = await sber.portfolio()
    source = next(card for card in portfolio.cards if card.name == "ОСНОВНАЯ КАРТА")
    destination = next(account for account in portfolio.accounts if account.name == "Сбережения")

    prepared = await source.transfer_to(destination, Decimal("100.00"))
    # До этой явной границы деньги не отправлены.
    result = await sber.transfers.confirm(prepared)
```

`BankCard.transfer_to()` не подменяет карту связанным счётом. Если сервер показал
только счёт, выберите его явно через `card.account`. Низкоуровневый вариант нужен,
когда приложение хочет сначала показать пользователю все разрешённые сервером
направления. ID в нём берутся только из `start()`:

```python
from decimal import Decimal

client = await AsyncSberClient.from_pin_profile(profile_path, pin=pin_provider)
async with client as sber:
    # Mutation-запросы не переигрываются: сначала обновляем PIN-сессию безопасным read.
    await sber.products.get()
    draft = await sber.transfers.start()
    for resource in draft.sources:
        print(resource.id, resource.name, resource.currency)

    prepared = await sber.transfers.prepare(
        draft,
        source_id=draft.sources[0].id,
        destination_id=draft.destinations[0].id,
        amount=Decimal("100.00"),
        currency="RUB",
    )

    # Единственная необратимая граница. Вызывайте только после собственного UI-confirm.
    result = await sber.transfers.confirm(prepared)
```

Один `PreparedTransfer` можно передать в `confirm()` только один раз в экземпляре
клиента. Все три confirmation POST выполняются под единым write-lock; другой
write-запрос или PIN-релогин между ними не вклинится. Успех принимается только
при наличии `srcDocumentId` и captured финального маркера `level=done`.
После успешного `confirm()` вызывающее приложение должно сохранить
`TransferResult.document_id` вместе с source/destination, суммой, временем
подтверждения и перечитанными балансами. Это единственный устойчивый audit trail
для последующей сверки истории; один только факт отсутствия исключения нельзя
считать достаточной записью о переводе.

Captured перевод между своими счетами прошёл без OTP. Если сервер вернёт другую
confirmation-ветку, SDK прекращает цепочку. Отдельного status/recovery endpoint
в HAR нет. Ошибка транспорта или неожиданный ответ после `confirm()` превращается
в `MutationUncertain`: такой перевод нельзя повторять вслепую, сначала проверьте
историю и балансы.

## Фоновый опрос без кода на каждый запрос

Пароль и SMS нужны для первичного enrollment, а не для каждого запроса. Пока
сервер принимает remembered-browser профиль, `from_pin_profile()` сам получает
новую короткую UFS-сессию по PIN. Первый ответ используется как baseline,
поэтому старые операции не выдаются как новые:

```python
import asyncio

from sber_unofficial import AsyncSberClient, AuthenticationExpired


async def watch(profile, pin_provider) -> None:
    try:
        client = await AsyncSberClient.from_pin_profile(profile, pin=pin_provider)
        async with client as sber:
            products = await sber.products.get()
            card = next(card for card in products.cards if card.name == "МОЯ БИЗНЕС КАРТА")
            resource = f"card:{card.id}"

            page = await sber.operations.page(resource=resource, limit=100)
            seen = {operation.id for operation in page.operations}

            while True:
                await asyncio.sleep(30)
                page = await sber.operations.page(resource=resource, limit=100)
                fresh = [operation for operation in page.operations if operation.id not in seen]
                for operation in reversed(fresh):
                    print(operation.date, operation.description, operation.amount)
                seen.update(operation.id for operation in page.operations)
    except AuthenticationExpired:
        print("Remembered-профиль отклонён: нужен интерактивный вход")
```

Обнаруженного `refresh_token` у этого web-flow нет. Автоматический PIN-вход
работает только пока действителен remembered-browser state; CAPTCHA, SMS или
отказ сервера передаются вызывающему коду и не обходятся бесконечными повторами.

Business-запросы не зависят от устаревшего warm-up endpoint. Явный
`sber.session.warm_up()` сохранён только для исследования старых сессий.
Пагинация операций последовательная, использует наблюдаемую схему N+1 и
дедупликацию по `uohId`.

## Расширение

`AsyncSberClient` принимает любой объект, реализующий публичный
`AsyncTransport` protocol. Это позволяет подставить mock, recorder или другой
HTTP-движок без изменения resource-классов:

```python
client = AsyncSberClient(bundle, transport=my_async_transport)
```

Пользовательский transport обязан не повторять POST автоматически; SDK не может
проверить внутреннюю retry-политику переданного стороннего объекта.

Штатный `CurlAsyncTransport` использует `curl_cffi.AsyncSession`, HTTP/2 и
ближайший доступный Chromium TLS profile. User-Agent, Client Hints, локаль,
Origin, Referer и fetch headers берутся из HAR без «исправления». Redirects
и автоматические повторы POST отключены, TLS CA закреплён на `certifi`, а proxy
из окружения явно отключён через `CURLOPT_PROXY=""`.

Новый ресурс добавляется отдельным service-классом и явным endpoint в
соответствующий read/mutation allowlist. Plugin registry и динамическая отправка произвольных URL намеренно
не предусмотрены.

## CLI с готовым SessionBundle

```bash
uv run sber-unofficial balances \
  ~/.config/sber-unofficial/profile.json \
  --pin-keychain-service sber-unofficial-pin \
  --pin-keychain-account online.sberbank.ru \
  --output /private/tmp/sber-balances.json

uv run sber-unofficial operations \
  ~/.config/sber-unofficial/profile.json \
  --pin-keychain-service sber-unofficial-pin \
  --pin-keychain-account online.sberbank.ru \
  --resource card:PRODUCT_ID \
  --from 2026-01-01 \
  --to 2026-07-13 \
  --output /private/tmp/sber-operations.json
```

Оба Keychain-флага задаются только парой; PIN читается лениво лишь когда реально
нужен релогин. Без них сохраняется старый режим готовой UFS-сессии через
`from_session_file()`. Файлы результатов создаются с правами `0600`. Без
`--from/--to` запрашиваются последние 120 дней.

## Модели и ошибки

Публичные frozen/slots dataclasses: `Money`, `Account`, `Card`, `Products`,
`Operation`, `OperationsPage`, `Resource`, `TransferResource`, `TransferDraft`,
`PreparedTransfer`, `TransferResult`. Для операции `amount` — сумма
транзакции, а `balance_after` — наблюдаемый остаток ресурса после неё, когда API
возвращает resource-shaped `billingAmount`. Поля `balance_after_resource_id` и
`balance_after_resource_name` указывают этот billing-ресурс; он не обязан
совпадать с картой из фильтра запроса. PAN в текстовых полях маскируется до
последних четырёх цифр.

Основные ошибки: `MissingSession`, `InsecureSessionFile`,
`AuthenticationExpired`, `TransportError`, `ApiError`, `ApiRejected`,
`MutationUncertain`, `PinAuthError`,
`PinCaptchaRequired`, `PinOtpRequired`.

Старый sync API в `sber_client.py` оставлен для совместимости как репо-локальный
shim над `sber_unofficial._http` и в колесе не поставляется. Общие примитивы
живут в `sber_unofficial._http`, парсер — в `sber_unofficial.models` и
`sber_unofficial.har`. Новый код следует писать через `AsyncSberClient`: одна
async-сессия должна жить в одном event loop.

## Проверка проекта

```bash
uv run pytest -q
uv build
```

Все тесты используют fake transport и локальные файлы. Они не обращаются к
Сберу. Сохранённые JS можно извлечь офлайн через `tools/extract_har_js.py`.
Детали и доказательства по авторизации — [AUTHENTICATION.md](../AUTHENTICATION.md).

## Ограничения

- Remembered PIN/SRP, captcha/SMS, первичный login/password SRP и создание нового
  PIN реализованы из актуального web bundle и полного HAR. Cold-browser ветка
  проверена офлайн по capture, но не запускалась против live-аккаунта повторно.
- Два auth-поля подтверждены одной свежей web-сессией: оба обязательны по
  leave-one-out, а `SWJSESSIONID` не нужен. Для стабильного контракта результат
  желательно повторить после следующего независимого входа.
- Сессия может быть связана сервером с устройством, IP, fingerprint или
  antifraud state; переносимость не гарантируется.
- Автоматический PIN-релогин зависит от remembered-cookie/deviceprint профиля.
  Его срок и дополнительные CAPTCHA/SMS решения определяет сервер; гарантии
  бессрочной фоновой работы нет.
- `antifraud_deviceprint` импортируется из фактического `getEncodedData()` и
  может устаревать; генерация свежего BFDS fingerprint без браузера этим HAR не
  доказана.
- Write-контракты восстановлены офлайн по двум HAR. Реальный перевод из SDK не
  запускался намеренно; захвачена только no-OTP ветка между своими счетами.
