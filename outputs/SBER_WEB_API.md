# СберБанк Онлайн: пассивно восстановленные контракты

Снимок анализа: 13 июля 2026 года. В браузере наблюдалась сборка `03.019.00`, commit `be927307fedc4b0a3e8f7` от 22 июня 2026 года. После запрета на сетевые действия анализ выполнялся только по уже загруженному DOM, накопленному журналу Network и сохранённым JS/source map.

## Что достаточно для финансового анализатора

Нужны два ответа:

| Данные | Метод и путь | Назначение |
|---|---|---|
| Карты, счета, текущие доступные суммы | `POST /main-screen/rest/v2/m1/web/section/meta` | Снимок продуктов |
| История | `POST /uoh-bh/v1/operations/list` | Операции с фильтром по карте/счёту |

Абсолютный `web-nodeN.online.sberbank.ru` нельзя фиксировать в коде: бандлы задают относительные пути, а host, cookies, служебные заголовки и кэш добавляет внешний транспорт `UFS`. SDK берёт назначенный host из runtime HTML/HAR.

## Сессия и транспорт

Оба HAR экспортированы без `Cookie`, `Set-Cookie` и `Authorization`, но отдельный Netscape `cookies.txt` содержит post-login cookie jar. На момент captures по domain/path/expiry для `web2` и `web-node2` подходили 18 общих domain cookies; две из них позднее истекли. Это лишь browser eligibility, а не доказательство минимального auth-набора. Host-only `JSESSIONID` для `online.sberbank.ru` и cookies с path `/app` на business-поддомены не отправляются. Ключевые session markers представлены cookies `UFS-SESSION`, `UFS-TOKEN`, `SWJSESSIONID` и `SBTSBOL_SESSION_TIMESTAMP`; значения намеренно нигде не приводятся.

Наблюдаемый request profile:

- HTTP/2;
- `Origin: https://online.sberbank.ru`;
- `Referer: https://online.sberbank.ru/`;
- `X-Requested-With: XMLHttpRequest`;
- `Content-Type: application/json;charset=UTF-8`;
- `Accept-Encoding: gzip, deflate, br, zstd`;
- точные UA и Client Hints из HAR.

Отдельного CSRF или Authorization header в capture нет. `ufs-session` встречается только как response header CBRO-подсистемы и не наблюдается в read-only products/operations requests.

Runtime задаёт `session.front.lifetime=900000`, `session.autorenew.debounce=60000` и `session.autorenew.events=click,scroll,wheel`. Bootstrap выполняет trailing-debounced `POST /api/warmUpSession` с `{}` и после успеха сбрасывает frontend end-session timer; Python-клиент повторяет warmup перед длительной сетевой активностью не чаще одного раза в 60 секунд.

Сам login/session-create в HAR отсутствует. `session.create.url=/sbtsbol/api/ufs/session/create` найден только как настройка, а наблюдавшийся CBRO `POST /web/auth/api/v2/token` вернул `404`. Поэтому SDK умеет продолжать уже выданную сессию, но не создаёт новую из логина/пароля/OTP.

## Продукты и балансы

Запрос:

```json
{
  "withData": true,
  "forceUpdate": false
}
```

`forceUpdate` фактически равен `Boolean(application.config.OPTWebRequest)` и поэтому не является гарантированной константой.

Наблюдаемая форма ответа:

```ts
type Money = {
  amount?: string | number
  currency?: {
    code?: string
    name?: string
  }
}

type ProductsResponse = {
  success: true | "true"
  body?: {
    sections?: {
      technicalSection?: {
        sectionProductData?: {
          ctaccounts?: { data?: CtAccount[] }
          sharingCtAccounts?: { data?: CtAccount[] }
          accounts?: { data?: Account[] }
          cardsInWallet?: { data?: Card[] }
          obpctaccounts?: { data?: OpenBankingAccount[] }
          sberThanks?: object
        }
      }
    }
  }
}

type CtAccount = {
  id?: string | number
  name?: string
  number?: string
  state?: string
  balance?: Money
  order?: number
  hidden?: boolean
  arrested?: boolean
  proxySign?: string
}

type Account = {
  id?: string | number
  name?: string
  number?: string
  state?: string
  balance?: Money
  accountType?: string
  arrested?: boolean
}

type Card = {
  id?: string | number
  name?: string
  number?: string
  type?: "debit" | "overdraft" | "credit" | "corporate" | string
  state?: "active" | "blocked" | "delivery" | string
  isCTA?: boolean
  cardAccount?: string
  availableLimit?: Money
  availableTotalLimit?: Money
  order?: number
  hidden?: boolean
  arrested?: boolean
  isMain?: boolean
  debtsInfo?: {
    OVDAmount?: Money
    minPayment?: Money
    minPaymentDate?: string
  }
}
```

Правила выбора суммы:

1. Платёжный счёт: `ctaccounts[].balance`.
2. Накопительный счёт: `accounts[].balance`.
3. Отдельная карта: `cardsInWallet[].availableLimit`.
4. Карта внутри счёта: `cardsInWallet[].availableTotalLimit`.
5. Связь карты со счётом: `card.isCTA && card.cardAccount === ctaccount.number`.
6. `sharingCtAccounts.data` объединяется с `ctaccounts.data`.

`availableLimit` кредитной карты — доступный лимит, а не собственные средства. Баланс родительского счёта и суммы его карт могут описывать одни и те же деньги, поэтому складывать их нельзя. Для общего капитала следует считать уникальные счета и только самостоятельные карты.

## Операции

Запрос:

```ts
type OperationsRequest = {
  paginationOffset: number
  paginationSize: number
  showHidden: boolean
  from?: string
  to?: string
  filterName?: string
  usedResource?: string | string[]
  fromAmount?: string | number
  toAmount?: string | number
  search?: string
  showNotTransactionBonuses?: true
  showOpenBanking?: true
  showNotification?: true
}
```

Фильтр одной карты имеет вид:

```json
{
  "usedResource": ["card:<product-id>"]
}
```

Для платёжного счёта из `ctaccounts[]` используется
`ct-account:<product-id>`, для накопительного из `accounts[]` —
`account:<product-id>`. UI-поля `filters`, `isFiltered`, `callingModule` и
`updateCache` в POST-тело не попадают.

Пагинация использует sentinel:

1. UI хочет 30 или 50 элементов.
2. В `paginationSize` отправляется `N + 1`.
3. Если получено `N + 1`, последний элемент означает наличие следующей страницы и не показывается.
4. Следующий offset увеличивается на `N`, поэтому в сыром HAR соседние ответы перекрываются одним элементом.
5. Дедупликация выполняется по `uohId`; более поздняя копия выигрывает.

Без явного периода клиент сначала запрашивает последние `countOfDaysForRequest` дней, обычно 120. При включённом feature flag `PlantanOnOperationsListF352`, если оперативное хранилище закончилось раньше размера страницы, клиент дополняет страницу из архива запросом с `to` на границе 120 дней и отдельным offset. При выключенном flag выполняется обычный единичный запрос.

Ответ:

```ts
type OperationsResponse = {
  success: boolean
  error?: { code?: string; uuid?: string }
  messages?: Array<{ code?: string; type?: string }>
  body: null | { operations: Operation[] }
}

type Operation = {
  uohId: string
  ufsId?: string
  date: string                     // dd.MM.yyyy'T'HH:mm:ss
  form: string
  type?: string
  classificationCode?: number
  creationChannel?: string
  state: {
    category: string               // executed, draft, cancel, ...
    name?: string
    description?: string
  }
  correspondent?: string
  description?: string
  operationAmount?: MoneyCode
  billingAmount?: MoneyCode & { id?: string; name?: string } // при id/name: остаток указанного billing-ресурса после операции
  nationalAmount?: MoneyCode
  commission?: MoneyCode
  tips?: MoneyCode
  fromResource?: Resource
  toResource?: Resource
  attributes?: {
    copyable?: boolean
    cashReceipt?: boolean
  }
  bonuses?: Array<{
    currency?: string
    income?: number
    outcome?: number
    delayedIncome?: number
  }>
  refusalReason?: string
  isHidden?: boolean
  imageUrl?: string
  badgeUrl?: string
  bankCode?: string
  creatorName?: string
  text?: string
  isFinancial?: boolean
}

type MoneyCode = {
  amount: string | number
  currencyCode: string
}

type Resource = {
  id?: string                    // card:<id>, ct-account:<id> или account:<id>
  displayedValue?: string
}
```

`operationAmount.amount` сохраняет знак ответа, но его нельзя просто приписать всем затронутым картам. Для внутреннего перевода могут одновременно присутствовать `fromResource` и `toResource`: в нормализованном карточном ledger источник получает `out` и отрицательную абсолютную сумму, получатель — `in` и положительную абсолютную сумму. Дата без зоны интерпретируется самим веб-клиентом как Москва (`+03:00`).

`billingAmount.id/name` идентифицируют ресурс для `balance_after`; он может не
совпадать с картой из `usedResource`, поэтому SDK сохраняет их отдельно как
`balance_after_resource_id/name`.

## Расходы по категориям

Главный экран дополнительно использует:

```http
POST /pfpv_alf_mb/v1.00/alf/amounts
```

Фактический запрос виджета:

```json
{
  "filter": {
    "from": "первый день текущего месяца",
    "to": "последний день текущего месяца",
    "incomeType": "outcome",
    "betweenOwnFilter": "on",
    "openBankingFilter": "off",
    "productFilters": [
      {"type": "CARD", "filter": "custom"},
      {"type": "CT_ACCOUNT", "filter": "custom"}
    ]
  },
  "display": {
    "showCategoryAmounts": true,
    "showProductAmounts": true
  }
}
```

Ответ содержит `body.amounts[]`; клиент использует `amounts[0]`. Для категории доказаны поля `id`, `externalId`, `name`, `visibleAmount`, `nationalAmount`, `countOperations`, `countHiddenOperations`, `hiddenCategoryFilter`. Полная форма `productAmounts` из имеющейся статики не восстанавливается.

## Офлайн-парсер

Офлайн-парсер живёт в пакете (`sber_unofficial.har`) и принимает HAR, извлекает
только два нужных POST-ответа и игнорирует cookies, токены и заголовки:

```bash
uv run python -m sber_unofficial.har --self-test
uv run python -m sber_unofficial.har /полный/путь/sber.har
```

Результат появится рядом как `sber.har.sber.json` с правами `0600`. Запись идёт через отдельный приватный временный файл и атомарную замену, поэтому существующая symlink не разыменовывается. Принимаются только HTTPS-записи самого `online.sberbank.ru` и его поддоменов.

В результате есть два связанных представления:

```ts
type ParsedMoney = {
  amount: string                  // Decimal сериализуется строкой
  currency: string
}

type ParsedResource = {
  type: string                    // card, account, unknown
  id: string                      // без префикса type:
}

type ParsedOperation = {
  id: string
  amount?: ParsedMoney            // исходный знак ответа
  from_resource?: ParsedResource
  to_resource?: ParsedResource
  scope_card_ids: string[]       // card-фильтры запросов, где встретилась операция
  // остальные поля Operation
}

type CardLedgerEntry = {
  operation_id: string
  card_id: string
  direction: "in" | "out" | "neutral" | "unknown"
  amount?: ParsedMoney            // знак уже относительно этой карты
}
```

Card ledger строится отдельно для каждого HAR-ответа до дедупликации: если один `uohId` пришёл для карты A с `-5`, а для карты B с `+5`, оба направления сохраняются. Затем перекрывающиеся raw-операции объединяются по `uohId`, а scopes разных отфильтрованных ответов сливаются. Поле `number` карты или счёта переносится только как последние четыре цифры. Валидные по Luhn номера карт в свободном тексте также маскируются, но имена, описания, внутренние IDs и история всё равно остаются чувствительными данными — JSON нельзя считать обезличенным.

HAR не содержит cookies, но сохраняет персональные financial responses, device/session-like identifiers и служебные response headers. Отдельный `cookies.txt` содержит активную банковскую сессию. Оба файла нельзя загружать в облако, коммитить или отправлять другим людям; после локального разбора их следует удалить.

## Что пока неизвестно

- Получение новой основной сессии: login/password/OTP и успешный `session/create` в captures отсутствуют.
- Формальная серверная обязательность полей: бандлы часто допускают отсутствие секций.
- Полная модель Open Banking и `productAmounts` PFM.
- Будущая стабильность путей и полей: это внутренние, неофициальные контракты без совместимости.

Для задачи «балансы + операции» post-login cookies и восстановленного UFS transport достаточно. Платёжные методы и подделка antifraud/device-print намеренно не реализуются.

## Локальные доказательства

- Операции, запрос и пагинация: [`region.operations-3.9.0-pretty.js`](../work/agent_operations/region.operations-3.9.0-pretty.js), строки 73449–73497, 73595–73845, 74890–75500, 76419–76587.
- Карты и балансы: [`region.products.cards-3.4.1-index.js`](../work/agent_products/region.products.cards-3.4.1-index.js), byte offsets 623014, 632738, 1521527–1522319.
- PFM: [`region.pfm.finances-1.2.0-index.js`](../work/agent_pfm/region.pfm.finances-1.2.0-index.js), byte offsets 495993–496490 и 1104463–1105137.
