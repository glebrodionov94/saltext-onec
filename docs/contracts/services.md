# ТНФ и настройки сервисов · 1.1.0rc1

Карточки для исходников `7bdebb26` с изменениями кандидата. [Сигнатуры](../api.md) не меняются. Ниже — примеры данных, а не вывод рабочего кластера. В примерах `C=12345678-1234-4234-8234-123456789abc`, `S=22345678-1234-4234-8234-123456789abc`; `cluster_admin` — ссылка на учётные данные Pillar. Подключение задаётся через `profile` **или** `connection`. UUID ненулевые. В execution кластер обязателен, в state допустимо разрешение единственного кластера. Salt ID — метка, а не имя ИБ или правило.

Для декларативных операций `test=True` в execution возвращает план, `test=False` — подтверждённое изменение. Повтор при совпадении — `{}` без записи. State отдаёт `name`, `result`, `changes`, `comment`: `null` при планируемом изменении, `true` при успехе или совпадении, `false` при ошибке. Проверки статических аргументов execution предшествуют авторизации и запросам RAC. Ошибка вызова — `InvocationError`; нарушение схемы, области, версии или предусловий на стороне провайдера — `SettingsError`, сбой команды или неподтверждённая запись — `CommandError`. Текст исключения не заменяет проверку фактического состояния.

## Правила назначения функциональности · `onec_rule`

Источник — `rule list` для пары `cluster`, `server` в порядке RAC. State также разрешает уникальную пару `agent_host`, `agent_port` вместо UUID сервера. `list` возвращает список, `info` находит в нём `rule` по UUID, отсутствие — `RAC_NOT_FOUND`. `pending` требует версионного чтения и отбирает `active: "no"`: пустой список не исключает удалений и изменений на остальных серверах. UUID и `active` — наблюдаемые данные, не вход в `reconcile`.

| Execution → State | Контракт |
|---|---|
| `ensure` → `present` | Вставить или переместить одно точное правило. Без `position` сохранить место либо добавить в конец. Существующее противоречие действия или приоритета — отказ. |
| `remove` → `absent` | Удалить одно точное совпадение; отсутствие — `{}`, дубли — ошибка. |
| `reconcile` → `managed` | Полный упорядоченный список `rules`, не набор дополнений. Дубли желаемых правил запрещены. Лишние строки удаляются только при `prune=True`; `[]` с этим флагом очищает список. |
| `apply` → без State | Однократная команда для **всего** кластера без preview. `confirm` — канонический UUID кластера, `mode` — `partial` по умолчанию или `full`. `submitted` показывает отправленный режим, не доказывает активацию. |

`rule_type` обязателен: `auto`, `always`, `never`. Явный `object_type: ''` — любое назначение; `LicenseService` проверяется через `service list`. Альтернатива — `object_variant: connection` либо `service` с непустым `service` (строка с сохранением ведущих нулей или неотрицательное целое). Смешение запрещено. В списке пропуск селектора означает `connection`; для точечной операции селектор обязателен. `infobase_name` и `application_ext` — точные строки, по умолчанию `''`. `priority` — 0 по умолчанию, 1–9 десятичных цифр или соответствующее целое, в ответе строка; перемещение сохраняет приоритет. `position` — индекс от нуля, не `bool`. `null` не заменяет обязательные поля. Неизвестные ключи запрещены.

Порядок правок и UUID проверяются чтением после каждого шага. Обычно используется `data-version`. Явный `allow_unversioned=True` разрешает резервный путь только при отказе от флага версии на согласованных сборках RAC и агента 8.5.1.1423 или Linux 8.3.27.1559. Здесь нужны исключительное администрирование и явный `object_type` (`''` или `LicenseService`). Двойное чтение не делает правки атомарными.

### Пример: первое правило ERP

```bash
salt-call --local onec_rule.list cluster="$C" server="$S" auth=cluster_admin
salt-call --local onec_rule.ensure cluster="$C" server="$S" object_variant=connection infobase_name=ERP rule_type=auto position=0 auth=cluster_admin test=True
```

Те же kwargs Salt-API (`kwarg`):

```json
{"cluster":"12345678-1234-4234-8234-123456789abc","server":"22345678-1234-4234-8234-123456789abc","object_variant":"connection","infobase_name":"ERP","rule_type":"auto","position":0,"auth":"cluster_admin","test":true}
```

Для пустого списка план содержит `old: []`, `new` со спецификацией и `operations: [["insert", 0, null]]`. После согласованного `test=False` перечитайте `list`, передайте полученный UUID в `info`, повторите preview: `{}`. Это не вызывает `apply`.

Если в `managed` вставка прошла проверку, а следующий шаг отклонён, конфликтует или не подтверждён, execution возбуждает `PartialChangeError`. В State при `result: false` возвращается только проверенный префикс, например:

```json
{"rules":{"operations":[{"action":"insert","rule":"32345678-1234-4234-8234-123456789abc","position":0}]}}
```

Для `move` и `remove` указывается UUID перемещённой или удалённой строки. Непроверенный шаг, секреты и полный план в этот ответ не входят. До первого подтверждения `changes: {}`. Отката нет: снова прочитайте список перед новым планом.

## Настройки сервиса · `onec_service` и `onec_service_setting`

`onec_service.list` — службы менеджеров, не настройки ИБ. `cluster_settings` и `server_settings` читают краткие списки RAC. `snapshot` читает ту же область с `data_version` и `settings`. В современном ответе обязательны UUID `setting`, положительный десятичный `service` без ведущих нулей, `infobase_name`, `active` (`"yes"`/`"no"`). Проверяется **каждая** строка, включая соседние: чужая область, неполный ключ, повтор UUID или пары сервис + имя без учёта регистра — ошибка всего чтения. RAC может опустить UUID области; переданный UUID должен совпадать. Старый [серверный список](../legacy-services.md) только для чтения, без версии и управляемой проекции.

Для изменения: `scope=cluster` без `server` или `scope=server` с UUID сервера; `service=18` — целое (в сыром чтении `"18"`); `infobase_name` — непустая строка с точным регистром, ИБ может быть будущей. В современной строке для этой цели `settings` — типизированная проекция доступных параметров, соседние сырые поля остаются строками. Только непустую проекцию можно вернуть в `settings=`. Каталоги, служебные поля и активация в неё не входят.

| Область | Поля `settings` из RAC | Значения |
|---|---|---|
| `cluster` | `number_of_days_before_data_transfer`, `number_of_days_for_request_statistics_accumulation`, `number_of_requests_to_change_access_speed` | Целые 1…2147483647: дни, дни, запросы соответственно |
| `cluster` | `service_data_write_servers_priority` | `first-with-high-speed-data-access` или `first-with-low-speed-data-access` |
| `server` | `max_service_data_size` | Целое 0…9223372036854775807, без пересчёта единиц RAC |
| `server` | `service_data_access_speed` | `high` или `low` |

`ensure` / `present` создаёт или обновляет, `update` / `managed` не создаёт. Пропущенные свойства не передаются, при создании их определяет RAC. `null`, `false`, пустые значения и неизвестные ключи не сбрасывают настройки, а отвергаются. `remove` / `absent` требует UUID `confirm` и `expected_data_version` из одного снимка. Для остальных записей версия запроса необязательна; это строка из 1–256 шестнадцатеричных цифр. Версия охраняет запись, не отменяет совпадение. Изменять и удалять можно только `active: "no"`.

Для всех трёх действий `fields` — словарь изменённых свойств с типизированными `old`/`new`, а не список имён. Отсутствие при создании или удалении — `null`. `created` при планировании содержит имя ИБ, при успехе UUID; `updated` и `removed` — UUID. Для обновления размера с нуля: `{"fields":{"max_service_data_size":{"old":0,"new":123}}}`. В отличие от прежнего формата, числа в `fields` не строки. Пустое изменение не содержит метаданных.

### Пример: сервер ERP

```bash
salt-call --local onec_service.server_settings cluster="$C" server="$S" auth=cluster_admin
salt-call --local onec_service_setting.snapshot scope=server cluster="$C" server="$S" auth=cluster_admin
salt-call --local onec_service_setting.ensure scope=server cluster="$C" server="$S" service=18 infobase_name=ERP settings='{"max_service_data_size":123}' test=True auth=cluster_admin
```

```json
{"scope":"server","cluster":"12345678-1234-4234-8234-123456789abc","server":"22345678-1234-4234-8234-123456789abc","service":18,"infobase_name":"ERP","settings":{"max_service_data_size":123},"auth":"cluster_admin","test":true}
```

После согласованного `test=False` проверьте `snapshot`: `max_service_data_size: "123"` и `settings.max_service_data_size: 123`. Повторный план с вложенным словарём даёт `{}`. Сохранение не означает активацию. При явном отказе успех не приписывается вызывающему. Повреждённое подтверждение, несовпадение или сбой контрольного чтения — `SERVICE_UNCONFIRMED`, без подтверждённого diff. Не повторяйте запись автоматически. Если потеря ответа разрешена сверкой всего списка, результат содержит `reconciled_after_error: true`.

Только отдельный `activate_cluster` принимает непустой список `confirm` всех ожидающих UUID без повторов и `expected_data_version`. Проверяются известная схема, именованная ИБ, сервис 18 и `scalability: "no"`. План и успех — `activated` со списком UUID, при уже активном наборе — `{}`. После команды должны совпасть все строки с `active: "yes"`. Серверная активация не поддерживается.

## Pillar и SLS для примеров

```yaml
erp_target:
  cluster: 12345678-1234-4234-8234-123456789abc
  server: 22345678-1234-4234-8234-123456789abc
  infobase_name: ERP
  settings: {max_service_data_size: 123}
```

```yaml
{% set target = pillar['erp_target'] %}
erp-worker-first-rule:
  onec_rule.present:
    - cluster: {{ target.cluster | tojson }}
    - server: {{ target.server | tojson }}
    - auth: cluster_admin
    - object_variant: connection
    - infobase_name: {{ target.infobase_name | tojson }}
    - rule_type: auto
    - position: 0

erp-storage-limit:
  onec_service_setting.present:
    - cluster: {{ target.cluster | tojson }}
    - server: {{ target.server | tojson }}
    - auth: cluster_admin
    - scope: server
    - service: 18
    - infobase_name: {{ target.infobase_name | tojson }}
    - settings: {{ target.settings | tojson }}
```

Проверка на синтетических ответах RAC: `tests/test_contract_services.py` и `tests/test_unversioned_rules.py` — валидация, частичные отказы и отсутствие повтора; `tests/test_service_settings.py` — области, проекция, типы, preview, однократная запись, контрольное чтение, повтор и активация. Нативный RAC, установленный загрузчик и реальная запись этими тестами не проверяются.
