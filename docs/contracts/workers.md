# Агент, кластер и рабочий сервер — 1.1.0rc1

Карточки публичного контракта для базы `7bdebb26` с общим адаптером. [Порядок аргументов Execution и State](../api.md) не меняется. Источник данных — RAC через одно выбранное подключение RAS (`profile` **или** `connection`). `auth` и `agent_auth` — ссылки на записи Pillar `onec:credentials`, а не пароли. В примерах используются условные значения, не вывод живой системы.

## Общее правило чтения и записи

- `list` — публичный alias `list_`; возвращает список плоских словарей, в том числе `[]`. Для `info` нужен ровно один объект. Отсутствие, чужой UUID, неоднозначность и повреждённый ответ — не пустой успешный результат. UUID — ненулевая строка с дефисами, выдаётся в нижнем регистре. При чтении рабочих серверов явный `cluster` сверяется **до** отбора полей, в том числе на пути `onec_health.check → onec_server.list` и перед удалением кластера. В старом выводе поле может отсутствовать, но фильтр `--cluster` обязателен.
- `info` сохраняет верхний уровень с исходными строковыми значениями и добавляет словарь `settings`. Например, `info.connections_limit` — `"8"`, `info.settings.connections_limit` — `8`. Во вход `update(settings=...)` передавайте только непустой `info.settings` или его подмножество. Отсутствующее в RAC поле не дополняется умолчанием; `{}` в проекции означает, что повторно передавать нечего. Неверное число в управляемом поле — ошибка чтения. Единицы размеров, времён и счётчиков соответствуют одноимённым параметрам конкретного RAC (`_` → `-`); пересчёта и округления нет. Нативные ограничения выпуска проверяйте отдельно.
- `settings` обновления — непустой словарь. Пропуск сохраняет значение; `null`, `false`, `[]`, `{}` и пустая строка не означают сброс. Числа задаются как `int`, не `bool`, не строки. Ключи Salt — `snake_case`; вход также нормализует дефисы RAC и отвергает два написания одного ключа. Неизвестные ключи запрещены. Сравнение — с сериализованным значением RAC; в diff `поле: {old: строка, new: строка}`. Нет различий — `{}` без записи.
- Все изменяющие Execution по умолчанию используют `test=True`: план без записи; `test=False` разрешает одну запись с проверкой чтением. State возвращает `name`, `comment`, `result`, `changes`: совпадение `true, {}`, план `null, diff`, успех `true, diff`, ошибка `false, {}` за исключением подтверждённой частичной регистрации ниже. Неверные аргументы — `InvocationError`, некорректный ответ или конфликт — `SettingsError`, отказ команды или неподтверждённая запись — `CommandError` либо специализированная ошибка провайдера. Явный отказ не превращается в успех. Не повторяйте запись вслепую: автоматического отката нет.
- Для `onec_cluster.update` и `onec_server.update` (State `managed`) `info.data_version` — строка или `null` при подтверждённой неподдержке версий. `expected_data_version` — необязательная строка из 1–256 шестнадцатеричных цифр; проверяется до запроса, несовпадение блокирует изменение, но не совпавшее состояние. `write_policy=auto` использует версию, без неё действует [точный список платформ, сборок и полей](../resources.md); нужно исключительное администрирование. `strict` требует версию для записи, `read_only` допускает только план. `plan_only: true` не разрешает применение; `unversioned: true` отмечает согласованный режим без версии. В State эти пометки переходят в комментарий. Чтение настроек не доказывает право записи или активацию.

## Агент — `onec_agent`

Цель задаёт подключение; `auth` относится к агенту. `version` возвращает строку версии удалённого агента, не локального RAC. `info.host` и `info.port` — адрес агента, не настройки. `info.settings` → `update` / `managed`: `max_unsuccessful_agent_user_auth_attempts_count`, `agent_user_auth_lock_duration` — целые 1–2147483647. `name` State — метка. Перед записью повторно сверяется снимок; после неё должны совпасть те же `host`, `port` и запрошенные значения. Совпадения лимита на другом агенте недостаточно.

## Кластер — `onec_cluster`

`list[].cluster` → `info(cluster)`; `name`, `host`, `port` доступны на верхнем уровне при наличии. `info.settings` → `update` / `managed` (`agent_auth`, `name` State — метка):

- `name` — непустая печатная строка без крайних пробелов и двойных кавычек; `load_balancing_mode` — `performance` или `memory`.
- `expiration_timeout`, `max_memory_size`, `max_memory_time_limit`, `session_fault_tolerance_level`, `ping_period`, `ping_timeout`, `max_auth_attempts`, `auth_lock_duration` — целые ≥ 0; `errors_count_threshold` — 0–100.
- `lifetime_limit` остаётся только в плоском чтении. Попытка его изменить блокирует весь запрос, включая другие поля. `security_level`, `kill_problem_processes`, `kill_by_memory_with_dump`, `allow_access_right_audit_events_recording` — только инвентарь.

`ensure` / `present` (`agent_auth`) сопоставляет точное `name` и пару `host` без учёта регистра + `port` (целое 1–65535). Создание при отсутствии обоих: `{created: имя, host: хост, port: число}` и после проверки `cluster: UUID`. Конфликт или неоднозначность — отказ. `remove` / `absent` (`auth` кластера) требует `name`, `cluster`, `confirm` с повтором канонического UUID. Если оба идентификатора отсутствуют — `{}`. Иначе нельзя удалить последний кластер, кластер с ИБ, с несколькими рабочими серверами или без единственного `main`. Обязательны проверка нагрузки всего кластера, повторное чтение серверов и списка кластеров. Результат `{removed: UUID}`; после записи проверяются отсутствие цели и набор остальных UUID. При подтверждении после неопределённой ошибки регистрации или удаления возможна метка `reconciled_after_error: true`.

## Рабочий сервер — `onec_server`

Родитель — `cluster`, ссылка `auth` кластера. Из `list` берите `server` для `info(cluster, server)`. `agent_host`, `agent_port`, `cluster_port`, `name`, `using`, `enabled`, `status` — плоские данные маршрутизации и наблюдения. В State `managed`, `enabled`, `disabled` выбирайте UUID **или** единственную пару `agent_host` (без учёта регистра) + `agent_port` (целое 1–65535); при одном порте хост берётся из `name`. Результат поиска закрепляется через `expected_agent_host` и `expected_agent_port` в `update`, `enable`, `disable`. В State с необязательным `cluster` пропуск разрешён только при единственном кластере.

`info.settings` → `update` / `managed`:

- `infobases_limit`, `connections_limit`, `memory_limit`, `safe_working_processes_memory_limit`, `safe_call_memory_limit`, `critical_total_memory`, `temporary_allowed_total_memory`, `temporary_allowed_total_memory_time_limit` — целые ≥ 0.
- `dedicate_managers` — `all` или `none`; `port_range` — одна строка `min:max`, 1 ≤ min ≤ max ≤ 65535, без ведущих нулей. `using` не входит в проекцию: смена роли запрещена.
- При регистрации и изменении диапазона запрещены пересечения с портом своего агента, портами других агентов и их диапазонами на том же хосте в кластере, а также с известными `cluster_port`. Границы включены. Изменение требует согласованных `info` и `list` по UUID, адресу и старому диапазону; проверяется адрес при чтении результата. DNS-псевдонимы, другие кластеры и свободные порты ОС не проверяются.

`ensure` / `present`: обязательны `agent_host` (в State по умолчанию `name`, ASCII DNS или IPv4), `agent_port`, `port_range`. Дополнительные `settings` можно опустить, передать `null` или `{}`; допустимы только `name`, `using: normal`, `connections_limit`, `infobases_limit`, `memory_limit` (целые 0–2147483647). Роль при вставке `normal`. Совпавшая активная регистрация — `{}`, расхождение не исправляется скрытым обновлением. Результат `server.old: null`, `server.new` — запрошенные поля в строковом виде и после подтверждения `server.new.server` с UUID. Статус `unavailable` проверяется повторно через 1, 2 и 4 секунды. Если регистрация с тем же новым UUID, адресом и параметрами подтверждена, остальные узлы неизменны, но статус остаётся `unavailable`, `PartialChangeError.changes` и `changes` неуспешного State содержат только `server.old: null` и `server.new.{server,agent_host,agent_port,port_range,using}`. Неизвестный результат не подтверждает diff.

`enable` / `enabled`, `disable` / `disabled` меняют только флаг `enabled` (`old`, `new`: `yes`/`no`). `remove` / `absent` требует UUID `server` и его повтор `confirm`; результат `server: {old: UUID, new: null}` или `{}` при отсутствии UUID в проверенном непустом списке. Подтверждение после неопределённой ошибки может добавить `reconciled_after_error: true`. Отключение и снятие регистрации требуют активный `normal`, другой активный включённый `main` и проверку простоя. Переноса нагрузки, завершения сеансов и блокировки новых подключений нет.

### Проверка простоя

`workload` и `wait_idle` — только Execution: `server` (UUID), `processes`, `sessions`, `connections` (без внутренних), `internal_connections`, `unknown` (целые), `idle` (булево). `wait_idle` ждёт освобождения одного сервера. Для `disable` и `remove` сервера по умолчанию `activity_scope=cluster`, `wait_idle=False`; режим `server` требует явного выбора. `drain_timeout=120` (1–3600 секунд), `drain_interval=5` (1–300 секунд) — целые. В плане один полный снимок без пауз даже при `wait_idle=True`. Ожидание повторяет только подтверждённую нагрузку; ошибка чтения, противоречие и неизвестный владелец не разрешают запись.

Единый `clients/workload.py:snapshot` повторно сверяет процессы, соединения и сеансы, проверяет область и владельцев, полный и фильтрованный состав процессов, `connections` и при наличии `sessions` каждого процесса. Пустой список процессов кластера — отказ. Исключение для `AgentStandardCall`: известный процесс, нулевой UUID ИБ, нет привязанного сеанса, `conn-id`, `session-number`, `blocked-by-ls` равны `0`, при наличии `blocked-by-dbms` тоже `0`, нет непустого `user-name`; `app-id` и `session-id` не должны противоречить основным полям. Проверка не атомарна: исключите новые подключения и параллельные изменения.

## Пример одного сервера

Пример Pillar (такой же словарь можно передать как `kwarg` Salt-API для `onec_server.update`, добавив `test: true`):

```yaml
worker_limits:
  profile: primary
  auth: cluster_admin
  cluster: 00000000-0000-0000-0000-00000000000a
  server: 00000000-0000-0000-0000-00000000000b
  settings: {connections_limit: 12}
```

```yaml
{% set w = pillar['worker_limits'] %}
limit-secondary-worker:
  onec_server.managed:
    - profile: {{ w.profile | tojson }}
    - auth: {{ w.auth | tojson }}
    - cluster: {{ w.cluster | tojson }}
    - server: {{ w.server | tojson }}
    - settings: {{ w.settings | tojson }}
```

```bash
C=00000000-0000-0000-0000-00000000000a
S=00000000-0000-0000-0000-00000000000b
salt-call --local onec_server.info profile=primary auth=cluster_admin cluster="$C" server="$S"
salt-call --local onec_server.update profile=primary auth=cluster_admin cluster="$C" server="$S" settings='{"connections_limit":12}' test=True
```

Для `info.settings.connections_limit: 8` на версионной цели ожидаемый план `connections_limit: {old: "8", new: "12"}`. После отдельного разрешения на запись (`test=False`) и подтверждения чтением — тот же diff; повтор — `{}`. Устаревший токен при расхождении или смена области — отказ без записи. Независимые примеры для других карточек: `onec_agent.info` → `onec_agent.update(settings={"agent_user_auth_lock_duration": 60})` и `onec_cluster.info(cluster=C)` → `onec_cluster.update(cluster=C, settings={"expiration_timeout": 0})` на том же подключении с соответствующей ссылкой агента.

**Граница проверки.** `tests/test_contract_workers.py`, `tests/test_server_lifecycle.py`, `tests/test_server_idle.py`, `tests/test_workload.py`, `tests/test_toggle_identity.py`, `tests/test_write_policy.py`, `tests/test_targets.py` проверяют контракт на синтетических ответах, включая отказ и отсутствие повторной записи. Это не квалификация реальной версии RAC, установленного loader или применения SLS. Реализация: `src/saltext/onec/modules/onec_{agent,cluster,server}.py`, `src/saltext/onec/clients/{settings,clusters,servers,workload}.py`.
