# Администраторы агента и кластера — контракт 1.1.0rc1

Источник — `rac agent admin list` или `rac cluster admin list`. Владелец —
`onec_admin`. Ключ: подключение, область, UUID кластера (только для `cluster`),
точное `name`. Регистр имени сохраняется; несовпадение только регистром или
дубликаты — ошибка, а не отсутствие. Salt ID не заменяет `name`, если имя задано
явно. Профиль `profile` и словарь `connection` взаимоисключающие.

## Карточка чтения и проверки

| Execution | Результат и границы |
| --- | --- |
| `list(scope, cluster=None, auth=None, profile=None, connection=None)` | Список, пустой — `[]`. Публичный alias `list_` → `list`. |
| `info(name, scope, cluster=None, auth=None, profile=None, connection=None)` | Одна запись; при отсутствии — `ADMIN_NOT_FOUND`. |
| `exists(name, scope, cluster=None, auth=None, profile=None, connection=None)` | `False` только при достоверном отсутствии. |
| `verify(scope, auth, cluster=None, profile=None, connection=None)` | Проверка парольного доступа, не прав записи и не входа через ОС. |
| `capabilities(scope, profile=None, connection=None)` | Локальные версия RAC и признаки поддержки параметров из справки; не проверяет сервер. |

У чтений нет State. `scope=agent` запрещает `cluster`, `scope=cluster` в Execution
требует ненулевой UUID с дефисами. UUID запроса и поля `cluster` ответа RAC
сравниваются в нижнем регистре, в том числе при контрольном чтении. Чужой,
нулевой или некорректный UUID в ответе — ошибка провайдера. State с явным
`scope: cluster` без UUID допускает ровно один кластер в инвентаризации.

Проекция `list` и `info`: `name`, при наличии — `auth` (строка методов RAC),
`os_user`, `read_only`, `password_auth_from_localhost_only` (флаги — строки
`yes`/`no`, не логические значения). Нет паролей, ключей и описаний. Поле
`auth` ответа не является ссылкой `auth` вызова. Для `verify` сначала нужен отказ
анонимному списку: `RAC_AUTH` или `RAC_AUTH_AGENT`/`RAC_AUTH_CLUSTER` своей
области. Только такой же по смыслу отказ с учётными данными даёт `False`.
Точное имя с методом `pwd` после успешного входа даёт `True`. Открытый список,
отказ в правах, другая область или неполное подтверждение — ошибка. Не повторяйте
проверки автоматически: возможна блокировка учётной записи.

## Карточка регистрации и удаления

- `ensure(name, scope, credential=None, cluster=None, auth=None, bootstrap=False, read_only=None, os_user=None, profile=None, test=True, connection=None, write_policy="auto", auth_methods=None)` → `onec_admin.present`.
- `remove(name, scope, cluster=None, auth=None, profile=None, test=True, connection=None, write_policy="auto")` → `onec_admin.absent`. Удаление необратимо.

У State те же предметные аргументы по имени; режим `test` задаёт Salt.
`auth` — ссылка на действующего администратора, `credential` — на создаваемого,
с точным совпадением `user` и `name`. Только ссылки `[A-Za-z0-9_-]+` в
`onec:credentials` Pillar. Пустая строка и `0` не заменяют `None`. Недопустимые
аргументы — `InvocationError` до запроса RAC, неисправная конфигурация Pillar,
неполный список и несовместимость — `SettingsError`, сбой команды или
неподтверждённая запись — `CommandError`.

| Поле | Смысл |
| --- | --- |
| `auth_methods` | Без `os_user` по умолчанию `[pwd]`, с ним `[os]`. Для обоих — явно `[pwd, os]` и оба источника. Непустой список, без повторов, порядок не важен. `public-key` доступен только в чтении. |
| `os_user` | Непустая строка, регистр значим. Не проверяет вход через ОС. |
| `read_only` | `None` не меняет роль существующего администратора; при создании по умолчанию запись разрешена. Явное `False` требует `no` на версионируемом списке. `True` только для агента с версией списка и не при bootstrap. Изменение роли и ротация пароля не выполняются. |
| `bootstrap` | Строго `bool`. Для первого администратора — `True`, только `pwd`, только после подтверждения пустого анонимного списка. При неясном результате регистрации нет ни повтора записи, ни попытки входа новым паролем. Остановитесь и независимо проверьте состав и защиту списка. |
| `write_policy` | `auto` предпочитает `data-version`. `strict` требует версию, `read_only` допускает только `test=True`. Без версии только `auto`, единственный оператор и точное совпадение RAC и агента: Linux 8.3.27.1559 либо Windows 8.5.1.1423. Два одинаковых чтения перед записью не дают атомарности. |

При непустом списке для добавления и удаления требуется другой администратор
с точным именем вызывающего, явным методом `pwd` и `read-only: no` (на
квалифицированной сборке без версии нет поля роли). Отсутствие `auth` не
доказывает парольный доступ. Самоудаление запрещено. После записи заново
проверяются цель и неизменность остальных записей. Явный отказ не превращается
в успех. При потере ответа вне первой регистрации версионируемая операция может
быть подтверждена перечитыванием с прежним доступом (`reconciled_after_error`).

Execution возвращает `{}` без изменений либо `added`/`removed` с именем и
`scope`; без версии добавляет `unversioned: true`. State при успехе без версии
переносит этот признак в комментарий. Если прежний оператор уже подтвердил
новую запись и остальных администраторов без версии, но проверка входа новой
записью не удалась, `PartialChangeError` передаёт только подтверждённые
`added`, `scope`, `unversioned`. State возвращает `result: false`; отката нет.
Неизвестный результат не попадает в `changes`.

## Пример одного объекта (иллюстрация, не протокол живого запуска)

Pillar содержит ссылки `writer` и `operator_ref` в `onec:credentials`, у второй
`user: operator`. Пароли в запрос не помещаются. Аргументы Salt-API (`kwarg`):

```json
{"name":"operator","scope":"agent","auth":"writer","credential":"operator_ref","test":true}
```

```bash
salt-call --local onec_admin.exists name=operator scope=agent auth=writer
salt-call --local onec_admin.ensure name=operator scope=agent auth=writer credential=operator_ref test=True
```

```yaml
register_lab_operator:
  onec_admin.present:
    - name: operator
    - scope: agent
    - auth: writer
    - credential: operator_ref
```

Для версионируемого списка: `exists=False` → план `{added: operator, scope: agent}`
(State `result: null`, без записи) → применение с тем же подтверждённым diff
(`result: true`) → `info` с `auth: pwd`, `read_only: "no"` → повтор `{}` без
регистрации. При необходимости отдельно `verify(scope="agent", auth="operator_ref")`.
Для удаления — `absent` с тем же `name`, `scope`, `auth` без `credential`;
после `{removed: operator, scope: agent}` повтор даёт `{}`.

Офлайн-проверки: `tests/test_contract_admin.py`, `tests/test_admin_queries.py`,
`tests/test_admin_baseline.py`, `tests/test_rac.py`. Подмена RAC проверяет
аргументы, число вызовов, отказ, частичное подтверждение и сокрытие маркеров.
Установленный loader, SLS и реальные сборки 1С этим не квалифицированы.
