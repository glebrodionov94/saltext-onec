# Переход на ресурсный API в версии 1.0.0

Старые имена удалены без переадресации. Сначала переведите вызовы CLI, SLS, requisites и обращения через `__salt__` на ресурсные модули. Не управляйте одной целью сразу из двух состояний. Удаление прежнего API Salt не отключает чтение старых форматов RAC.

## Execution

| Ранние сборки | 1.0.0 |
|---|---|
| `onec.clusters` | `onec_cluster.list` |
| `onec.rename_cluster`, `onec_rac.cluster_managed` | `onec_cluster.update` |
| `onec_rac.servers`, `onec_rac.server_managed` | `onec_server.list`, `onec_server.update` |
| `onec_rac.admins`, `onec_rac.admin_present`, `onec_rac.admin_absent` | `onec_admin.list`, `onec_admin.ensure`, `onec_admin.remove` |
| `onec_rac.infobases`, `onec_rac.infobase_info` | `onec_infobase.list`, `onec_infobase.info` |
| `onec_rac.infobase_present`, `onec_rac.infobase_absent` | `onec_infobase.ensure`, `onec_infobase.unregister` |
| `onec_rac.rules`, `onec_rac.rules_managed`, `onec_rac.apply_rules` | `onec_rule.list`, `onec_rule.reconcile`, `onec_rule.apply` |
| `onec_rac.sessions`, `onec_rac.terminate_session` | `onec_session.list`, `onec_session.terminate` |
| `onec.dump_file` | `onec_ibcmd.dump_file` ([ограничения](ibcmd.md)) |

## States

| Ранние сборки | 1.0.0 |
|---|---|
| `onec.cluster_named`, `onec_rac.cluster_managed` | `onec_cluster.managed` |
| `onec_rac.server_managed` | `onec_server.managed` |
| `onec_rac.admin_present`, `onec_rac.admin_absent` | `onec_admin.present`, `onec_admin.absent` |
| `onec_rac.infobase_present`, `onec_rac.infobase_absent` | `onec_infobase.present`, `onec_infobase.absent` |
| `onec_rac.rules_managed` | `onec_rule.managed` |

Сверьте [сигнатуры](api.md) и [примеры](resources.md). Используйте именованные аргументы: порядок изменился. Например, у `onec_infobase.info` третий аргумент — `name`, а не `auth`. Снятие регистрации ИБ не удаляет саму БД.

* Для изменения имени кластера передавайте `settings: {name: Лаборатория}`. ID состояния — только метка. Для авторизации агента используйте `agent_auth`, не `auth`. `strict` требует версию данных для переименования. С rc6 `write_policy: auto` по умолчанию использует доступную версию, но допускает переименование без неё при явном отказе от `--get-data-version` на первом чтении, совпадении RAC и агента (Linux 8.3.27.1559 или Windows 8.5.1.1423) и отсутствии `expected_data_version`. Без исключительного управления выберите `strict`. См. [перечень допустимых правок](resources.md#обновления-на-linux-83271559-без-версии).
* Для администраторов обязателен `scope: agent` или `scope: cluster`. В execution для операций над конкретным кластером укажите его UUID. В states с автовыбором без UUID должен быть ровно один кластер.
* Для списка ТНФ замените `desired` на `rules`. В параметрах и результатах используйте `snake_case` (`agent_host`, `agent_port` вместо `agent-host`, `agent-port`). Политика `auto` не разрешает ТНФ без версии списка. Для этого нужен отдельный [экспериментальный режим](legacy-rules.md) `allow_unversioned: true` на изолированном стенде с одинаковой сборкой RAC и агента 8.5.1.1423 или 8.3.27.1559 (для последней — только Linux). Активация — отдельная команда. `onec_session.terminate` требует повторить UUID сеанса в `confirm`.
* Для занятого пути выгрузки обрабатывайте `SettingsError` с `IBCMD_EXISTS` вместо `FileExistsError`. Для внутренних импортов `capabilities`, `discovery`, `parser`, `targets`, `transport` используйте `saltext.onec.utils`, а не корень `saltext.onec`. Это не публичный API Salt.

## Обновление и возврат пакета

**Старый пакет `1.0.0` и `1.0.1rc6`.** Предварительная [ревизия 23e4a5f1](https://github.com/glebrodionov94/saltext-onec/commit/23e4a5f1c2c0ed74615ff0043551e958389aeadf) публиковалась с тем же тегом `v1.0.0` и именем wheel, что и финальная версия. Не используйте ранее скачанный файл или локальный тег, указывающий на эту ревизию. `pip` не отличает две сборки `1.0.0` по версии, а `1.0.1rc6` упорядочивается выше. Скачайте из [стабильного релиза](https://github.com/glebrodionov94/saltext-onec/releases/tag/v1.0.0) wheel и `SHA256SUMS` в новый каталог. Сверьте SHA-256 с опубликованным значением. Для замены в согласованном окружении Salt из каталога проверенной загрузки:

```bash
salt-pip install --no-index --no-deps --no-cache-dir --force-reinstall ./saltext_onec-1.0.0-py3-none-any.whl
```

Проверьте загрузку в новом процессе: `salt-call --local sys.list_functions 'onec_admin.*'` должен показать все семь функций. В работающем демоне ранее загруженный код может оставаться в памяти. Согласуйте его перезапуск отдельно.

Проверьте, нет ли дублирующих файлов в `_modules`, `_states` и кэше синхронизации. Используйте новый процесс Salt: в `sys.list_functions 'onec*'` и `sys.list_state_functions 'onec*'` не должно быть `onec_rac.*`. В `onec` остались только `versions`, `tools`, `version`, `capabilities` в execution.

1. Сохраните предыдущий wheel, контрольную сумму, профили подключения и эталонный снимок ресурсов. Остановите параллельное управление с других миньонов. Согласуйте окно сопровождения; чистый пробный запуск не доказывает наличие прав записи.
2. В отдельном окружении Python **того же Salt** проверьте SHA-256 артефакта, установку без сети и зависимости. Установите wheel отдельно от исходников; проверьте `sys.list_functions`, `sys.list_state_functions`, `onec.version`, `onec_health.check`. Не устанавливайте в системный minion без отдельного согласования.
3. Переводите SLS по одному ресурсу. Сверьте `state.show_sls`, затем `state.apply <имя> test=True`. Проверьте снимок, примените один раз на стенде. Только после проверки кода выхода, результата каждого state и фактического изменения повторите без смены входных параметров. На повторе все `result: true`, `changes: {}`. При ошибке выясните результат записи, прежде чем повторять.
4. Для возврата отключите новые вызовы, переустановите предыдущий артефакт в том же изолированном окружении и повторите проверки загрузчика. Уже работающий процесс может сохранять импортированные модули. Возврат wheel **не восстанавливает** состояние кластера, ИБ, права или содержимое данных. Прежняя версия может не иметь новых защит.
