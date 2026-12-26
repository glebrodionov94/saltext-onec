# Переход на интерфейс 1.0

Используйте [сигнатуры](api.md) и [примеры](resources.md). В SLS только одна точка: `onec_infobase.present`, не `onec_rac.infobase.present`. Слой совместимости `onec_rac` сохранён на время миграции. Не управляйте одной целью сразу из двух состояний. Реализация на Python не зависит от стороннего API, Vault или формулы.

| Прежняя execution-функция | Ресурсный API |
|---|---|
| `onec_rac.servers`, `server_managed` | `onec_server.list`, `onec_server.update` |
| `onec.clusters`, `onec_rac.cluster_managed` | `onec_cluster.list`, `onec_cluster.update` |
| `onec_rac.admins`, `admin_present`, `admin_absent` | `onec_admin.list`, `onec_admin.ensure`, `onec_admin.remove` |
| `onec_rac.infobases`, `infobase_info`, `infobase_present`, `infobase_absent` | `onec_infobase.list`, `info`, `ensure`, `unregister` |
| `onec_rac.rules`, `rules_managed`, `apply_rules` | `onec_rule.list`, `reconcile`, `apply` |
| `onec_rac.sessions`, `terminate_session` | `onec_session.list`, `terminate` |
| `onec.dump_file` | `onec_ibcmd.dump_file` (экспериментально, см. ограничения) |

Таблица не означает, что аргументы позиционно совместимы. Используйте именованные параметры. Для `onec_admin` задайте `scope`; указывайте явный UUID в execution при работе с кластером. Передавайте `agent_auth` отдельно от `auth`. Используйте `settings` с ключами `snake_case`. Не смешивайте ключи с дефисом и подчёркиванием. Публичный `list` объявляется в Python как `list_`. В ходе миграции проверьте потребителей ответов: в старом API встречались ключи RAC с дефисами. Невозможность чтения не равна отсутствию объекта.

## Обновление и возврат пакета

1. Сохраните предыдущий wheel, контрольную сумму, профили подключения и эталонный снимок ресурсов. Остановите параллельное управление с других миньонов. Согласуйте окно сопровождения; чистый пробный запуск не доказывает наличие прав записи.
2. В отдельном окружении Python **того же Salt** проверьте SHA-256 артефакта, установку без сети и зависимости. Установите wheel отдельно от исходников; проверьте `sys.list_functions`, `sys.list_state_functions`, `onec.version`, `onec_health.check`. Не устанавливайте в системный minion без отдельного согласования.
3. Переводите SLS по одному ресурсу. Сверьте `state.show_sls`, затем `state.apply <имя> test=True`. Проверьте снимок, примените один раз на стенде и повторите без смены входных параметров. На повторе все `result: true`, `changes: {}`. При ошибке выясните результат записи, прежде чем повторять.
4. Для возврата отключите новые вызовы, переустановите предыдущий артефакт в том же изолированном окружении и повторите проверки загрузчика. Уже работающий процесс может сохранять импортированные модули. Возврат wheel **не восстанавливает** состояние кластера, ИБ, права или содержимое данных. Прежняя версия может не иметь новых защит.
