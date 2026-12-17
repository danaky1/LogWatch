# Переход на единое хранилище PostgreSQL

Рабочий анализатор больше не открывает SQLite. Переменная `DB_PATH`, профиль
обслуживания SQLite и `experiments/scale.compose.yaml` удалены. Очередь и воркер
теперь входят в основной `compose.yaml`. Для нескольких воркеров используйте
`docker compose up -d --scale worker=2`.

## Сохранение старой установки

Перед переносом остановите старый анализатор, demo и источники, чтобы не получить
новые записи после создания снимка. Не удаляйте старые Docker-тома и не выполняйте
`docker compose down -v`. Подготовьте автономные снимки SQLite через SQLite Backup
API: простое копирование основного файла при наличии WAL недостаточно.

Импорт принимает только автономный снимок без соседнего `-wal` и открывает его
в режиме чтения. Файл не изменяется. Целевая БД должна быть пустой; повторный импорт
в заполненную БД завершается ошибкой. Версия классификатора должна совпадать с исходной.

```powershell
python -m scripts.setup_instance
docker compose build analyzer
docker compose up -d --wait storage
```

Затем подключите каталог снимков для чтения к одноразовому контейнеру:

```powershell
$snapshots = (Resolve-Path data/legacy).Path
docker compose run --rm --no-deps -T --volume "${snapshots}:/legacy:ro" analyzer python -m logwatch.migrate_to_postgres /legacy/logwatch-before-postgres.sqlite3
```

Импорт сохраняет ID событий и карточек, доказательства, историю решений,
метаданные классификации, карантин, счётчики источников и имеющуюся очередь уведомлений.
Счётчики строк сверяются до фиксации транзакции. При ошибке транзакция откатывается.

## Учётные записи demo

Сначала перенесите анализатор. Запустите `storage`, анализатор, воркер и сборщик,
затем отдельную demo-БД `db`, оставив `demo-app` остановленным:

```powershell
docker compose up -d storage analyzer worker collector
docker compose up -d --wait db
docker compose run --rm --no-deps -T --volume "${snapshots}:/legacy:ro" demo-app python -m demo.migrate_accounts /legacy/demo-accounts-before-postgres.sqlite3
```

Перенос должен выполняться до первого запуска новой версии demo, иначе она уже
создаст начальные аккаунты и импорт в непустую таблицу будет отклонён. Парольные
хеши, соли, роли и существующие сессии сохраняются. После этого можно запустить
`docker compose --profile demo up -d`.

## Старые данные и проверки

Старые тома `logwatch_logwatch-data`, `logwatch_demo-accounts` и
`logwatch_logwatch-backups` сохраняются как источник отката. Резервные снимки
лежат в локальном `data/legacy/`, исключённом из Git. После успешного переноса
старый SQLite-планировщик `logwatch-backup-1` нужно остановить, чтобы он не продолжал
создавать копии прежней базы. PostgreSQL обслуживается командами из
[инструкции эксплуатации](operations.md).

Перенос данных и сверка количества строк не заменяют продуктовую приёмку.
Полный набор тестов, браузерные, нагрузочные и аварийные проверки после перехода
отложены по запросу пользователя.
