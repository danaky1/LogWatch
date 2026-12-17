# Проверка переноса на Grafana и замеры задержки

PostgreSQL — единственное хранилище LogWatch и входит в основной Compose.
Команды адаптированы к нему; численные результаты ниже относятся к прежним
прогонам и после перехода не пересчитывались. Перед запуском подготовьте `.env`
командой `python -m scripts.setup_instance`. Для офлайн-оценки задайте
`LOGWATCH_TEST_POSTGRES_DSN` отдельной базы PostgreSQL.

Эксперимент использует Grafana 13.2.2 с зафиксированным образом, её собственную
PostgreSQL и отдельные контейнеры LogWatch и Fluentd. Основной проект `logwatch`
остаётся на стандартных портах. Конфигурация вспомогательного проекта публикует
порты только на `127.0.0.1`.

## Запуск локального эксперимента

Из корня проекта в PowerShell:

```powershell
$env:LOGWATCH_PORT = '18080'
$env:FLUENTD_PORT = '34224'
$env:GRAFANA_LAB_PORT = '13000'
$env:CLASSIFIER_MODE = 'rules'
$compose = @('-p', 'logwatch-transfer-check', '-f', 'compose.yaml', '-f', 'experiments/grafana.compose.yaml')
docker compose --profile demo @compose up --build -d --wait --wait-timeout 90 grafana worker
docker compose --profile demo @compose build demo-app
```

При ошибке сборщика BuildKit на пути с кириллицей перед запуском применяй
обход из [README](../README.md). Используй файлы корпуса и модель из предыдущего
эксперимента для сравнения. Команда замеров требует Playwright и Chromium,
как и штатная браузерная проверка LogWatch.

```powershell
python -m scripts.capture_grafana --project logwatch-transfer-check
python -m scripts.capture_grafana --project logwatch-transfer-check --output data/corpus/grafana-transfer-repeat.json
python -m scripts.evaluate_transfer
python -m scripts.measure_latency_series --project logwatch-transfer-check
```

Сбор проверяет соответствие портов указанному Compose-проекту и временно
останавливает только `grafana-db`. Замеры выполняются отдельно от сбора.
Для остановки лаборатории с сохранением томов используй `docker compose --profile demo @compose stop`.

## Разметка и сравнение классификаторов

В двух прогонах сохранены 20 исходных JSON-записей Grafana. Повторно встречающиеся
сценарии дают четыре разных нормализованных текста. Каждая строка связана с
проверенным HTTP-ответом и родным журналом Grafana через уникальный маркер
`Referer`, путь, метод, статус и идентификатор контейнера. В корпусе сохраняются
штатные запросы, отсутствие сессии, один отказ входа, отказ доступа роли Viewer и
отказ БД в каждом прогоне. Учётные данные и ответы с пользовательскими данными
в корпус не записываются.

Grafana не создала запись о самом запросе к `/api/health`. Его `503` и значение
`database: failing` служат подтверждением причины. В корпус попадает связанный
с проверочным запросом `/api/org` нативный лог со статусом `401` и текстом ошибки
подключения. Тот же запрос с действительными учётными данными возвращает `200`
до отказа и после восстановления.

`evaluate_transfer` проверяет происхождение каждой записи и отсутствие точных
совпадений нормализованных текстов с прежними корпусами. Он сравнивает текущие
текстовые правила, текущую модель, только контекстные правила и контекст с ML.
У Grafana нет настроенных контекстных правил. Исходное `demo-app` с известными
полями используется как отдельная справочная выборка. Параметры модели и
правила переноса остаются фиксированными, а хеши входных файлов входят в отчёт.

Отчёт `data/experiments/grafana-ablation.json` разделяет метрики отдельных
событий и повтор сценариев. В повторах положительные карточки формируются
из захваченных текстов с заданными интервалами. Это позволяет проверить
корреляцию без повторной генерации отказов входа в Grafana. Результат относится
к управляемому эксперименту на одном новом приложении с повторяющимися текстами.

## Измерение задержки

`measure_latency_series` отправляет через Docker и Fluentd подготовленные
записи с событием, которого уже достаточно для карточки. У каждого образца
свой сервис, поэтому новая карточка не присоединяется к прежней. Скрипт
сравнивает время записи с первым наблюдением инцидента через API и с первым
появлением строки в видимой таблице Chromium. В браузере остаётся обычное
обновление раз в пять секунд, для API используется отдельный опрос раз в
100 мс. Скрипт проверяет идентификатор исходного события в каждой карточке.

В отчёте `data/experiments/latency-series.json` приведены все образцы, медиана,
минимум, максимум и p95 по ближайшему рангу. По умолчанию измеряется 12 образцов
без генерации фона и 12 при 60 фоновых логах в секунду. После завершения
сверяется количество фоновых записей в SQLite. Отсчёт начинается с готового
события в контейнере. Он не включает ожидание ответа PostgreSQL. Старый замер
реального сбоя БД остаётся отдельно в `data/experiments/docker-delivery.json`.

Справка по источнику: [настройки журнала Grafana](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/),
[HTTP API администратора](https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/admin/).

## Независимое приложение Gitea

Конфигурация `experiments/gitea.compose.yaml` добавляет изолированное
приложение с SQLite и нативными журналами запросов. Дополнительный файл
`experiments/gitea-1.26.compose.yaml` выбирает версию 1.26.3. Для каждой
версии используй отдельное имя проекта, том и локальные порты.

```powershell
$env:LOGWATCH_PORT = '18088'
$env:FLUENTD_PORT = '34232'
$env:GITEA_LAB_PORT = '13008'
$env:CLASSIFIER_MODE = 'rules'
$gitea = @('-p', 'logwatch-gitea-127', '-f', 'compose.yaml', '-f', 'experiments/gitea.compose.yaml')
docker compose --profile demo @gitea up --build -d --wait gitea worker
python -m scripts.capture_gitea --project logwatch-gitea-127 --output data/corpus/gitea-1.27-audit.json

$env:LOGWATCH_PORT = '18089'
$env:FLUENTD_PORT = '34233'
$env:GITEA_LAB_PORT = '13009'
$old = @('-p', 'logwatch-gitea-126', '-f', 'compose.yaml', '-f', 'experiments/gitea.compose.yaml', '-f', 'experiments/gitea-1.26.compose.yaml')
docker compose --profile demo @old up --build -d --wait gitea worker
python -m scripts.capture_gitea --project logwatch-gitea-126 --overlay experiments/gitea-1.26.compose.yaml --output data/corpus/gitea-1.26-audit.json
python -m scripts.evaluate_transfer --model models/model.json --gitea data/corpus/gitea-1.27-audit.json data/corpus/gitea-1.26-audit.json --output data/experiments/independent-sources-improvements.json
```

Скрипт создаёт временного пользователя в лаборатории, сверяет HTTP-ответы с
исходными журналами через уникальный маркер и удаляет пользователя. Ожидаемые
отказы и записи без причины отказа в тексте помечаются отдельно. Сравнение
показывает полноту по классам, ложные тревоги, долю `unknown`, число
распознанных карточек и вклад ML по версиям. В Gitea проверены штатные
запросы, аутентификация и разграничение доступа. Сбой БД покрывает корпус
Grafana. Модель фиксируется до сбора этих выборок.

Для повторных измерений задержки добавь `--rounds 2 --samples 6`. Порядок
условий поменяется во втором цикле. В отчёте отдельно видны время до
приёма анализатором, от приёма до обнаружения через API, от приёма до ответа
браузеру и от ответа до появления строки. Время приёма фиксируется до
записи транзакции.

## PostgreSQL и несколько воркеров

Этот вариант запускается отдельным Compose-проектом. PostgreSQL сервиса
`storage` хранит очередь, события, инциденты и решения LogWatch. База `db`
обслуживает демонстрационное приложение.

```powershell
$env:LOGWATCH_PORT = '18090'
$env:DEMO_APP_PORT = '18091'
$env:NGINX_PORT = '18092'
$env:FLUENTD_PORT = '34234'
$scale = @('-p', 'logwatch-scale-1208', '-f', 'compose.yaml')
docker compose --profile demo @scale up -d --build --wait --scale worker=2
python -m scripts.check_postgres_scale --project logwatch-scale-1208
python -m scripts.benchmark_scale --project logwatch-scale-1208 --batches 64 --rounds 2
```

`POST /api/ingest` возвращает `202` с числом поставленных в очередь и
отклонённых записей после фиксации транзакции. Категорию присваивает воркер.
Обработка пакета, запись связанных событий и удаление задачи из очереди
завершаются одной транзакцией. Повтор с прежним ID не создаёт второе событие.
Время события проверяется в момент приёма. Задачи одного сервиса
обрабатываются последовательно, а разные сервисы — параллельно.
Блокировка очереди опирается на `SKIP LOCKED`. [PostgreSQL 17](https://www.postgresql.org/docs/17/sql-select.html#SQL-FOR-UPDATE-SHARE).

`POST /api/events` сохраняет синхронный контракт для существующих
скриптов. `GET /api/metrics` в разделе `postgres_queue` показывает число
записей в очереди, возраст старейшего пакета, ожидающие повтора и
отложенные задачи. Задачи после пяти неудачных попыток сохраняются для
разбора. После устранения причины оператор стенда может вернуть выбранную
задачу в очередь.

```powershell
docker compose --profile demo @scale exec -T storage psql -U logwatch -d logwatch -c "SELECT id, service, attempts, last_error FROM ingest_jobs WHERE failed_at IS NOT NULL"
docker compose --profile demo @scale exec -T worker python -m logwatch.worker --retry-job 42
```

Для каждого замера скрипт создаёт отдельную БД в тестовом томе. Четыре HTTP-клиента
передают одинаковую последовательность пакетов. Сравниваются 32 независимых
сервиса и один нагруженный сервис. p95 измеряется с отправки события-маркера
до обнаружения карточки API с периодом опроса около 80 мс. Прогон проверяет
точное число событий, карточек и подтверждающих связей. После замеров скрипт
возвращает стенд к исходной БД и числу воркеров.

Перенос старых SQLite-данных описан в [инструкции миграции](../docs/migration-to-postgres.md).
Для резервного копирования используйте `scripts.postgres_maintenance`, как описано
в [инструкции эксплуатации](../docs/operations.md).
