# Container Secret Manager

Учебный менеджер секретов для Docker-контейнеров. Он хранит значения в SQLite под AES-256-GCM, проверяет сертификат клиента и его право на чтение, записывает результат в аудит и доставляет разрешённый секрет в tmpfs клиента. Демонстрационное приложение использует доставленный пароль для реального `SELECT 1` в PostgreSQL.

## Устройство стенда

| Сеть | Сервисы | Назначение |
|---|---|---|
| `frontend` | `gateway`, оба клиента | HTTPS с mTLS |
| `backend` | `gateway`, `manager` | Передача запроса и подтверждённого service ID |
| `database` | `authorized-client`, `postgres-demo` | Подключение к PostgreSQL с SCRAM-SHA-256 |

Три сети внутренние и используют режим Docker `isolated`. Порты сервисов остаются внутри Docker. Gateway проверяет сертификат и передаёт Manager собственный заголовок идентичности. Manager принимает запросы секретов только с настроенного фактического TCP-адреса Gateway. Этот адрес действует как часть границы доверенной backend-сети. Uvicorn игнорирует forwarded-заголовки.

Manager использует Python, FastAPI, SQLite и библиотеку `cryptography`. Мастер-пароль через PBKDF2-HMAC-SHA256 даёт KEK, который шифрует случайный DEK каждой версии. Gateway использует NGINX и сертификаты X.509. Клиент подключается к PostgreSQL через `psycopg`.

SQLite и PostgreSQL используют отдельные постоянные тома. Секрет лежит в отдельном tmpfs каждого клиента по пути `/run/secrets/db_password`. Каталог имеет права `0700`, файл получает `0600` и записывается атомарно. Tmpfs ограничен 128 КиБ и смонтирован с `noexec,nosuid,nodev`. В Gateway и клиенты через read-only bind mounts передаются их собственные сертификаты и ключи, а также открытый сертификат CA. Закрытый ключ CA остаётся у администратора. Административный CLI подключается к Unix-сокету внутри Manager.

## Требования

- Ubuntu 24.04 или WSL2 с интеграцией Docker Desktop, Docker Engine 28+ и Docker Compose 2.20+ с поддержкой `include`, `up --wait` и сетевого режима `isolated`. Проверки выполнены в Docker Desktop из Ubuntu WSL2.
- Git, Bash и OpenSSL 3. Python 3.12 и `venv` нужны для локального pytest. Docker-проверки используют Python 3.12 на хосте и реальные контейнеры.
- Запускай команды под обычным пользователем Ubuntu, которому доступен Docker. Храни репозиторий и PKI в файловой системе Ubuntu, где сохраняются Linux-права.

## Первый запуск

Выполни команды из корня репозитория. Скрипты PKI запускаются однократно для новых сертификатов. Они запросят парольную фразу CA при создании, проверке и подписи. Ввод скрыт. Если CA и три сертификата уже есть, переходи к проверке прав.

```bash
bash scripts/init_pki.sh
bash scripts/issue_certificates.sh
stat -c '%a %u:%g %n' local/pki/ca.key local/pki/server/gateway.key \
  local/pki/clients/shop-client/shop-client.key \
  local/pki/clients/other-client/other-client.key
export CSM_CLIENT_UID="$(id -u)" CSM_CLIENT_GID="$(id -g)"
docker compose --profile demo config --services
docker compose --profile demo build
docker compose up -d --wait manager gateway postgres-demo
docker compose ps
docker compose exec -T gateway nginx -t
```

Файлы закрытых ключей должны иметь права `0600`. UID и GID клиентов должны совпадать с владельцем их ключей. На Ubuntu с первым обычным пользователем значения по умолчанию обычно равны `1000:1000`. Для другого пользователя сохрани свои числовые UID и GID как несекретные параметры в локальном `.env` либо выставляй их перед запуском. Docker Desktop может создать пустой каталог на месте отсутствующего bind-источника. Проверь существование файлов перед запуском и восстанови нужный локальный PKI из своей копии, если обнаружишь такой каталог.

### Настрой пароль PostgreSQL и Manager

Проверки `healthy` подтверждают запуск процессов. Manager на новом томе имеет статус `UNINITIALIZED`, а роль базы ещё требует настройки.

```bash
docker compose exec postgres-demo psql -X -h /var/run/postgresql -U postgres -d postgres \
  -f /etc/csm-postgres/initial-password.psql
```

Задай случайный пароль для роли `csm_shop` в двух скрытых приглашениях. Скрипт использует локальный Unix-сокет PostgreSQL с `peer` и хранит SCRAM-верификатор. Повторный запуск скрипта откажется заменять существующий пароль.

```bash
docker compose exec manager python -m app.cli status
docker compose exec manager python -m app.cli initialize
docker compose exec manager python -m app.cli status
docker compose exec manager python -m app.cli unseal
docker compose exec manager python -m app.cli secret create DB_PASSWORD
docker compose exec manager python -m app.cli service register shop-client
docker compose exec manager python -m app.cli service register other-client
docker compose exec manager python -m app.cli policy grant shop-client DB_PASSWORD
docker compose exec manager python -m app.cli secret list
```

Для Initialize и Unseal используй мастер-пароль Manager. При создании `DB_PASSWORD` введи пароль роли `csm_shop` из предыдущего шага. После Initialize ожидается `SEALED`. Доступ появляется после ручного Unseal. Право чтения выдаётся только `shop-client`.

### Демонстрация и аудит

```bash
docker compose run --rm authorized-client
docker compose run --rm unauthorized-client
docker compose exec manager python -m app.cli audit list --limit 10
```

Первый клиент выводит `PostgreSQL: SELECT 1 вернул 1.` и подтверждение доставки HTTP 200. Второй получает HTTP 403 и завершается с кодом 1 до записи файла и запуска приложения. Профиль `demo` оставляет клиентов одноразовыми: `docker compose up -d` поднимает инфраструктуру, а явная команда `run` выбирает нужного клиента.

### Seal, перезапуск и остановка

```bash
docker compose exec manager python -m app.cli seal
docker compose run --rm authorized-client
docker compose exec manager python -m app.cli unseal
```

После Seal команда клиента ожидаемо завершается с HTTP 503. Проверить перезапуск с сохранением данных можно так:

```bash
docker compose down
docker compose up -d --wait manager gateway postgres-demo
docker compose exec manager python -m app.cli status
docker compose exec manager python -m app.cli unseal
docker compose run --rm authorized-client
```

Manager запускается в `SEALED`, а PostgreSQL использует существующий кластер. Повторяй Unseal после каждого перезапуска, используя прежний мастер-пароль. При обычной остановке используй `docker compose down` без `--volumes`.

Основной Compose сохраняет имя проекта `csm-isolation` и имена томов `manager-data` и `postgres-demo-data`. С предыдущего стенда с тем же именем можно перейти после обычного `down` старой конфигурации. Если раньше запускала через `-p`, укажи то же имя во всех новых командах. Другой проект использует другой набор томов. Проверь имя и тома через `docker compose ls` и `docker volume ls` перед переходом. Миграция данных не выполняется автоматически.

Если Docker сообщает о пересечении подсетей, подбери свободный диапазон и согласованно задай `CSM_BACKEND_SUBNET` и `CSM_GATEWAY_IP`, например `172.30.250.0/29` и `172.30.250.2`, если они свободны. После смены этих параметров пересоздай сети обычными `down` и `up` с сохранением томов. `CSM_PKI_DIR` позволяет указать абсолютный путь к подготовленному каталогу PKI.

## Тесты

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
python3 -u tests/integration/postgres_demo_docker.py
```

Последний сценарий запускает основной Compose под отдельным именем, выпускает временные сертификаты, проверяет mTLS и сети, использует одноразовые пароли и отдельные тома. Дополнительные регрессии:

```bash
python3 -u tests/integration/secret_api_docker.py
python3 -u tests/integration/admin_cli_docker.py
python3 -u tests/integration/client_delivery_docker.py
```

Они используют существующие локальные сертификаты только на чтение и отдельные тестовые проекты. `compose.isolation.yaml`, `compose.client.yaml` и `compose.postgres.yaml` служат общими слоями конфигурации. В повседневных командах достаточно основного `compose.yaml`.

## Ограничения

- Значение секрета занимает от 1 до 8192 байт UTF-8. Этого хватает для паролей, ключей и небольших значений. Старые версии большего размера остаются в SQLite. При выдаче слишком большой текущей версии Manager отвечает HTTP 409 и пишет причину `size_limit`. Для восстановления выдачи обнови секрет значением допустимого размера.
- Manager включает внешние ключи при открытии каждого SQLite-соединения. Для проверки базы без её изменения можно использовать команду ниже. При ненулевом результате сохрани резервную копию и разберись с несогласованными записями отдельно.

```bash
docker compose exec -T manager python -c \
  'import sqlite3; c=sqlite3.connect("file:/var/lib/csm/secrets.db?mode=ro", uri=True); print(sum(1 for _ in c.execute("PRAGMA foreign_key_check")))'
```

- mTLS действует от клиента до Gateway. Между Gateway и Manager и между клиентом и PostgreSQL TLS отсутствует. SCRAM защищает проверку пароля, а сетевой трафик PostgreSQL идёт без шифрования во внутренней сети Docker.
- Мастер-пароль, ключи и секреты могут оказаться в памяти процессов. Tmpfs может использовать swap. Полный контроль над Docker-хостом или разрешённым клиентом выходит за модель защиты.
- Seal и отзыв ACL запрещают будущую выдачу. Уже доставленный файл или полученное приложением значение ими отозвать нельзя. Пароль PostgreSQL и запись `DB_PASSWORD` меняются отдельно вручную. После смены пароля базы обнови соответствующий секрет и проверь новое подключение.
- Аудит покрывает попытки чтения, дошедшие до слоя доступа Manager. Отказы на этапе TLS видны в Gateway. Административные изменения в этот аудит не входят. Ошибка записи обязательного события блокирует успешную выдачу.
- Manager рассчитан на один процесс Uvicorn: разблокированное состояние и рабочие ключи живут в памяти этого процесса. Стенд предназначен для учебной демонстрации.

## Материалы испытаний и защиты

- [Таблица испытаний T01–T14 и протоколы](docs/experiments/test-protocol.md)
- [Сводка с результатами замеров, CSV и графиками](docs/experiments/results-summary.md)
- [Архитектурные схемы](docs/architecture/) и [модель угроз](docs/security-limitations.md)
- [Сценарий защиты и список кадров](docs/demonstration.md)

## Дополнительная административная веб-панель

Панель работает на отдельном HTTPS-входе `https://localhost:8444`. Она использует действующий Unix-сокет Manager для управления хранилищем, секретами, сервисами и ACL и просмотра аудита. Основной Compose по-прежнему запускает CLI-стенд. Вариант с панелью включается явной командой с `-f compose.admin.yaml` после подготовки её сертификата и учётной записи.

[Первоначальная настройка, доверие к CA и восстановление доступа](docs/admin-web.md)
