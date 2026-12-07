# Административная веб-панель

Панель управляет действующим Container Secret Manager через локальный HTTPS-вход. В браузере доступны обзор, метаданные и версии секретов, регистрация сервисов, права чтения, аудит выдачи и Initialize/Seal/Unseal. Для CLI-режима используй прежний [основной Compose](../compose.yaml). Стабильная контрольная точка CLI — коммит `647c495`.

## Первичная настройка

Выполняй команды из Ubuntu WSL в корне проекта. Если локальный CA и клиентские сертификаты уже подготовлены, используй их. Для нового стенда сначала следуй [инструкции PKI](../README.md#первый-запуск).

```bash
bash scripts/issue_admin_certificate.sh
export CSM_WEB_TLS_GID="$(id -g)"
export CSM_CLIENT_UID="$(id -u)" CSM_CLIENT_GID="$(id -g)"

docker compose -f compose.admin.yaml config --quiet
docker compose -f compose.admin.yaml --profile demo build
docker compose -f compose.admin.yaml run --rm --no-deps admin-web python -m admin_web.credentials create
docker compose -f compose.admin.yaml up -d --wait manager gateway postgres-demo admin-web
```

Скрипт подпишет новый сертификат существующим CA, проверит SAN `localhost` и `127.0.0.1` и сохранит только новый комплект в игнорируемом Git каталоге `local/pki/admin`. Старые сертификаты останутся на месте. Парольная фраза CA запрашивается интерактивно. Каталог нового комплекта имеет права 0700, серверный ключ — 0640 для явно переданной группе панели `CSM_WEB_TLS_GID`. Закрытый ключ CA в Docker не передаётся.

Команда `create` один раз создаёт учётную запись `admin`. Введи её пароль дважды при скрытом вводе. Пароль входа должен отличаться от мастер-пароля Manager. Пользователь сайта и мастер-пароль решают разные задачи.

Открой `https://localhost:8444` после настройки доверия, затем войди как `admin`. Если локальный порт занят, перед запуском укажи свободный `CSM_WEB_PORT` и используй тот же порт в адресе. Docker публикует его только на `127.0.0.1`.

## Доверие к HTTPS из Windows

Проверяй отпечаток именно своего локального CA. В Ubuntu создай публичную DER-копию и найди путь к ней из Windows:

```bash
openssl x509 -in local/pki/ca.crt -noout -fingerprint -sha256
openssl x509 -in local/pki/ca.crt -outform DER -out local/pki/admin/csm-local-ca.cer
wslpath -w "$(realpath local/pki/admin/csm-local-ca.cer)"
```

В PowerShell под своей обычной учётной записью сравни SHA-256 и, если он совпал, добавь этот публичный CA в доверенные корни текущего пользователя:

```powershell
$caPath = Read-Host "Путь к csm-local-ca.cer из Ubuntu"
$expectedHash = (Read-Host "Отпечаток SHA-256, показанный OpenSSL").Replace(':', '').Trim()
if ((Get-FileHash -LiteralPath $caPath -Algorithm SHA256).Hash -ne $expectedHash) {
    throw "Отпечаток сертификата отличается."
}
Import-Certificate -FilePath $caPath -CertStoreLocation Cert:\CurrentUser\Root
```

Открой или перезапусти браузер и проверь отсутствие предупреждения для `https://localhost:8444`. Доверие устанавливается для CA, поэтому импортируй только собственный проверенный публичный сертификат. Закрытый ключ и сертификаты клиентов для входа в панель не нужны.

Из Ubuntu HTTPS можно проверить командой без изменения системного доверия:

```bash
curl --noproxy '*' --cacert local/pki/ca.crt https://localhost:8444/login
```

## Как устроен доступ

- Браузер загружает HTML, CSS, JS и SVG с локального HTTPS-сервера. Формы отправляются по тому же адресу. Панель рендерит HTML через FastAPI и Jinja2, автоматически экранируя данные. Внешних ресурсов и CORS нет.
- Веб-пароль проверяется по отдельному верификатору PBKDF2-HMAC-SHA256 с 900 000 итераций и случайной 32-байтовой солью. Файл в отдельном томе имеет права 0600, каталог — 0700. Пароль не передаётся через аргументы или переменные окружения. [Рекомендации OWASP по хранению паролей](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- Cookie `__Host-csm-admin` несёт случайный идентификатор. Сервер держит данные сессии в RAM. После входа выдаётся новый идентификатор. Срок входа ограничен четырьмя часами и 20 минутами бездействия. Cookie имеет `Secure`, `HttpOnly`, `SameSite=Strict`, путь `/` и область только текущего хоста. Выход, изменение верификатора или перезапуск панели требуют нового входа.
- Для входа и всех изменений сервер сопоставляет CSRF-токен формы с сессией и проверяет точный локальный `Host` и `Origin`. GET не меняет состояние Manager. Действуют `CSP`, `X-Frame-Options: DENY`, `nosniff`, `Cache-Control: no-store` и `Referrer-Policy: strict-origin`. Последняя сохраняет Origin обычной локальной POST-формы без передачи пути страницы. Вход и Unseal отдельно ограничены пятью попытками за минуту на процесс панели. [Обработка Origin браузером](https://fetch.spec.whatwg.org/#append-a-request-origin-header)
- Веб-панель вызывает существующие команды Manager через общий временный Unix-сокет. Оба процесса работают с UID 10001, проверяют `SO_PEERCRED`. Каталог имеет права 0700, сокет — 0600. Панель монтирует сокет только для чтения. Docker local-driver с типом tmpfs делает каталог общим только для Manager и панели. В CLI-режиме Manager сохраняет свой исходный частный tmpfs. Панель не монтирует SQLite и не хранит KEK или DEK.
- Сеть `admin-ingress` отделена от `frontend`, `backend` и `database`. Клиентский NGINX Gateway обслуживает прежний mTLS. Панель слушает HTTPS отдельно и не использует клиентский шлюз для входа.

### Работа и восстановление доступа

1. В новой базе на странице «Хранилище» выполни Initialize с отдельным мастер-паролем. Manager перейдёт в SEALED. Затем вручную выполни Unseal. При старте уже инициализированного Manager нужен только Unseal.
2. Для демонстрации PostgreSQL подготовь существующую роль, если база чистая:

   ```bash
   docker compose -f compose.admin.yaml exec postgres-demo psql -X -h /var/run/postgresql -U postgres -d postgres +     -f /etc/csm-postgres/initial-password.psql
   ```

3. Создай `DB_PASSWORD` с тем же значением, зарегистрируй `shop-client` и `other-client`. Выдай `read` только `shop-client`. Регистрация service ID не выпускает сертификаты.
4. Запусти разрешённый и запрещённый клиенты, затем открой аудит. Обзор и фильтры честно показывают сведения о последних 100 событиях, а недоступные счётчики отображаются прочерком. Повторный запуск Manager оставляет его SEALED, даже если сессия администратора остаётся действительной.

```bash
docker compose -f compose.admin.yaml run --rm authorized-client
docker compose -f compose.admin.yaml run --rm unauthorized-client
docker compose -f compose.admin.yaml exec manager python -m app.cli status
```

Для смены забываемого или скомпрометированного веб-пароля запусти локальную команду восстановления. Текущий пароль для неё не требуется, право на выполнение задаётся доступом к Docker. Все старые веб-сессии перестают приниматься при следующем запросе. Мастер-пароль, данные и состояние Manager эта процедура не меняет.

```bash
docker compose -f compose.admin.yaml run --rm --no-deps admin-web python -m admin_web.credentials reset
```

Остановить только панель можно командой `docker compose -f compose.admin.yaml stop admin-web`. Для остановки всего стенда используй `docker compose -f compose.admin.yaml down` без удаления томов. Чтобы вернуться к прежнему CLI-режиму, останови вариант с панелью, затем выполни `docker compose up -d --wait manager gateway postgres-demo` без параметра `-f`. Том данных Manager сохранится, при пересоздании потребуется ручной Unseal. Том верификатора панели остаётся отдельным.

## Проверки и демонстрация

```bash
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
python3 -u tests/integration/admin_web_docker.py
python3 -u tests/integration/postgres_demo_docker.py
```

Сквозной тест панели использует отдельный проект, временные сертификаты, случайные строки и тестовые тома. По умолчанию тест публикует только `127.0.0.1:18444`. Для запуска проверки реального Windows Edge можно передать пути к Windows `node.exe` и [сценарию браузера](../tests/integration/admin_web_browser.mjs) через `CSM_WEB_BROWSER_NODE` и `CSM_WEB_BROWSER_RUNNER`. Необязательный `CSM_WEB_BROWSER_OUTPUT` задаёт каталог снимков. Тест подаёт данные только через stdin, проверяет сертификат с временным CA из Windows и запускает Edge с отдельным профилем и привязкой к тестовому ключу. Системное хранилище доверия при проверке не меняется.

На защите открой панель в SEALED, войди веб-паролем и покажи отдельную форму Unseal. Затем вручную открой Manager, покажи метаданные, ACL и два клиентских запуска. В журнале сравни `allowed` и `denied`. Отзови право и повтори запуск разрешённого ранее клиента. Наконец выполни Seal и покажи HTTP 503. Вводи мастер-пароль вне записи крупных планов. Стенд покажет изменения в веб-панели и в CLI сразу после следующего запроса.

Открытые значения существующих секретов через панель недоступны. Новое значение, введённое в форму, временно присутствует в памяти браузера и серверного процесса. [Границы защиты](security-limitations.md#административная-веб-панель)

## Материалы

- Архитектура с панелью в [Mermaid](admin-web/architecture.mmd) и [SVG](admin-web/architecture.svg)
- Вход и административная операция в [Mermaid](admin-web/session.mmd) и [SVG](admin-web/session.svg)
- [Приёмка W01–W15 и S01–S15](admin-web/verification.md)
- Реальные снимки из Windows Edge на тестовых данных: [вход](admin-web/screenshots/01-login.png), [обзор](admin-web/screenshots/02-dashboard.png), [секреты](admin-web/screenshots/03-secrets.png), [политики](admin-web/screenshots/04-policies.png), [аудит](admin-web/screenshots/05-audit.png), [SEALED](admin-web/screenshots/06-sealed.png)
