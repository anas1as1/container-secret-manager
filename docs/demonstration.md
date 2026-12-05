# Демонстрация на защите

Время показа ориентировочно 5–10 минут. Сертификаты, образы, права, PostgreSQL и Manager подготовлены по [README](../README.md) заранее. Используй демонстрационные данные и открывай один терминал Ubuntu в корне проекта. При вводе мастер-пароля символы скрыты. Во время показа отображай только состояние, идентификаторы, метаданные и результаты.

## Сценарий

### 1. Стенд и закрытое хранилище

```bash
docker compose ps
docker compose exec manager python -m app.cli seal
docker compose exec manager python -m app.cli status
docker compose run --rm authorized-client
```

В списке видны три инфраструктурных контейнера. Клиенты одноразовые. Статус Manager должен быть `SEALED`. Клиент показывает `HTTP 503: хранилище недоступно.` и завершается с кодом 1.

### 2. Ручная разблокировка и права

```bash
docker compose exec manager python -m app.cli unseal
docker compose exec manager python -m app.cli status
docker compose exec manager python -m app.cli secret list
docker compose exec manager python -m app.cli policy list
```

После скрытого ввода ожидается `UNSEALED`. В списке секретов видны имя, версия и время создания. Политика показывает разрешение чтения `DB_PASSWORD` для `shop-client`.

### 3. Разрешённый и запрещённый клиенты

```bash
docker compose run --rm authorized-client
docker compose run --rm unauthorized-client
docker compose exec manager python -m app.cli audit list --limit 6
```

Разрешённый клиент печатает `PostgreSQL: SELECT 1 вернул 1.` и подтверждение HTTP 200. Запрещённый показывает `HTTP 403: чтение секрета запрещено.`. В аудите видны время, service ID, имя, действие, результат, причина и request ID.

### 4. Tmpfs и зашифрованное хранение

Проверяй файл из той же одноразовой команды, пока клиент ещё работает. После завершения контейнер с `--rm` исчезает вместе с tmpfs.

```bash
docker compose run --rm --entrypoint sh authorized-client -ec '
  python -m client.fetch_secret
  id -u
  id -g
  stat -c "Права %a, владелец %u:%g, путь %n" /run/secrets /run/secrets/db_password
  stat -f -c "Тип файловой системы %T" /run/secrets/db_password
'
```

Ожидаются права 700 у каталога и 600 у файла, владелец совпадает с текущим UID/GID, тип файловой системы `tmpfs`.

Для SQLite достаточно показать тип и размер поля зашифрованной записи:

```bash
docker compose exec -T manager python -c '
import os
import sqlite3
path = os.environ["CSM_DB_PATH"]
with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
    for row in db.execute(
        "SELECT name, version, typeof(secret_ciphertext), length(secret_ciphertext) "
        "FROM secret_versions ORDER BY name, version"
    ):
        print(*row)
'
```

Показываются имя, версия, тип `blob` и длина. Байты шифротекста и открытые значения в выводе отсутствуют.

### 5. Повторный Seal

```bash
docker compose exec manager python -m app.cli seal
docker compose run --rm authorized-client
```

Новая выдача снова завершается HTTP 503. В отчёте уже есть [итог полного pytest](experiments/records/pytest.txt), поэтому его необязательно целиком запускать при преподавателе.

## Кадры для пояснительной записки

Сними реальные окна терминала на подготовленном стенде. Объедини соседние результаты в один кадр, чтобы уложиться примерно в семь рисунков.

| Кадр | Команды | Что оставить в кадре | Подпись |
|---|---|---|---|
| 1 | Шаг 1, `ps`, `status`, запуск клиента | Три сервиса, `SEALED`, HTTP 503 | Запуск контейнеров и отказ выдачи при Seal |
| 2 | Шаг 2 | `UNSEALED`, имя и версия, право `shop-client` | Разблокировка и назначенная политика чтения |
| 3 | Первые две команды шага 3 | `SELECT 1 вернул 1` и HTTP 403 | Выдача разрешённому клиенту и отказ без ACL |
| 4 | Первая команда шага 4 | Успех SQL, тип tmpfs, UID/GID и права 0600/0700 | Доставка секрета во временную файловую систему |
| 5 | SQL-проверка шага 4 | Имя, версия, тип `blob` и длина | Представление зашифрованных данных в SQLite |
| 6 | `audit list --limit 6` из шага 3 | Разрешённое и запрещённое чтения с причинами | Запись результата проверки доступа в аудит |
| 7 | `.venv/bin/python -m pytest -q` | Строка результата внизу терминала | Итог модульных и локальных интеграционных тестов |

При подготовке изображения обрежь личные пути, имя пользователя ОС, лишний вывод и соседние окна. Показанные выше строки — ожидаемые ориентиры для съёмки. Скриншоты должны быть сделаны по фактическому выводу терминала.
