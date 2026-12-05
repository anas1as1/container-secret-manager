# Схемы для курсовой

| Схема | Исходник | Изображение | Что показывает |
|---|---|---|---|
| Компоненты и границы сети | [Mermaid](overview.mmd) | [SVG](overview.svg) | Три сети, пять сервисов, локальный CLI, тома и tmpfs |
| Envelope Encryption | [Mermaid](encryption.mmd) | [SVG](encryption.svg) | PBKDF2, KEK, случайный DEK, AAD и проверочный маркер |
| Состояния Manager | [Mermaid](vault-states.mmd) | [SVG](vault-states.svg) | Initialize, Seal, правильный и неверный Unseal и перезапуск |
| Последовательность выдачи | [Mermaid](secret-delivery.mmd) | [SVG](secret-delivery.svg) | mTLS, ACL и отказ, аудит, tmpfs, реальный SQL |
| SQLite | [Mermaid](database.mmd) | [SVG](database.svg) | Физические таблицы и внешний ключ |

В SQLite связь `access_policies.service_id → services.service_id` является физическим внешним ключом. Связь между `access_policies.secret_name` и именем секрета контролирует приложение. Она охватывает все версии по одному имени. Аудит хранит текстовые идентификаторы без внешнего ключа, поэтому Manager может фиксировать попытки неизвестных клиентов. [Фактическая схема](../../app/database.py) · [Проверка политик](../../app/access.py)

При успешной выдаче Manager фиксирует факт ответа API. Сохранение файла и подключение к PostgreSQL происходят после этого в клиентском контейнере.

Файлы SVG отрисованы локально из Mermaid 10.9.4. Для широких схем удобно использовать альбомную страницу или разворот в приложении.
