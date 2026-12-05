"""Fetch a single secret over mTLS and start the demo only after delivery."""

from dataclasses import dataclass
import http.client
import json
import math
import os
import re
import ssl
import sys
import time
from urllib.parse import urlsplit

from client import demo_app
from client.delivery import DeliveryError, MAX_VALUE, replace_secret, secret_directory


MAX_RESPONSE = 64 * 1024
SECRET_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")


class RetryableError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    gateway: str = "https://gateway:8443"
    name: str = "DB_PASSWORD"
    ca: str = "/pki/ca.crt"
    certificate: str = "/pki/client.crt"
    key: str = "/pki/client.key"
    destination: str = "/run/secrets/db_password"
    connect_timeout: float = 3
    read_timeout: float = 5
    attempts: int = 2

    @classmethod
    def from_env(cls):
        try:
            config = cls(
                gateway=os.getenv("CSM_GATEWAY_URL", cls.gateway),
                name=os.getenv("CSM_SECRET_NAME", cls.name),
                ca=os.getenv("CSM_CA_FILE", cls.ca),
                certificate=os.getenv("CSM_CLIENT_CERT", cls.certificate),
                key=os.getenv("CSM_CLIENT_KEY", cls.key),
                destination=os.getenv("CSM_SECRET_FILE", cls.destination),
                connect_timeout=float(os.getenv("CSM_CONNECT_TIMEOUT", str(cls.connect_timeout))),
                read_timeout=float(os.getenv("CSM_READ_TIMEOUT", str(cls.read_timeout))),
                attempts=int(os.getenv("CSM_ATTEMPTS", str(cls.attempts))),
            )
        except ValueError:
            raise DeliveryError("Некорректные настройки клиента.") from None
        if not (1 <= config.attempts <= 3 and all(
            math.isfinite(timeout) and 0 < timeout <= 30
            for timeout in (config.connect_timeout, config.read_timeout)
        )):
            raise DeliveryError("Настрой от 1 до 3 попыток и тайм-ауты от 0 до 30 секунд.")
        if os.getenv("CSM_POSTGRES_HOST") and (config.name, config.destination) != (cls.name, cls.destination):
            raise DeliveryError("Для PostgreSQL требуется DB_PASSWORD в /run/secrets/db_password.")
        return config


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def parse_response(body, name):
    if len(body) > MAX_RESPONSE:
        raise DeliveryError("Ответ Gateway слишком большой.")
    try:
        reply = json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields)
        if not isinstance(reply, dict) or set(reply) != {"name", "value", "version"}:
            raise ValueError
        value, version = reply["value"], reply["version"]
        if reply["name"] != name or type(version) is not int or not 1 <= version <= 2**63 - 1:
            raise ValueError
        if not isinstance(value, str):
            raise ValueError
        value = value.encode("utf-8")
        if not 1 <= len(value) <= MAX_VALUE:
            raise ValueError
    except (ValueError, RecursionError):
        raise DeliveryError("Ответ Gateway не соответствует контракту секрета.") from None
    return value, version


def request_secret(config, origin, context):
    connection = http.client.HTTPSConnection(
        origin.hostname, origin.port or 443, timeout=config.connect_timeout, context=context
    )
    try:
        connection.connect()
        connection.sock.settimeout(config.read_timeout)
        connection.request("GET", f"/v1/secrets/{config.name}", headers={"Accept": "application/json"})
        with connection.getresponse() as response:
            if response.status == 503:
                raise RetryableError("HTTP 503: хранилище недоступно.")
            if response.status != 200:
                if response.status == 403:
                    raise DeliveryError("HTTP 403: чтение секрета запрещено.")
                raise DeliveryError(f"Gateway отклонил запрос (HTTP {response.status}).")
            return parse_response(response.read(MAX_RESPONSE + 1), config.name)
    except ssl.SSLError:
        raise DeliveryError("Проверка TLS или клиентского сертификата не прошла.") from None
    except http.client.HTTPException:
        raise DeliveryError("Некорректный HTTP-ответ Gateway.") from None
    except OSError:
        raise RetryableError("Ошибка или тайм-аут соединения с Gateway.") from None
    finally:
        connection.close()


def fetch_secret(config):
    try:
        origin = urlsplit(config.gateway)
        if (origin.scheme != "https" or not origin.hostname or origin.port == 0
                or origin.username is not None or origin.password is not None
                or origin.path not in {"", "/"} or origin.query or origin.fragment):
            raise ValueError
    except ValueError:
        raise DeliveryError("Укажи HTTPS-адрес Gateway без пути и параметров.") from None
    if not SECRET_NAME.fullmatch(config.name):
        raise DeliveryError("Некорректное имя секрета.")
    try:
        context = ssl.create_default_context(cafile=config.ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(config.certificate, config.key, password=lambda: "")
    except (OSError, ValueError):
        raise DeliveryError("Не удалось загрузить сертификаты или клиентский ключ.") from None

    for attempt in range(config.attempts):
        try:
            return request_secret(config, origin, context)
        except RetryableError as exc:
            if attempt + 1 == config.attempts:
                raise DeliveryError(str(exc)) from None
            time.sleep(0.25)


def main():
    try:
        config = Config.from_env()
        with secret_directory(config.destination) as (directory, name):
            value, version = fetch_secret(config)
            replace_secret(directory, name, value)
            del value
            demo_app.run(directory, name)
        print(f"Доставка завершена: HTTP 200, версия {version}.")
        return 0
    except DeliveryError as exc:
        print(exc, file=sys.stderr)
    except OSError:
        print("Не удалось безопасно записать или прочитать файл секрета.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
