"""Use the delivered file for the optional PostgreSQL demo."""

import os

from client.delivery import DeliveryError, MAX_VALUE, verify_file


def query_postgres(host, value):
    import psycopg

    try:
        # libpq treats a NUL in a connection string as the end of input.
        if b"\x00" in value:
            raise ValueError
        with psycopg.connect(
            host=host, port=5432, dbname="shop_demo", user="csm_shop",
            password=value.decode("utf-8"), connect_timeout=5,
            sslmode="disable", gssencmode="disable", options="-c statement_timeout=5000",
        ) as connection:
            row = connection.execute("SELECT 1").fetchone()
    except (psycopg.Error, ValueError):
        raise DeliveryError("PostgreSQL: подключение или запрос не выполнены.") from None
    if row != (1,):
        raise DeliveryError("PostgreSQL: неожиданный результат запроса.")
    print("PostgreSQL: SELECT 1 вернул 1.")


def run(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as secret:
        verify_file(os.fstat(secret.fileno()))
        value = secret.read(MAX_VALUE + 1)
    if not value or len(value) > MAX_VALUE:
        raise DeliveryError("Приложение не смогло прочитать корректный файл секрета.")
    host = os.getenv("CSM_POSTGRES_HOST")
    if host:
        query_postgres(host, value)
    else:
        print("Приложение прочитало секрет из файла.")
