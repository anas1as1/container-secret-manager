"""Read the delivered value from its file without printing it."""

import os

from client.delivery import DeliveryError, MAX_VALUE, verify_file


def run(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as secret:
        verify_file(os.fstat(secret.fileno()))
        value = secret.read(MAX_VALUE + 1)
    if not value or len(value) > MAX_VALUE:
        raise DeliveryError("Приложение не смогло прочитать корректный файл секрета.")
    print("Приложение прочитало секрет из файла.")
