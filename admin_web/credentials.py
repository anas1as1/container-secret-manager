"""Create or reset the web account locally, with no password arguments."""

import argparse
import getpass
import sys
import warnings

from admin_web.auth import CREDENTIAL_PATH, write_verifier


def main(argv=None):
    parser = argparse.ArgumentParser(description="Локальная настройка входа в веб-панель")
    parser.add_argument("operation", choices=("create", "reset"))
    args = parser.parse_args(argv)
    if not sys.stdin.isatty():
        print("Для скрытого ввода требуется интерактивный терминал.", file=sys.stderr)
        return 1
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Пароль веб-панели: ")
            if password != getpass.getpass("Повтори пароль веб-панели: "):
                raise ValueError("Введённые пароли не совпадают.")
        write_verifier(CREDENTIAL_PATH, password, replace=args.operation == "reset")
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("Безопасный ввод прерван или хранилище учётной записи недоступно.", file=sys.stderr)
        return 1
    print("Учётная запись admin готова. Для входа используй новый пароль.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
