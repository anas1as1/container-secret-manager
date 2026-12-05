"""Administrative commands for an already running Manager."""

import argparse
import getpass
import json
import os
import socket
import sys
import warnings

from app.admin import MAX_REQUEST, MAX_RESPONSE, SOCKET_PATH, frame, peer_uid


ERRORS = {
    "conflict": "Операция уже выполнена или запись уже существует.",
    "invalid_password": "Неверный мастер-пароль.",
    "vault_closed": "Хранилище закрыто или не инициализировано.",
    "not_found": "Запись не найдена.",
    "storage_unavailable": "Хранилище данных недоступно.",
    "invalid_request": "Проверь параметры команды. Мастер-пароль должен содержать минимум 12 символов.",
    "invalid_secret_size": "Значение секрета должно занимать от 1 до 8192 байт в UTF-8.",
    "response_too_large": "Слишком много записей для одного ответа.",
    "internal_error": "Ошибка Manager при выполнении команды.",
}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Некорректная команда или параметры. Смотри --help.\n")


def parse(argv):
    parser = Parser(description="Локальное администрирование Container Secret Manager")
    commands = parser.add_subparsers(dest="command", required=True)
    for op, description in {
        "status": "Состояние хранилища", "initialize": "Инициализация",
        "unseal": "Разблокировка", "seal": "Блокировка",
    }.items():
        commands.add_parser(op, help=description).set_defaults(op=op)

    groups = {
        "secret": {"create": ("name",), "list": (), "update": ("name",), "delete": ("name",)},
        "service": {"register": ("service_id",), "list": ()},
        "policy": {"grant": ("service_id", "name"), "revoke": ("service_id", "name"), "list": ()},
        "audit": {"list": ()},
    }
    for group, actions in groups.items():
        options = commands.add_parser(group).add_subparsers(dest="action", required=True)
        for action, fields in actions.items():
            action_parser = options.add_parser(action)
            action_parser.set_defaults(op=f"{group}.{action}")
            for field in fields:
                action_parser.add_argument(field)
            if group == "audit":
                action_parser.add_argument("--limit", type=int, default=20, help="От 1 до 100 (по умолчанию 20)")
    args = vars(parser.parse_args(argv))
    args.pop("command")
    args.pop("action", None)
    return args


def prompt_secret(prompt, confirmation=None):
    if not sys.stdin.isatty():
        raise ValueError("Для скрытого ввода требуется интерактивный терминал.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass(prompt)
        if confirmation is not None and value != getpass.getpass(confirmation):
            raise ValueError("Введённые значения не совпадают.")
    return value


def exchange(path, request):
    payload = frame(request)
    if len(payload) > MAX_REQUEST:
        raise ValueError("Слишком большой запрос.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(20)
        conn.connect(path)
        if peer_uid(conn) != os.geteuid():
            raise OSError("Untrusted socket owner")
        conn.sendall(payload)
        with conn.makefile("rb") as stream:
            response = stream.readline(MAX_RESPONSE + 1)
    if len(response) > MAX_RESPONSE or not response.endswith(b"\n"):
        raise OSError("Invalid Manager response")
    try:
        reply = json.loads(response)
    except (ValueError, RecursionError):
        raise OSError("Invalid Manager response") from None
    if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
        raise OSError("Invalid Manager response")
    return reply


def main(argv=None):
    request = parse(argv)
    try:
        op = request["op"]
        if op == "initialize":
            request["password"] = prompt_secret("Мастер-пароль: ", "Повтори мастер-пароль: ")
        elif op == "unseal":
            request["password"] = prompt_secret("Мастер-пароль: ")
        elif op in {"secret.create", "secret.update"}:
            request["value"] = prompt_secret("Значение секрета: ", "Повтори значение секрета: ")
        elif op == "secret.delete":
            if not sys.stdin.isatty() or input("Удалить все версии секрета? Введи yes: ") != "yes":
                raise ValueError("Удаление отменено.")
            request["confirm"] = True
        reply = exchange(os.getenv("CSM_ADMIN_SOCKET", SOCKET_PATH), request)
    except (KeyboardInterrupt, EOFError, getpass.GetPassWarning):
        print("Безопасный ввод прерван или недоступен.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, AttributeError):
        print("Не удалось подключиться к локальному сокету Manager или получить ответ.", file=sys.stderr)
        return 1

    if not reply["ok"]:
        code = reply.get("error")
        print(ERRORS.get(code, ERRORS["internal_error"]) if isinstance(code, str)
              else ERRORS["internal_error"], file=sys.stderr)
        return 1
    result = reply.get("result")
    print("Готово." if result is None else json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
