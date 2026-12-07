"""Call the same bounded Unix-socket protocol as the CLI."""

from app.admin_protocol import SOCKET_PATH, exchange


class ManagerError(Exception):
    def __init__(self, code):
        self.code = code


class ManagerClient:
    def __init__(self, path=SOCKET_PATH):
        self.path = path

    def call(self, operation, **fields):
        try:
            response = exchange(self.path, {"op": operation, **fields})
        except OSError:
            raise ManagerError("unavailable") from None
        except ValueError:
            raise ManagerError("invalid_request") from None
        if not response["ok"]:
            raise ManagerError(response.get("error"))
        return response.get("result")

    def optional(self, operation, **fields):
        try:
            return self.call(operation, **fields)
        except ManagerError:
            return None

    def status(self):
        reply = self.optional("status")
        status = reply and reply.get("status")
        return status if status in {"UNINITIALIZED", "SEALED", "UNSEALED"} else "offline"
