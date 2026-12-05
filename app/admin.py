"""Local administrative protocol for the running Manager."""

import asyncio
import json
import os
import socket
import sqlite3
import stat
import struct
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path

from app.access import AccessService
from app.secrets import SecretAlreadyExistsError, SecretNotFoundError, SecretSizeError
from app.state import (
    AlreadyInitializedError, AlreadyUnsealedError, AuthenticationError,
    NotInitializedError, SealedError,
)


SOCKET_PATH = "/run/csm-admin/admin.sock"
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 256 * 1024
IO_TIMEOUT = 5


def fail(code):
    return {"ok": False, "error": code}


def frame(message):
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def peer_uid(sock):
    credential = struct.Struct("3i")
    _, uid, _ = credential.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credential.size))
    return uid


class AdminCommands:
    def __init__(self, access: AccessService):
        self.access = access
        self.vault = access.vault
        self.secrets = access.secrets

    def dispatch(self, request):
        if not isinstance(request, dict) or type(request.get("op")) is not str:
            raise ValueError
        op = request["op"]
        handlers = {
            "status": ((), self.status),
            "initialize": (("password",), self.initialize),
            "unseal": (("password",), self.unseal),
            "seal": ((), self.seal),
            "secret.create": (("name", "value"), self.secrets.create),
            "secret.list": ((), self.secrets.list_metadata),
            "secret.update": (("name", "value"), self.secrets.update),
            "secret.delete": (("name", "confirm"), self.delete),
            "service.register": (("service_id",), self.access.register_service),
            "service.list": ((), self.access.list_services),
            "policy.grant": (("service_id", "name"), self.access.grant_read),
            "policy.revoke": (("service_id", "name"), self.access.revoke_read),
            "policy.list": ((), self.access.list_policies),
            "audit.list": (("limit",), self.access.list_audit),
        }
        if op not in handlers:
            raise ValueError
        fields, handler = handlers[op]
        if set(request) != {"op", *fields}:
            raise ValueError
        for field in fields:
            if field == "limit":
                continue  # Validated by AccessService.
            if field == "confirm":
                if request[field] is not True:
                    raise ValueError
            elif type(request[field]) is not str or (field != "value" and not request[field]):
                raise ValueError
        result = handler(*(request[field] for field in fields))
        if op in {"secret.create", "secret.update"}:
            return asdict(result)
        if op == "secret.list":
            return [asdict(item) for item in result]
        return result

    def status(self):
        return {"status": self.vault.status}

    def initialize(self, password):
        self.vault.initialize(password)
        return self.status()

    def unseal(self, password):
        self.vault.unseal(password)
        return self.status()

    def seal(self):
        self.vault.seal()
        return self.status()

    def delete(self, name, confirm):
        self.secrets.delete(name)

    def execute(self, request):
        try:
            return {"ok": True, "result": self.dispatch(request)}
        except (AlreadyInitializedError, AlreadyUnsealedError, SecretAlreadyExistsError, sqlite3.IntegrityError):
            return fail("conflict")
        except AuthenticationError:
            return fail("invalid_password")
        except (NotInitializedError, SealedError):
            return fail("vault_closed")
        except (SecretNotFoundError, LookupError):
            return fail("not_found")
        except SecretSizeError:
            return fail("invalid_secret_size")
        except sqlite3.Error:
            return fail("storage_unavailable")
        except (TypeError, ValueError):
            return fail("invalid_request")
        except Exception:
            return fail("internal_error")


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Repeated JSON field")
    return result


@asynccontextmanager
async def admin_socket(path: Path, commands: AdminCommands):
    import fcntl

    uid = os.geteuid()
    path.parent.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    server = None
    listener = None
    owned_inode = None
    handlers = set()
    operation = asyncio.Lock()

    async def handle(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        try:
            if peer_uid(writer.get_extra_info("socket")) != uid:
                return
            try:
                raw = await asyncio.wait_for(reader.readline(), IO_TIMEOUT)
                if not raw.endswith(b"\n") or len(raw) > MAX_REQUEST:
                    raise ValueError
                request = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
            except (ValueError, RecursionError):
                reply = fail("invalid_request")
            else:
                async with operation:
                    reply = await asyncio.to_thread(commands.execute, request)
            encoded = frame(reply)
            writer.write(encoded if len(encoded) <= MAX_RESPONSE else frame(fail("response_too_large")))
            await asyncio.wait_for(writer.drain(), IO_TIMEOUT)
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            finally:
                handlers.discard(task)

    try:
        info = os.fstat(directory)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise RuntimeError("Admin socket directory must be owned by Manager with mode 0700")
        # Serialize starts in this private directory, including stale socket cleanup.
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            previous = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(previous.st_mode) or previous.st_uid != uid:
                raise RuntimeError("Refusing to replace unsafe admin socket path")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.1)
                try:
                    probe.connect(str(path))
                except ConnectionRefusedError:
                    path.unlink()
                else:
                    raise RuntimeError("Admin socket is already in use")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        owned_inode = path.lstat().st_ino
        path.chmod(0o600)
        server = await asyncio.start_unix_server(handle, sock=listener, limit=MAX_REQUEST)
        yield
    finally:
        try:
            if server is not None:
                server.close()
                await server.wait_closed()
                if handlers:
                    await asyncio.gather(*handlers)
            if owned_inode is not None:
                try:
                    current = path.lstat()
                    if stat.S_ISSOCK(current.st_mode) and current.st_uid == uid and current.st_ino == owned_inode:
                        path.unlink()
                except FileNotFoundError:
                    pass
        finally:
            if listener is not None:
                listener.close()
            os.close(directory)
