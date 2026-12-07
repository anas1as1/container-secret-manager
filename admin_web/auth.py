"""Local verifier for the single administrator of the web panel."""

import fcntl
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from secrets import compare_digest, token_bytes, token_hex
from tempfile import NamedTemporaryFile


CREDENTIAL_PATH = Path("/var/lib/csm-web/admin.json")
ADMIN_NAME = "admin"
ITERATIONS = 900_000
MAX_PASSWORD_BYTES = 1024


@dataclass(frozen=True)
class Verifier:
    salt: bytes
    digest: bytes
    revision: str


def password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password, salt, ITERATIONS)


def read_verifier(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise OSError("Unsafe administrator verifier permissions")
        try:
            record = json.loads(stream.read(1024))
            verifier = Verifier(bytes.fromhex(record["salt"]), bytes.fromhex(record["digest"]), record["revision"])
            if (record["iterations"] != ITERATIONS or record["algorithm"] != "pbkdf2-sha256"
                    or len(verifier.salt) != 32 or len(verifier.digest) != 32
                    or len(bytes.fromhex(verifier.revision)) != 16):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise OSError("Invalid administrator verifier") from None
    return verifier


def authenticate(verifier, username, password):
    candidate = password.encode("utf-8")
    if not candidate or len(candidate) > MAX_PASSWORD_BYTES:
        return False
    # Perform the password check for unknown usernames as well.
    digest = password_digest(candidate, verifier.salt if verifier else bytes(32))
    password_matches = compare_digest(digest, verifier.digest if verifier else bytes(32))
    name_matches = compare_digest(username.encode("utf-8"), ADMIN_NAME.encode())
    return verifier is not None and password_matches and name_matches


def write_verifier(path, password, *, replace=False):
    encoded = password.encode("utf-8")
    if len(password) < 14 or len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError("Пароль должен содержать минимум 14 символов и занимать до 1024 байт UTF-8.")

    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary = None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError("Unsafe administrator storage permissions")
        fcntl.flock(directory, fcntl.LOCK_EX)
        exists = read_verifier(path) is not None
        if exists and not replace:
            raise ValueError("Учётная запись уже создана. Для смены пароля используй reset.")
        if not exists and replace:
            raise ValueError("Учётной записи ещё нет. Сначала выполни create.")
        salt = token_bytes(32)
        revision = token_hex(16)
        with NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump({
                "algorithm": "pbkdf2-sha256", "iterations": ITERATIONS, "salt": salt.hex(),
                "digest": password_digest(encoded, salt).hex(), "revision": revision,
            }, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        os.fsync(directory)
        return revision
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        os.close(directory)
