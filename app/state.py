
import sqlite3
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from threading import RLock

from app.crypto import (
    DEFAULT_ITERATIONS,
    DecryptionError,
    decrypt_secret,
    derive_kek,
    encrypt_secret,
    generate_salt,
)

from app.database import (
    VaultMetadata,
    get_vault_metadata,
    init_db,
    save_vault_metadata,
)


VERIFIER_NAME = "__MASTER_KEY_VERIFIER__"
VERIFIER_VERSION = 1
VERIFIER_VALUE = "container-secret-manager-master-key-check-v1"

MIN_PASSWORD_LENGTH = 12


class VaultError(Exception):
    pass


class NotInitializedError(VaultError):
    pass


class AlreadyInitializedError(VaultError):
    pass


class AlreadyUnsealedError(VaultError):
    pass


class AuthenticationError(VaultError):
    pass


class SealedError(VaultError):
    pass


def synchronized(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapped


class VaultState:

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self._kek: bytes | None = None
        self._lock = RLock()

        init_db(self.db_path)

    @property
    @synchronized
    def status(self) -> str:
        metadata = get_vault_metadata(self.db_path)

        if metadata is None:
            return "UNINITIALIZED"

        if self._kek is None:
            return "SEALED"

        return "UNSEALED"

    @synchronized
    def initialize(self, master_password: str) -> None:
        if not isinstance(master_password, str):
            raise TypeError("Master password must be a string")

        if len(master_password) < MIN_PASSWORD_LENGTH:
            raise ValueError("Master password must contain at least 12 characters")

        if get_vault_metadata(self.db_path) is not None:
            raise AlreadyInitializedError(
                "Vault has already been initialized"
            )

        salt = generate_salt()

        kek = derive_kek(
            master_password,
            salt,
            DEFAULT_ITERATIONS
        )

        verifier = encrypt_secret(
            VERIFIER_VALUE,
            kek,
            VERIFIER_NAME,
            VERIFIER_VERSION
        )

        metadata = VaultMetadata(
            salt=salt,
            iterations=DEFAULT_ITERATIONS,
            verifier=verifier
        )

        try:
            save_vault_metadata(self.db_path, metadata)

        except sqlite3.IntegrityError as exc:
            raise AlreadyInitializedError(
                "Vault has already been initialized"
            ) from exc

        # После инициализации хранилище остаётся закрытым.
        self._kek = None

    @synchronized
    def unseal(self, master_password: str) -> None:
        if self._kek is not None:
            raise AlreadyUnsealedError(
                "Vault is already unsealed"
            )

        metadata = get_vault_metadata(self.db_path)

        if metadata is None:
            raise NotInitializedError(
                "Vault has not been initialized"
            )

        if (
            not isinstance(master_password, str)
            or len(master_password) < MIN_PASSWORD_LENGTH
        ):
            raise AuthenticationError("Invalid master password")

        kek = derive_kek(
            master_password,
            metadata.salt,
            metadata.iterations
        )

        try:
            verifier = decrypt_secret(
                metadata.verifier,
                kek,
                VERIFIER_NAME,
                VERIFIER_VERSION
            )

        except DecryptionError as exc:
            raise AuthenticationError(
                "Incorrect master password"
            ) from exc

        if verifier != VERIFIER_VALUE:
            raise AuthenticationError(
                "Incorrect master password"
            )

        # Ключ доступен только после успешной проверки.
        self._kek = kek

    @synchronized
    def seal(self) -> None:
        # Удаляем ссылку на KEK из состояния приложения.
        self._kek = None

    @synchronized
    def require_kek(self) -> bytes:
        if self._kek is None:
            raise SealedError(
                "Vault is sealed"
            )

        return self._kek

    @synchronized
    def is_unsealed(self) -> bool:
        return self._kek is not None

    @contextmanager
    def secret_operation(self):
        """Hold the vault open for one complete secret operation."""
        with self._lock:
            self.require_kek()
            yield
