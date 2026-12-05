import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from functools import wraps

from app.crypto import decrypt_dek, decrypt_secret, encrypt_dek, encrypt_secret, generate_dek
from app.database import SecretRecord, get_secret, validate_identity
from app.state import VaultState


class SecretNotFoundError(Exception):
    pass


class SecretAlreadyExistsError(Exception):
    pass


@dataclass(frozen=True)
class SecretMetadata:
    name: str
    version: int
    created_at: str


@dataclass(frozen=True)
class SecretValue:
    value: str = field(repr=False)
    version: int


def requires_unsealed(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self.vault.secret_operation():
            return method(self, *args, **kwargs)
    return wrapped


class SecretService:
    def __init__(self, vault: VaultState):
        self.vault = vault

    @requires_unsealed
    def _write(self, name: str, value: str, *, create: bool) -> SecretMetadata:
        kek = self.vault.require_kek()
        validate_identity(name, 1)
        # BEGIN IMMEDIATE serializes version selection and insertion across connections.
        with closing(sqlite3.connect(self.vault.db_path)) as conn:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT MAX(version) FROM secret_versions WHERE name = ?", (name,)
                ).fetchone()
                current = row[0]
                if create and current is not None:
                    raise SecretAlreadyExistsError("Secret already exists")
                if not create and current is None:
                    raise SecretNotFoundError("Secret not found")
                version = 1 if current is None else current + 1
                dek = generate_dek()
                encrypted = encrypt_secret(value, dek, name, version)
                wrapped = encrypt_dek(dek, kek, name, version)
                conn.execute(
                    """INSERT INTO secret_versions
                       (name, version, secret_nonce, secret_ciphertext, dek_nonce, dek_ciphertext)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (name, version, encrypted.nonce, encrypted.ciphertext,
                     wrapped.nonce, wrapped.ciphertext),
                )
                created_at = conn.execute(
                    "SELECT created_at FROM secret_versions WHERE name = ? AND version = ?",
                    (name, version),
                ).fetchone()[0]
        return SecretMetadata(name, version, created_at)

    def create(self, name: str, value: str) -> SecretMetadata:
        return self._write(name, value, create=True)

    def update(self, name: str, value: str) -> SecretMetadata:
        return self._write(name, value, create=False)

    def get(self, name: str, version: int | None = None) -> str:
        return self.get_versioned(name, version).value

    @requires_unsealed
    def get_versioned(self, name: str, version: int | None = None) -> SecretValue:
        kek = self.vault.require_kek()
        record: SecretRecord | None = get_secret(self.vault.db_path, name, version)
        if record is None:
            raise SecretNotFoundError("Secret not found")
        dek = decrypt_dek(record.encrypted_dek, kek, record.name, record.version)
        value = decrypt_secret(record.encrypted_secret, dek, record.name, record.version)
        return SecretValue(value, record.version)

    @requires_unsealed
    def list_metadata(self) -> list[SecretMetadata]:
        self.vault.require_kek()
        with closing(sqlite3.connect(self.vault.db_path)) as conn:
            rows = conn.execute("""
                SELECT s.name, s.version, s.created_at
                FROM secret_versions AS s
                WHERE s.version = (
                    SELECT MAX(v.version) FROM secret_versions AS v WHERE v.name = s.name
                )
                ORDER BY s.name
            """).fetchall()
        return [SecretMetadata(*row) for row in rows]

    @requires_unsealed
    def delete(self, name: str) -> None:
        self.vault.require_kek()
        validate_identity(name, 1)
        with closing(sqlite3.connect(self.vault.db_path)) as conn:
            with conn:
                cursor = conn.execute("DELETE FROM secret_versions WHERE name = ?", (name,))
                if cursor.rowcount == 0:
                    raise SecretNotFoundError("Secret not found")
                conn.execute("DELETE FROM access_policies WHERE secret_name = ?", (name,))
