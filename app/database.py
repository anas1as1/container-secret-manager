
import re
import sqlite3

from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from app.crypto import EncryptedData


NAME_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")

MIN_ITERATIONS = 600_000
MAX_ITERATIONS = 2_000_000


@dataclass(frozen=True)
class SecretRecord:
    name: str
    version: int
    encrypted_secret: EncryptedData
    encrypted_dek: EncryptedData


@dataclass(frozen=True)
class VaultMetadata:
    salt: bytes
    iterations: int
    verifier: EncryptedData


def validate_identity(name: str, version: int) -> None:
    if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
        raise ValueError("Invalid secret name")

    if isinstance(version, bool) or not isinstance(version, int):
        raise ValueError("Invalid version")

    if version < 1:
        raise ValueError("Version must be positive")


@contextmanager
def connect_db(db_path: str | Path):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn


def init_db(db_path: str | Path) -> None:
    with connect_db(db_path) as conn:
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS secret_versions (
                    name TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK(version >= 1),
                    secret_nonce BLOB NOT NULL,
                    secret_ciphertext BLOB NOT NULL,
                    dek_nonce BLOB NOT NULL,
                    dek_ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (name, version)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS system_metadata (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    salt BLOB NOT NULL,
                    kdf_iterations INTEGER NOT NULL,
                    verifier_nonce BLOB NOT NULL,
                    verifier_ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS services (
                    service_id TEXT PRIMARY KEY
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS access_policies (
                    service_id TEXT NOT NULL REFERENCES services(service_id),
                    secret_name TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action = 'read'),
                    PRIMARY KEY (service_id, secret_name, action)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY,
                    occurred_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                    service_id TEXT NOT NULL,
                    secret_name TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action = 'read'),
                    result TEXT NOT NULL CHECK(result IN ('allowed', 'denied', 'error')),
                    reason TEXT NOT NULL,
                    request_id TEXT NOT NULL
                )
            """)


def save_secret(db_path: str | Path, record: SecretRecord) -> None:
    if not isinstance(record, SecretRecord):
        raise TypeError("Expected SecretRecord")

    validate_identity(record.name, record.version)

    for data in (record.encrypted_secret, record.encrypted_dek):
        if not isinstance(data, EncryptedData):
            raise TypeError("Expected EncryptedData")

        if (
            not isinstance(data.nonce, bytes)
            or len(data.nonce) != 12
            or not isinstance(data.ciphertext, bytes)
            or len(data.ciphertext) < 16
        ):
            raise ValueError("Invalid encrypted data")

    with connect_db(db_path) as conn:
        with conn:
            conn.execute("""
                INSERT INTO secret_versions (
                    name, version,
                    secret_nonce, secret_ciphertext,
                    dek_nonce, dek_ciphertext
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                record.name,
                record.version,
                record.encrypted_secret.nonce,
                record.encrypted_secret.ciphertext,
                record.encrypted_dek.nonce,
                record.encrypted_dek.ciphertext
            ))


def get_secret(
    db_path: str | Path,
    name: str,
    version: int | None = None
) -> SecretRecord | None:

    validate_identity(name, 1 if version is None else version)

    query = """
        SELECT
            name, version,
            secret_nonce, secret_ciphertext,
            dek_nonce, dek_ciphertext
        FROM secret_versions
        WHERE name = ?
    """

    params = (name,)

    if version is not None:
        query += " AND version = ?"
        params = (name, version)

    query += " ORDER BY version DESC LIMIT 1"

    with connect_db(db_path) as conn:
        row = conn.execute(query, params).fetchone()

    if row is None:
        return None

    return SecretRecord(
        name=row[0],
        version=row[1],
        encrypted_secret=EncryptedData(row[2], row[3]),
        encrypted_dek=EncryptedData(row[4], row[5])
    )


def save_vault_metadata(
    db_path: str | Path,
    metadata: VaultMetadata
) -> None:

    if not isinstance(metadata, VaultMetadata):
        raise TypeError("Expected VaultMetadata")

    if not isinstance(metadata.salt, bytes) or len(metadata.salt) < 16:
        raise ValueError("Invalid salt")

    if (
        isinstance(metadata.iterations, bool)
        or not isinstance(metadata.iterations, int)
        or not MIN_ITERATIONS <= metadata.iterations <= MAX_ITERATIONS
    ):
        raise ValueError("Invalid PBKDF2 iterations")

    verifier = metadata.verifier

    if not isinstance(verifier, EncryptedData):
        raise TypeError("Invalid verifier")

    if (
        not isinstance(verifier.nonce, bytes)
        or len(verifier.nonce) != 12
        or not isinstance(verifier.ciphertext, bytes)
        or len(verifier.ciphertext) < 16
    ):
        raise ValueError("Invalid verifier data")

    with connect_db(db_path) as conn:
        with conn:
            conn.execute("""
                INSERT INTO system_metadata (
                    id, salt, kdf_iterations,
                    verifier_nonce, verifier_ciphertext
                )
                VALUES (1, ?, ?, ?, ?)
            """, (
                metadata.salt,
                metadata.iterations,
                verifier.nonce,
                verifier.ciphertext
            ))


def get_vault_metadata(
    db_path: str | Path
) -> VaultMetadata | None:

    with connect_db(db_path) as conn:
        row = conn.execute("""
            SELECT
                salt,
                kdf_iterations,
                verifier_nonce,
                verifier_ciphertext
            FROM system_metadata
            WHERE id = 1
        """).fetchone()

    if row is None:
        return None

    metadata = VaultMetadata(
        salt=row[0],
        iterations=row[1],
        verifier=EncryptedData(row[2], row[3])
    )

    if not isinstance(metadata.salt, bytes) or len(metadata.salt) < 16:
        raise ValueError("Invalid stored salt")

    if (
        isinstance(metadata.iterations, bool)
        or not isinstance(metadata.iterations, int)
        or not MIN_ITERATIONS <= metadata.iterations <= MAX_ITERATIONS
    ):
        raise ValueError("Invalid stored PBKDF2 iterations")

    if (
        not isinstance(metadata.verifier.nonce, bytes)
        or len(metadata.verifier.nonce) != 12
        or not isinstance(metadata.verifier.ciphertext, bytes)
        or len(metadata.verifier.ciphertext) < 16
    ):
        raise ValueError("Invalid stored verifier")

    return metadata
