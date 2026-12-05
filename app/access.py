"""Internal access control; caller identity must be authenticated by a trusted layer."""

import re
import sqlite3
from contextlib import closing

from app.database import validate_identity
from app.secrets import SecretNotFoundError, SecretService
from app.state import SealedError, VaultState


SERVICE_ID_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,63}")
REQUEST_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


class AccessDeniedError(Exception):
    pass


def _validate_service_id(service_id: str) -> None:
    if not isinstance(service_id, str) or not SERVICE_ID_PATTERN.fullmatch(service_id):
        raise ValueError("Invalid service ID")


def _validate_request_id(request_id: str) -> None:
    if not isinstance(request_id, str) or not REQUEST_ID_PATTERN.fullmatch(request_id):
        raise ValueError("Invalid request ID")


class AccessService:
    def __init__(self, vault: VaultState):
        self.vault = vault
        self.secrets = SecretService(vault)

    def register_service(self, service_id: str) -> None:
        with self.vault.secret_operation():
            _validate_service_id(service_id)
            with closing(sqlite3.connect(self.vault.db_path)) as conn:
                with conn:
                    conn.execute("INSERT INTO services (service_id) VALUES (?)", (service_id,))

    def grant_read(self, service_id: str, secret_name: str) -> None:
        with self.vault.secret_operation():
            _validate_service_id(service_id)
            validate_identity(secret_name, 1)
            with closing(sqlite3.connect(self.vault.db_path)) as conn:
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    service = conn.execute(
                        "SELECT 1 FROM services WHERE service_id = ?", (service_id,)
                    ).fetchone()
                    secret = conn.execute(
                        "SELECT 1 FROM secret_versions WHERE name = ? LIMIT 1", (secret_name,)
                    ).fetchone()
                    if service is None or secret is None:
                        raise ValueError("Service or secret not found")
                    conn.execute(
                        "INSERT INTO access_policies (service_id, secret_name, action) "
                        "VALUES (?, ?, 'read')", (service_id, secret_name)
                    )

    def _audit(self, service_id: str, name: str, request_id: str,
               result: str, reason: str) -> None:
        with closing(sqlite3.connect(self.vault.db_path)) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO audit_log "
                    "(service_id, secret_name, action, result, reason, request_id) "
                    "VALUES (?, ?, 'read', ?, ?, ?)",
                    (service_id, name, result, reason, request_id),
                )

    def read(self, service_id: str, name: str, request_id: str) -> str:
        """Read for an already authenticated identity and record the outcome.

        Identity and request ID must come from a trusted integration, not a client
        supplied identity header. Audit failures prevent returning the secret.
        """
        _validate_service_id(service_id)
        validate_identity(name, 1)
        _validate_request_id(request_id)
        try:
            with self.vault.secret_operation():
                with closing(sqlite3.connect(self.vault.db_path)) as conn:
                    registered = conn.execute(
                        "SELECT 1 FROM services WHERE service_id = ?", (service_id,)
                    ).fetchone()
                    allowed = conn.execute(
                        "SELECT 1 FROM access_policies WHERE service_id = ? "
                        "AND secret_name = ? AND action = 'read'", (service_id, name)
                    ).fetchone()
                if registered is None or allowed is None:
                    reason = "unknown_service" if registered is None else "no_policy"
                    self._audit(service_id, name, request_id, "denied", reason)
                    raise AccessDeniedError("Access denied")
                try:
                    value = self.secrets.get(name)
                except SecretNotFoundError:
                    self._audit(service_id, name, request_id, "error", "not_found")
                    raise
                except Exception:
                    self._audit(service_id, name, request_id, "error", "read_failed")
                    raise
                self._audit(service_id, name, request_id, "allowed", "ok")
                return value
        except SealedError:
            self._audit(service_id, name, request_id, "denied", "sealed")
            raise
