import sqlite3
from contextlib import closing

import pytest

from app.access import AccessDeniedError, AccessService
from app.crypto import DecryptionError
from app.secrets import SecretService
from app.state import SealedError, VaultState


@pytest.fixture
def setup_access(tmp_path):
    vault = VaultState(tmp_path / "secrets.db")
    vault.initialize("MasterPasswordForTesting123!")
    vault.unseal("MasterPasswordForTesting123!")
    secrets = SecretService(vault)
    secrets.create("DB_PASSWORD", "DistinctSecretValue123!")
    access = AccessService(vault)
    access.register_service("shop-client")
    access.register_service("other-client")
    access.grant_read("shop-client", "DB_PASSWORD")
    return vault, secrets, access


def audit_rows(vault):
    with closing(sqlite3.connect(vault.db_path)) as conn:
        return conn.execute(
            "SELECT occurred_at, service_id, secret_name, action, result, reason, request_id "
            "FROM audit_log ORDER BY id"
        ).fetchall()


def test_allow_deny_and_audit_without_secret_values(setup_access):
    vault, secrets, access = setup_access
    secrets.create("OTHER_SECRET", "another-value")
    assert access.read("shop-client", "DB_PASSWORD", "request-1") == "DistinctSecretValue123!"
    for service_id, name, request_id in [
        ("other-client", "DB_PASSWORD", "request-2"),
        ("unknown-client", "DB_PASSWORD", "request-3"),
        ("shop-client", "OTHER_SECRET", "request-4"),
    ]:
        with pytest.raises(AccessDeniedError):
            access.read(service_id, name, request_id)

    rows = audit_rows(vault)
    assert all(row[0].endswith("Z") for row in rows)
    assert [row[1:] for row in rows] == [
        ("shop-client", "DB_PASSWORD", "read", "allowed", "ok", "request-1"),
        ("other-client", "DB_PASSWORD", "read", "denied", "no_policy", "request-2"),
        ("unknown-client", "DB_PASSWORD", "read", "denied", "unknown_service", "request-3"),
        ("shop-client", "OTHER_SECRET", "read", "denied", "no_policy", "request-4"),
    ]
    assert "DistinctSecretValue123!" not in repr(rows)
    assert "MasterPasswordForTesting123!" not in repr(rows)


def test_sealed_attempt_is_audited_and_blocked(setup_access):
    vault, _, access = setup_access
    vault.seal()
    with pytest.raises(SealedError):
        access.read("shop-client", "DB_PASSWORD", "sealed-1")
    assert audit_rows(vault)[0][4:6] == ("denied", "sealed")


def test_deleted_secret_does_not_keep_permissions(setup_access):
    _, secrets, access = setup_access
    secrets.delete("DB_PASSWORD")
    secrets.create("DB_PASSWORD", "new-value")
    with pytest.raises(AccessDeniedError):
        access.read("shop-client", "DB_PASSWORD", "request-5")


def test_grant_requires_existing_service_and_secret(setup_access):
    _, _, access = setup_access
    for service_id, name in [("unknown-client", "DB_PASSWORD"), ("shop-client", "MISSING")]:
        with pytest.raises(ValueError, match="Service or secret not found"):
            access.grant_read(service_id, name)


def test_failed_decryption_is_audited_without_exception_text(setup_access):
    vault, _, access = setup_access
    with closing(sqlite3.connect(vault.db_path)) as conn:
        with conn:
            conn.execute("UPDATE secret_versions SET secret_ciphertext = ? WHERE name = ?",
                         (b"x" * 32, "DB_PASSWORD"))
    with pytest.raises(DecryptionError):
        access.read("shop-client", "DB_PASSWORD", "request-bad-data")
    assert audit_rows(vault)[0][4:6] == ("error", "read_failed")


def test_audit_failure_prevents_secret_delivery(setup_access, monkeypatch):
    _, _, access = setup_access
    def fail_audit(*args):
        raise sqlite3.OperationalError("audit unavailable")
    monkeypatch.setattr(access, "_audit", fail_audit)
    with pytest.raises(sqlite3.OperationalError):
        access.read("shop-client", "DB_PASSWORD", "request-6")


@pytest.mark.parametrize("service_id,request_id", [
    ("", "request-1"), ("shop client", "request-1"),
    ("shop-client", ""), ("shop-client", "request\nforged"),
])
def test_invalid_identifiers_rejected(setup_access, service_id, request_id):
    _, _, access = setup_access
    with pytest.raises(ValueError):
        access.read(service_id, "DB_PASSWORD", request_id)
