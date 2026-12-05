import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest
from fastapi.testclient import TestClient

from app.access import AccessService
from app.main import create_app
from app.secrets import SecretService
from app.state import VaultState


GATEWAY = "172.30.251.2"
PATH = "/v1/secrets/DB_PASSWORD"
SHOP = {"X-CSM-Service-ID": "shop-client"}
OTHER = {"X-CSM-Service-ID": "other-client"}
SECRET = "known-sample-for-api-tests"


@pytest.fixture
def vault(tmp_path):
    vault = VaultState(tmp_path / "test.db")
    password = "unit-tests-only-master-password"
    vault.initialize(password)
    vault.unseal(password)
    secrets = SecretService(vault)
    secrets.create("DB_PASSWORD", "value-of-version-1")
    secrets.update("DB_PASSWORD", SECRET)
    access = AccessService(vault)
    access.register_service("shop-client")
    access.register_service("other-client")
    access.grant_read("shop-client", "DB_PASSWORD")
    return vault


@pytest.fixture
def client(vault):
    with TestClient(create_app(vault, trusted_gateway_ip=GATEWAY), client=(GATEWAY, 50000)) as client:
        yield client


def audit_rows(vault):
    with closing(sqlite3.connect(vault.db_path)) as db:
        return db.execute(
            "SELECT service_id, secret_name, action, result, reason, request_id, occurred_at "
            "FROM audit_log ORDER BY id"
        ).fetchall()


def test_authorized_read_returns_matching_value_version_and_audit(client, vault):
    response = client.get(PATH, headers=SHOP)

    assert response.status_code == 200
    assert response.json() == {"name": "DB_PASSWORD", "value": SECRET, "version": 2}
    assert response.headers["Cache-Control"] == "no-store"
    [row] = audit_rows(vault)
    assert row[:5] == ("shop-client", "DB_PASSWORD", "read", "allowed", "ok")
    assert re.fullmatch(r"[a-f0-9]{32}", row[5])
    assert row[6].endswith("Z")
    assert SECRET not in repr(row)


def test_denial_does_not_disclose_existence_and_is_audited(client, vault):
    for path in (PATH, "/v1/secrets/MISSING"):
        response = client.get(path, headers=OTHER)
        assert response.status_code == 403
        assert response.json() == {"detail": "Access denied"}

    rows = audit_rows(vault)
    assert [row[:5] for row in rows] == [
        ("other-client", "DB_PASSWORD", "read", "denied", "no_policy"),
        ("other-client", "MISSING", "read", "denied", "no_policy"),
    ]
    assert rows[0][5] != rows[1][5]
    assert SECRET not in repr(rows)


def test_unregistered_service_is_denied(client, vault):
    response = client.get(PATH, headers={"X-CSM-Service-ID": "unknown-client"})
    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}
    assert audit_rows(vault)[0][:5] == ("unknown-client", "DB_PASSWORD", "read", "denied", "unknown_service")


@pytest.mark.parametrize("headers", [
    {},
    {"X-CSM-Service-ID": ""},
    {"X-CSM-Service-ID": "shop-client,other-client"},
    {"X-CSM-Service-ID": "Shop-Client"},
    [("X-CSM-Service-ID", "shop-client"), ("X-CSM-Service-ID", "shop-client")],
])
def test_invalid_or_ambiguous_identity_is_denied(client, vault, headers):
    response = client.get(PATH, headers=headers)
    assert response.status_code == 403
    assert response.json() == {"detail": "Access denied"}
    assert audit_rows(vault) == []


def test_sealed_vault_denies_read_and_records_reason(client, vault):
    vault.seal()
    response = client.get(PATH, headers=SHOP)
    assert response.status_code == 503
    assert response.json() == {"detail": "Vault is closed"}
    assert audit_rows(vault)[0][:5] == ("shop-client", "DB_PASSWORD", "read", "denied", "sealed")


def test_uninitialized_vault_denies_read(tmp_path):
    vault = VaultState(tmp_path / "uninitialized.db")
    with TestClient(create_app(vault, trusted_gateway_ip=GATEWAY), client=(GATEWAY, 50000)) as client:
        response = client.get(PATH, headers=SHOP)
        assert response.status_code == 503
        assert response.json() == {"detail": "Vault is closed"}
        assert vault.status == "UNINITIALIZED"


def test_corrupt_ciphertext_is_not_returned(client, vault):
    with closing(sqlite3.connect(vault.db_path)) as db, db:
        db.execute("UPDATE secret_versions SET secret_ciphertext = ? WHERE version = 2", (b"x" * 32,))
    response = client.get(PATH, headers=SHOP)
    assert response.status_code == 500
    assert response.json() == {"detail": "Secret unavailable"}
    assert audit_rows(vault)[0][3:5] == ("error", "read_failed")


def test_audit_failure_prevents_returning_decrypted_value(client, vault):
    with closing(sqlite3.connect(vault.db_path)) as db, db:
        db.execute("""
            CREATE TRIGGER reject_read_audit BEFORE INSERT ON audit_log
            WHEN NEW.result = 'allowed'
            BEGIN SELECT RAISE(FAIL, 'internal SQLite error'); END
        """)
    response = client.get(PATH, headers=SHOP)
    assert response.status_code == 500
    assert response.json() == {"detail": "Secret unavailable"}
    assert audit_rows(vault) == []


def test_read_audit_finishes_before_seal(client, vault, monkeypatch):
    entered, release, sealed = Event(), Event(), Event()
    original_audit = AccessService._audit

    def paused_audit(self, *args):
        entered.set()
        assert release.wait(5)
        original_audit(self, *args)

    def seal():
        vault.seal()
        sealed.set()

    monkeypatch.setattr(AccessService, "_audit", paused_audit)
    with ThreadPoolExecutor(max_workers=2) as pool:
        request = pool.submit(client.get, PATH, headers=SHOP)
        try:
            assert entered.wait(5)
            sealing = pool.submit(seal)
            assert not sealed.wait(0.1)
        finally:
            release.set()
        assert request.result(timeout=5).json()["value"] == SECRET
        sealing.result(timeout=5)

    assert client.get(PATH, headers=SHOP).status_code == 503
    assert [row[3] for row in audit_rows(vault)] == ["allowed", "denied"]


def test_invalid_secret_name_and_method_do_not_read(client, vault):
    invalid_name = client.get("/v1/secrets/1invalid", headers=SHOP)
    assert invalid_name.status_code == 400
    assert invalid_name.json() == {"detail": "Invalid secret name"}
    response = client.post(PATH, headers=SHOP, json={"service_id": "shop-client"})
    assert response.status_code == 405
    assert audit_rows(vault) == []


def test_default_launch_disables_route_even_with_forged_header(vault):
    with TestClient(create_app(vault), client=(GATEWAY, 50000)) as client:
        assert client.get(PATH, headers=SHOP).status_code == 404
        assert audit_rows(vault) == []


def test_untrusted_peer_and_forwarded_address_are_rejected(vault):
    with TestClient(create_app(vault, trusted_gateway_ip=GATEWAY), client=("127.0.0.1", 50000)) as client:
        response = client.get(PATH, headers={**SHOP, "X-Forwarded-For": GATEWAY})
        assert response.status_code == 403
        assert response.json() == {"detail": "Access denied"}
        assert audit_rows(vault) == []


def test_forwarded_address_cannot_be_used_as_transport_identity(client, vault):
    response = client.get(PATH, headers={**SHOP, "X-Forwarded-For": GATEWAY})
    assert response.status_code == 403
    assert audit_rows(vault) == []


def test_loopback_cannot_be_configured_as_trusted_gateway():
    with pytest.raises(ValueError):
        create_app(trusted_gateway_ip="127.0.0.1")
