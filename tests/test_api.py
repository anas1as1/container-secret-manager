
import pytest

from fastapi.testclient import TestClient

from app.main import create_app
from app.state import VaultState


PASSWORD = "MyStrongMasterPassword123!"


@pytest.fixture
def api(tmp_path):
    vault = VaultState(tmp_path / "secrets.db")
    app = create_app(vault)

    with TestClient(app) as client:
        yield client, vault


def test_health_live(api):
    client, vault = api

    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {
        "status": "alive"
    }


def test_health_ready_uninitialized(api):
    client, vault = api

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["vault_state"] == "UNINITIALIZED"


def test_health_ready_sealed(api):
    client, vault = api

    vault.initialize(PASSWORD)

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["vault_state"] == "SEALED"


def test_health_ready_unsealed(api):
    client, vault = api

    vault.initialize(PASSWORD)
    vault.unseal(PASSWORD)

    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json()["vault_state"] == "UNSEALED"


def test_shutdown_seals_vault(tmp_path):
    vault = VaultState(tmp_path / "secrets.db")

    vault.initialize(PASSWORD)
    vault.unseal(PASSWORD)

    app = create_app(vault)

    with TestClient(app):
        assert vault.is_unsealed()

    assert not vault.is_unsealed()


def test_restart_starts_sealed(tmp_path):
    db_path = tmp_path / "secrets.db"

    first_vault = VaultState(db_path)
    first_vault.initialize(PASSWORD)
    first_vault.unseal(PASSWORD)
    first_vault.seal()

    restarted_vault = VaultState(db_path)
    app = create_app(restarted_vault)

    with TestClient(app) as client:
        response = client.get("/health/ready")

        assert response.status_code == 503
        assert response.json()["vault_state"] == "SEALED"
