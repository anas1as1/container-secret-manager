
import pytest

from app.state import (
    VaultState,
    AlreadyInitializedError,
    AlreadyUnsealedError,
    AuthenticationError,
    NotInitializedError,
    SealedError,
)


PASSWORD = "MyStrongMasterPassword123!"


@pytest.fixture
def vault(tmp_path):
    return VaultState(tmp_path / "secrets.db")


def test_initial_state(vault):
    assert vault.status == "UNINITIALIZED"
    assert not vault.is_unsealed()


def test_initialize_starts_sealed(vault):
    vault.initialize(PASSWORD)

    assert vault.status == "SEALED"
    assert not vault.is_unsealed()


def test_correct_password_unseals(vault):
    vault.initialize(PASSWORD)
    vault.unseal(PASSWORD)

    assert vault.status == "UNSEALED"
    assert vault.is_unsealed()
    assert len(vault.require_kek()) == 32


def test_wrong_password_rejected(vault):
    vault.initialize(PASSWORD)

    with pytest.raises(AuthenticationError):
        vault.unseal("WrongMasterPassword456!")

    assert vault.status == "SEALED"


def test_seal_closes_vault(vault):
    vault.initialize(PASSWORD)
    vault.unseal(PASSWORD)

    vault.seal()

    assert vault.status == "SEALED"
    assert not vault.is_unsealed()

    with pytest.raises(SealedError):
        vault.require_kek()


def test_restart_starts_sealed(tmp_path):
    db_path = tmp_path / "secrets.db"

    first_process = VaultState(db_path)
    first_process.initialize(PASSWORD)
    first_process.unseal(PASSWORD)

    assert first_process.is_unsealed()

    # Создаём новое состояние, имитируя перезапуск процесса.
    restarted_process = VaultState(db_path)

    assert restarted_process.status == "SEALED"
    assert not restarted_process.is_unsealed()


def test_cannot_initialize_twice(vault):
    vault.initialize(PASSWORD)

    with pytest.raises(AlreadyInitializedError):
        vault.initialize(PASSWORD)


def test_cannot_unseal_before_initialization(vault):
    with pytest.raises(NotInitializedError):
        vault.unseal(PASSWORD)


def test_short_master_password_rejected(vault):
    with pytest.raises(ValueError):
        vault.initialize("short")


def test_unseal_twice_rejected(vault):
    vault.initialize(PASSWORD)
    vault.unseal(PASSWORD)

    with pytest.raises(AlreadyUnsealedError):
        vault.unseal(PASSWORD)


def test_seal_is_idempotent(vault):
    vault.initialize(PASSWORD)

    vault.seal()
    vault.seal()

    assert vault.status == "SEALED"


def test_master_password_not_stored(tmp_path):
    db_path = tmp_path / "secrets.db"

    vault = VaultState(db_path)
    vault.initialize(PASSWORD)

    database_content = db_path.read_bytes()

    assert PASSWORD.encode() not in database_content
