from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

import app.secrets as secrets_module
from app.crypto import DecryptionError, decrypt_dek
from app.database import get_secret
from app.secrets import SecretAlreadyExistsError, SecretNotFoundError, SecretService
from app.state import SealedError, VaultState


@pytest.fixture
def service(tmp_path):
    vault = VaultState(tmp_path / "secrets.db")
    vault.initialize("StrongMasterPassword123!")
    vault.unseal("StrongMasterPassword123!")
    return SecretService(vault)


def test_round_trip_and_metadata_do_not_expose_value(service):
    metadata = service.create("DB_PASSWORD", "test-secret-value")
    assert service.get("DB_PASSWORD") == "test-secret-value"
    assert metadata.version == 1
    assert service.list_metadata() == [metadata]
    assert set(asdict(metadata)) == {"name", "version", "created_at"}
    assert b"test-secret-value" not in service.vault.db_path.read_bytes()


def test_update_creates_new_version_and_dek(service):
    first = service.create("DB_PASSWORD", "first")
    second = service.update("DB_PASSWORD", "second")
    assert (first.version, second.version) == (1, 2)
    assert service.get("DB_PASSWORD") == "second"
    assert service.get("DB_PASSWORD", 1) == "first"
    assert service.list_metadata() == [second]
    records = [get_secret(service.vault.db_path, "DB_PASSWORD", v) for v in (1, 2)]
    keys = [decrypt_dek(r.encrypted_dek, service.vault.require_kek(), r.name, r.version)
            for r in records]
    assert keys[0] != keys[1]
    with pytest.raises(DecryptionError):
        decrypt_dek(records[0].encrypted_dek, service.vault.require_kek(), "DB_PASSWORD", 2)


def test_delete_removes_all_versions(service):
    service.create("DB_PASSWORD", "first")
    service.update("DB_PASSWORD", "second")
    service.delete("DB_PASSWORD")
    assert service.list_metadata() == []
    for version in (None, 1, 2):
        with pytest.raises(SecretNotFoundError):
            service.get("DB_PASSWORD", version)
    with pytest.raises(SecretNotFoundError):
        service.delete("DB_PASSWORD")


def test_equal_values_have_distinct_envelopes(service):
    name = "DB_PASSWORD"
    value = "same-test-value"
    service.create(name, value)
    service.update(name, value)
    first, second = [get_secret(service.vault.db_path, name, version) for version in (1, 2)]
    kek = service.vault.require_kek()
    assert decrypt_dek(first.encrypted_dek, kek, name, 1) != decrypt_dek(second.encrypted_dek, kek, name, 2)
    assert first.encrypted_secret.nonce != second.encrypted_secret.nonce
    assert first.encrypted_dek.nonce != second.encrypted_dek.nonce
    assert first.encrypted_secret.ciphertext != second.encrypted_secret.ciphertext
    assert service.get(name, 1) == service.get(name, 2) == value


def test_conflicts_missing_and_validation(service):
    service.create("DB_PASSWORD", "value")
    with pytest.raises(SecretAlreadyExistsError):
        service.create("DB_PASSWORD", "other")
    with pytest.raises(SecretNotFoundError):
        service.update("MISSING", "value")
    with pytest.raises(ValueError):
        service.create("invalid name", "value")
    with pytest.raises(ValueError):
        service.update("DB_PASSWORD", "")
    assert service.get("DB_PASSWORD") == "value"


@pytest.mark.parametrize("operation", [
    lambda s: s.create("NEW", "value"),
    lambda s: s.get("DB_PASSWORD"),
    lambda s: s.list_metadata(),
    lambda s: s.update("DB_PASSWORD", "value"),
    lambda s: s.delete("DB_PASSWORD"),
])
def test_operations_blocked_when_sealed(service, operation):
    service.create("DB_PASSWORD", "value")
    service.vault.seal()
    with pytest.raises(SealedError):
        operation(service)


def test_seal_waits_for_inflight_operation_and_blocks_new_ones(service, monkeypatch):
    entered = Event()
    release = Event()
    seal_started = Event()
    original_encrypt = secrets_module.encrypt_secret

    def delayed_encrypt(*args, **kwargs):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("Test did not release the operation")
        return original_encrypt(*args, **kwargs)

    def seal():
        seal_started.set()
        service.vault.seal()

    monkeypatch.setattr(secrets_module, "encrypt_secret", delayed_encrypt)
    with ThreadPoolExecutor(max_workers=2) as pool:
        operation = pool.submit(service.create, "DB_PASSWORD", "value")
        try:
            assert entered.wait(5)
            sealing = pool.submit(seal)
            assert seal_started.wait(5)
            assert not sealing.done()
        finally:
            release.set()
        assert operation.result(timeout=5).version == 1
        sealing.result(timeout=5)

    assert service.vault.status == "SEALED"
    with pytest.raises(SealedError):
        service.get("DB_PASSWORD")


@pytest.mark.parametrize("name", ["", "invalid name", "1START", "A" * 65, None, 42])
@pytest.mark.parametrize("operation", [
    lambda s, name: s.create(name, "value"),
    lambda s, name: s.get(name),
    lambda s, name: s.update(name, "value"),
    lambda s, name: s.delete(name),
])
def test_invalid_names_are_rejected_consistently(service, name, operation):
    with pytest.raises(ValueError, match="Invalid secret name"):
        operation(service, name)


def test_valid_name_is_accepted_by_all_named_operations(service):
    name = "A" + "b_9-" * 15 + "xyz"
    assert len(name) == 64
    assert service.create(name, "first").version == 1
    assert service.get(name) == "first"
    assert service.update(name, "second").version == 2
    service.delete(name)
    with pytest.raises(SecretNotFoundError):
        service.get(name)
