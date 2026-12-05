
import sqlite3

import pytest

from app.crypto import (
    generate_salt,
    generate_dek,
    derive_kek,
    encrypt_secret,
    decrypt_secret,
    encrypt_dek,
    decrypt_dek,
)

from app.database import (
    SecretRecord,
    init_db,
    save_secret,
    get_secret,
)


def make_record(kek, name="DB_PASSWORD", version=1):
    dek = generate_dek()

    return SecretRecord(
        name=name,
        version=version,
        encrypted_secret=encrypt_secret(
            "TestPassword123!",
            dek,
            name,
            version
        ),
        encrypted_dek=encrypt_dek(
            dek,
            kek,
            name,
            version
        )
    )


def test_save_and_restore(tmp_path):
    db_path = tmp_path / "secrets.db"
    init_db(db_path)

    salt = generate_salt()
    kek = derive_kek("MasterPassword123!", salt)

    record = make_record(kek)
    save_secret(db_path, record)

    restored = get_secret(db_path, "DB_PASSWORD")

    assert restored is not None
    assert restored.name == "DB_PASSWORD"
    assert restored.version == 1

    dek = decrypt_dek(
        restored.encrypted_dek,
        kek,
        restored.name,
        restored.version
    )

    plaintext = decrypt_secret(
        restored.encrypted_secret,
        dek,
        restored.name,
        restored.version
    )

    assert plaintext == "TestPassword123!"

    assert b"TestPassword123!" not in db_path.read_bytes()


def test_missing_secret(tmp_path):
    db_path = tmp_path / "secrets.db"
    init_db(db_path)

    assert get_secret(db_path, "UNKNOWN_SECRET") is None


def test_duplicate_version_rejected(tmp_path):
    db_path = tmp_path / "secrets.db"
    init_db(db_path)

    kek = derive_kek("MasterPassword123!", generate_salt())
    record = make_record(kek)

    save_secret(db_path, record)

    with pytest.raises(sqlite3.IntegrityError):
        save_secret(db_path, record)


def test_multiple_versions(tmp_path):
    db_path = tmp_path / "secrets.db"
    init_db(db_path)

    kek = derive_kek("MasterPassword123!", generate_salt())

    save_secret(db_path, make_record(kek, version=1))
    save_secret(db_path, make_record(kek, version=2))

    latest = get_secret(db_path, "DB_PASSWORD")
    first = get_secret(db_path, "DB_PASSWORD", version=1)

    assert latest.version == 2
    assert first.version == 1


def test_invalid_name_rejected(tmp_path):
    db_path = tmp_path / "secrets.db"
    init_db(db_path)

    kek = derive_kek("MasterPassword123!", generate_salt())
    record = make_record(kek, name="DB_PASSWORD")

    invalid = SecretRecord(
        name="DB PASSWORD",
        version=1,
        encrypted_secret=record.encrypted_secret,
        encrypted_dek=record.encrypted_dek
    )

    with pytest.raises(ValueError):
        save_secret(db_path, invalid)
