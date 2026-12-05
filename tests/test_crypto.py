
import pytest

from app.crypto import (
    EncryptedData,
    DecryptionError,
    generate_salt,
    generate_dek,
    derive_kek,
    encrypt_secret,
    decrypt_secret,
    encrypt_dek,
    decrypt_dek,
)


@pytest.fixture
def keys():
    salt = generate_salt()
    kek = derive_kek("MasterPassword123!", salt)
    dek = generate_dek()

    return salt, kek, dek


def test_salt_generation():
    salt = generate_salt()

    assert len(salt) == 16
    assert salt != generate_salt()


def test_dek_generation():
    dek = generate_dek()

    assert len(dek) == 32
    assert dek != generate_dek()


def test_kek_derivation(keys):
    salt, kek, dek = keys

    same_kek = derive_kek("MasterPassword123!", salt)

    assert kek == same_kek
    assert kek != derive_kek("WrongPassword123!", salt)


def test_secret_encryption(keys):
    salt, kek, dek = keys

    encrypted = encrypt_secret(
        "PostgreSQLPassword123",
        dek,
        "DB_PASSWORD",
        1
    )

    decrypted = decrypt_secret(
        encrypted,
        dek,
        "DB_PASSWORD",
        1
    )

    assert decrypted == "PostgreSQLPassword123"


def test_dek_encryption(keys):
    salt, kek, dek = keys

    encrypted = encrypt_dek(
        dek,
        kek,
        "DB_PASSWORD",
        1
    )

    decrypted = decrypt_dek(
        encrypted,
        kek,
        "DB_PASSWORD",
        1
    )

    assert decrypted == dek


def test_wrong_dek_rejected(keys):
    salt, kek, dek = keys

    encrypted = encrypt_secret(
        "Password123",
        dek,
        "DB_PASSWORD",
        1
    )

    with pytest.raises(DecryptionError):
        decrypt_secret(
            encrypted,
            generate_dek(),
            "DB_PASSWORD",
            1
        )


def test_wrong_kek_rejected(keys):
    salt, kek, dek = keys

    encrypted = encrypt_dek(
        dek,
        kek,
        "DB_PASSWORD",
        1
    )

    with pytest.raises(DecryptionError):
        decrypt_dek(
            encrypted,
            generate_dek(),
            "DB_PASSWORD",
            1
        )


@pytest.mark.parametrize("field", ["ciphertext", "nonce"])
def test_modified_envelope_rejected(keys, field):
    salt, kek, dek = keys

    encrypted = encrypt_secret(
        "Password123",
        dek,
        "DB_PASSWORD",
        1
    )

    modified = bytearray(getattr(encrypted, field))
    modified[0] ^= 1

    tampered = EncryptedData(
        nonce=bytes(modified) if field == "nonce" else encrypted.nonce,
        ciphertext=bytes(modified) if field == "ciphertext" else encrypted.ciphertext,
    )

    with pytest.raises(DecryptionError):
        decrypt_secret(
            tampered,
            dek,
            "DB_PASSWORD",
            1
        )


def test_modified_tag_rejected(keys):
    salt, kek, dek = keys

    encrypted = encrypt_secret(
        "Password123",
        dek,
        "DB_PASSWORD",
        1
    )

    modified = bytearray(encrypted.ciphertext)
    modified[-1] ^= 1

    tampered = EncryptedData(
        nonce=encrypted.nonce,
        ciphertext=bytes(modified)
    )

    with pytest.raises(DecryptionError):
        decrypt_secret(
            tampered,
            dek,
            "DB_PASSWORD",
            1
        )


def test_wrong_secret_context_rejected(keys):
    salt, kek, dek = keys

    encrypted = encrypt_secret(
        "Password123",
        dek,
        "DB_PASSWORD",
        1
    )

    with pytest.raises(DecryptionError):
        decrypt_secret(
            encrypted,
            dek,
            "EMAIL_PASSWORD",
            1
        )

    with pytest.raises(DecryptionError):
        decrypt_secret(
            encrypted,
            dek,
            "DB_PASSWORD",
            2
        )


def test_nonce_is_different_for_each_encryption(keys):
    salt, kek, dek = keys

    first = encrypt_secret(
        "Password123",
        dek,
        "DB_PASSWORD",
        1
    )

    second = encrypt_secret(
        "Password123",
        dek,
        "DB_PASSWORD",
        1
    )

    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext


def test_empty_secret_rejected(keys):
    salt, kek, dek = keys

    with pytest.raises(ValueError):
        encrypt_secret(
            "",
            dek,
            "DB_PASSWORD",
            1
        )


def test_short_salt_rejected():
    with pytest.raises(ValueError):
        derive_kek(
            "MasterPassword123!",
            b"short"
        )


def test_low_iterations_rejected():
    with pytest.raises(ValueError):
        derive_kek(
            "MasterPassword123!",
            generate_salt(),
            iterations=1000
        )
