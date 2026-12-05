
from dataclasses import dataclass
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


AES_KEY_SIZE = 32
NONCE_SIZE = 12
SALT_SIZE = 16
TAG_SIZE = 16

DEFAULT_ITERATIONS = 600_000


class DecryptionError(Exception):
    """Ошибка проверки подлинности или расшифрования данных."""


@dataclass(frozen=True)
class EncryptedData:
    nonce: bytes
    ciphertext: bytes


def generate_salt() -> bytes:
    return token_bytes(SALT_SIZE)


def generate_dek() -> bytes:
    return token_bytes(AES_KEY_SIZE)


def derive_kek(
    master_password: str,
    salt: bytes,
    iterations: int = DEFAULT_ITERATIONS
) -> bytes:

    if not isinstance(master_password, str):
        raise TypeError("Master password must be a string")

    if not master_password:
        raise ValueError("Master password cannot be empty")

    if not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")

    if len(salt) < SALT_SIZE:
        raise ValueError("Salt must contain at least 16 bytes")

    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise TypeError("Iterations must be an integer")

    if iterations < DEFAULT_ITERATIONS:
        raise ValueError("Too few PBKDF2 iterations")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )

    return kdf.derive(master_password.encode("utf-8"))


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")

    if len(key) != AES_KEY_SIZE:
        raise ValueError("Key must contain exactly 32 bytes")


def _build_aad(
    purpose: bytes,
    secret_name: str,
    version: int
) -> bytes:

    if not isinstance(secret_name, str):
        raise TypeError("Secret name must be a string")

    if not secret_name.strip():
        raise ValueError("Secret name cannot be empty")

    if isinstance(version, bool) or not isinstance(version, int):
        raise TypeError("Version must be an integer")

    if not 1 <= version <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("Invalid secret version")

    name = secret_name.encode("utf-8")

    return (
        b"container-secret-manager\x00"
        + purpose
        + b"\x00"
        + len(name).to_bytes(4, "big")
        + name
        + version.to_bytes(8, "big")
    )


def _encrypt(
    plaintext: bytes,
    key: bytes,
    aad: bytes
) -> EncryptedData:

    nonce = token_bytes(NONCE_SIZE)

    ciphertext = AESGCM(key).encrypt(
        nonce,
        plaintext,
        aad
    )

    return EncryptedData(
        nonce=nonce,
        ciphertext=ciphertext
    )


def _decrypt(
    encrypted: EncryptedData,
    key: bytes,
    aad: bytes
) -> bytes:

    if not isinstance(encrypted, EncryptedData):
        raise TypeError("Expected EncryptedData")

    if not isinstance(encrypted.nonce, bytes):
        raise TypeError("Nonce must be bytes")

    if len(encrypted.nonce) != NONCE_SIZE:
        raise ValueError("Invalid nonce length")

    if not isinstance(encrypted.ciphertext, bytes):
        raise TypeError("Ciphertext must be bytes")

    if len(encrypted.ciphertext) < TAG_SIZE:
        raise ValueError("Ciphertext is too short")

    try:
        return AESGCM(key).decrypt(
            encrypted.nonce,
            encrypted.ciphertext,
            aad
        )

    except InvalidTag as exc:
        raise DecryptionError(
            "Invalid key or modified encrypted data"
        ) from exc


def encrypt_secret(
    secret: str,
    dek: bytes,
    secret_name: str,
    version: int
) -> EncryptedData:

    _validate_key(dek)

    if not isinstance(secret, str):
        raise TypeError("Secret must be a string")

    if not secret:
        raise ValueError("Secret cannot be empty")

    aad = _build_aad(
        b"secret",
        secret_name,
        version
    )

    return _encrypt(
        secret.encode("utf-8"),
        dek,
        aad
    )


def decrypt_secret(
    encrypted: EncryptedData,
    dek: bytes,
    secret_name: str,
    version: int
) -> str:

    _validate_key(dek)

    aad = _build_aad(
        b"secret",
        secret_name,
        version
    )

    plaintext = _decrypt(
        encrypted,
        dek,
        aad
    )

    try:
        return plaintext.decode("utf-8")

    except UnicodeDecodeError as exc:
        raise DecryptionError(
            "Decrypted data is not valid UTF-8"
        ) from exc


def encrypt_dek(
    dek: bytes,
    kek: bytes,
    secret_name: str,
    version: int
) -> EncryptedData:

    _validate_key(dek)
    _validate_key(kek)

    aad = _build_aad(
        b"dek",
        secret_name,
        version
    )

    return _encrypt(dek, kek, aad)


def decrypt_dek(
    encrypted: EncryptedData,
    kek: bytes,
    secret_name: str,
    version: int
) -> bytes:

    _validate_key(kek)

    aad = _build_aad(
        b"dek",
        secret_name,
        version
    )

    dek = _decrypt(
        encrypted,
        kek,
        aad
    )

    if len(dek) != AES_KEY_SIZE:
        raise DecryptionError("Invalid DEK length")

    return dek
