"""H-DES encryption and decryption engine."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA384
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .envelope import (
    SUITE,
    VERSION,
    b64d,
    b64e,
    canonical_header,
    decode_envelope,
    encode_envelope,
)
from .errors import DecryptionError
from .keys import load_private_key, load_public_key

HKDF_INFO = b"H-DES/v1 content-encryption-key"


def _derive_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=SHA384(),
        length=32,
        salt=salt,
        info=HKDF_INFO,
    ).derive(shared_secret)


def encrypt_bytes(plaintext: bytes, public_key_path: str | Path) -> bytes:
    """Encrypt bytes for the owner of the ML-KEM-768 public key."""
    public_key = load_public_key(public_key_path)
    shared_secret, kem_ciphertext = public_key.encapsulate()
    salt = os.urandom(32)
    nonce = os.urandom(12)
    header = {
        "version": VERSION,
        "suite": SUITE,
        "kem_ciphertext": b64e(kem_ciphertext),
        "salt": b64e(salt),
        "nonce": b64e(nonce),
    }
    key = _derive_key(shared_secret, salt)
    encrypted = AESGCM(key).encrypt(nonce, plaintext, canonical_header(header))
    return encode_envelope(header, encrypted)


def decrypt_bytes(
    envelope_bytes: bytes,
    private_key_path: str | Path,
    password: bytes,
) -> bytes:
    """Authenticate and decrypt an H-DES envelope."""
    header, ciphertext = decode_envelope(envelope_bytes)
    private_key = load_private_key(private_key_path, password)
    kem_ciphertext = b64d(header["kem_ciphertext"], "kem_ciphertext")
    salt = b64d(header["salt"], "salt")
    nonce = b64d(header["nonce"], "nonce")

    try:
        shared_secret = private_key.decapsulate(kem_ciphertext)
        key = _derive_key(shared_secret, salt)
        return AESGCM(key).decrypt(nonce, ciphertext, canonical_header(header))
    except (InvalidTag, ValueError, TypeError) as exc:
        raise DecryptionError("H-DES decryption/authentication failed") from exc


def encrypt_file(
    input_path: str | Path, output_path: str | Path, public_key_path: str | Path
) -> None:
    Path(output_path).write_bytes(
        encrypt_bytes(Path(input_path).read_bytes(), public_key_path)
    )


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    private_key_path: str | Path,
    password: bytes,
) -> None:
    plaintext = decrypt_bytes(
        Path(input_path).read_bytes(), private_key_path, password
    )
    Path(output_path).write_bytes(plaintext)
