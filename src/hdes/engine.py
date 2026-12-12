"""H-DES encryption and decryption engine."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA384
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .envelope import (
    MAX_ENVELOPE_BYTES,
    MAX_PLAINTEXT_BYTES,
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


def _write_output(path: str | Path, data: bytes) -> None:
    """Atomically create a private output file without overwriting."""
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination = destination.parent.resolve() / destination.name

    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
    )
    temporary = Path(temporary_name)

    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)

        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        # Atomic publication; fails if destination already exists.
        os.link(temporary, destination)

    except Exception:
        if fd >= 0:
            os.close(fd)
        raise
    finally:
        temporary.unlink(missing_ok=True)


def encrypt_bytes(plaintext: bytes, public_key_path: str | Path) -> bytes:
    """Encrypt bytes for the owner of the ML-KEM-768 public key."""
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise ValueError("Plaintext exceeds maximum supported size of 47 MiB")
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
    encrypted = AESGCM(key).encrypt(
        nonce,
        plaintext,
        canonical_header(header),
    )
    return encode_envelope(header, encrypted)


def decrypt_bytes(
    envelope_bytes: bytes,
    private_key_path: str | Path,
    password: bytes,
) -> bytes:
    """Authenticate and decrypt an H-DES envelope."""
    header, ciphertext = decode_envelope(envelope_bytes)
    if len(ciphertext) - 16 > MAX_PLAINTEXT_BYTES:
        raise ValueError("Plaintext exceeds maximum supported size of 47 MiB")

    kem_ciphertext = b64d(header["kem_ciphertext"], "kem_ciphertext")
    salt = b64d(header["salt"], "salt")
    nonce = b64d(header["nonce"], "nonce")

    try:
        private_key = load_private_key(private_key_path, password)
        shared_secret = private_key.decapsulate(kem_ciphertext)
        key = _derive_key(shared_secret, salt)

        return AESGCM(key).decrypt(
            nonce,
            ciphertext,
            canonical_header(header),
        )
    except (InvalidTag, ValueError, TypeError) as exc:
        raise DecryptionError("H-DES decryption/authentication failed") from exc


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    public_key_path: str | Path,
) -> None:
    """Encrypt a file and atomically create its output."""
    source = Path(input_path)
    if source.stat().st_size > MAX_PLAINTEXT_BYTES:
        raise ValueError("Input file exceeds maximum supported size of 47 MiB")
    plaintext = source.read_bytes()
    encrypted = encrypt_bytes(plaintext, public_key_path)
    _write_output(output_path, encrypted)


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    private_key_path: str | Path,
    password: bytes,
) -> None:
    """Authenticate a file before atomically creating plaintext output."""
    source = Path(input_path)
    if source.stat().st_size > MAX_ENVELOPE_BYTES:
        raise ValueError("Input envelope exceeds maximum supported size of 64 MiB")
    envelope_bytes = source.read_bytes()
    plaintext = decrypt_bytes(
        envelope_bytes,
        private_key_path,
        password,
    )
    _write_output(output_path, plaintext)
