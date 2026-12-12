"""ML-KEM-768 recipient key management."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption


def _write_new_file(path: Path, data: bytes, mode: int) -> None:
    """Atomically create a new file without overwriting an existing path."""
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temporary_path = Path(temporary_name)

    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)

        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        # Hard-link creation is atomic and fails if the destination exists.
        os.link(temporary_path, path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        raise
    finally:
        temporary_path.unlink(missing_ok=True)


def generate_keypair(
    private_path: str | Path,
    public_path: str | Path,
    password: bytes,
) -> None:
    """Generate an ML-KEM-768 keypair and securely create PEM files."""
    if not password:
        raise ValueError("A non-empty private-key password is required")

    private_file = Path(private_path).expanduser()
    public_file = Path(public_path).expanduser()

    private_file.parent.mkdir(parents=True, exist_ok=True)
    public_file.parent.mkdir(parents=True, exist_ok=True)

    private_file = private_file.parent.resolve() / private_file.name
    public_file = public_file.parent.resolve() / public_file.name

    if private_file == public_file:
        raise ValueError("Private and public key paths must be different")

    private_key = mlkem.MLKEM768PrivateKey.generate()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=BestAvailableEncryption(password),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    _write_new_file(private_file, private_pem, 0o600)

    try:
        _write_new_file(public_file, public_pem, 0o644)
    except Exception:
        # Roll back the newly created private file if public-key creation fails.
        private_file.unlink(missing_ok=True)
        raise


def load_public_key(path: str | Path) -> mlkem.MLKEM768PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, mlkem.MLKEM768PublicKey):
        raise TypeError("The supplied public key is not ML-KEM-768")
    return key


def load_private_key(
    path: str | Path,
    password: bytes,
) -> mlkem.MLKEM768PrivateKey:
    key = serialization.load_pem_private_key(
        Path(path).read_bytes(),
        password=password,
    )
    if not isinstance(key, mlkem.MLKEM768PrivateKey):
        raise TypeError("The supplied private key is not ML-KEM-768")
    return key
