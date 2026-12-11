"""ML-KEM-768 recipient key management."""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption


def generate_keypair(
    private_path: str | Path,
    public_path: str | Path,
    password: bytes,
) -> None:
    """Generate an ML-KEM-768 keypair and write encrypted private/public PEM files."""
    if not password:
        raise ValueError("A non-empty private-key password is required")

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

    private_file = Path(private_path)
    public_file = Path(public_path)
    private_file.parent.mkdir(parents=True, exist_ok=True)
    public_file.parent.mkdir(parents=True, exist_ok=True)

    # Restrict private-key permissions on POSIX systems where chmod is supported.
    private_file.write_bytes(private_pem)
    try:
        private_file.chmod(0o600)
    except OSError:
        pass
    public_file.write_bytes(public_pem)


def load_public_key(path: str | Path) -> mlkem.MLKEM768PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, mlkem.MLKEM768PublicKey):
        raise TypeError("The supplied public key is not ML-KEM-768")
    return key


def load_private_key(
    path: str | Path, password: bytes
) -> mlkem.MLKEM768PrivateKey:
    key = serialization.load_pem_private_key(
        Path(path).read_bytes(), password=password
    )
    if not isinstance(key, mlkem.MLKEM768PrivateKey):
        raise TypeError("The supplied private key is not ML-KEM-768")
    return key
