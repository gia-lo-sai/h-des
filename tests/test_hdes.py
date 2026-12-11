from pathlib import Path

import pytest

from hdes.engine import decrypt_bytes, encrypt_bytes
from hdes.errors import DecryptionError, EnvelopeError
from hdes.keys import generate_keypair

PASSWORD = b"test-only-password-that-is-long-enough"


@pytest.fixture
def keys(tmp_path: Path):
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    generate_keypair(private, public, PASSWORD)
    return private, public


def test_round_trip_empty_and_binary_payloads(keys):
    private, public = keys
    for payload in (b"", b"\x00\xffbinary\x00payload", b"A" * 100_000):
        encrypted = encrypt_bytes(payload, public)
        assert decrypt_bytes(encrypted, private, PASSWORD) == payload


def test_tampering_is_rejected(keys):
    private, public = keys
    envelope = bytearray(encrypt_bytes(b"authenticated data", public))
    envelope[-4] = ord("A") if envelope[-4] != ord("A") else ord("B")
    with pytest.raises((DecryptionError, EnvelopeError)):
        decrypt_bytes(bytes(envelope), private, PASSWORD)


def test_wrong_private_key_is_rejected(keys, tmp_path):
    _, public = keys
    other_private = tmp_path / "other-private.pem"
    other_public = tmp_path / "other-public.pem"
    generate_keypair(other_private, other_public, PASSWORD)
    envelope = encrypt_bytes(b"secret", public)
    with pytest.raises(DecryptionError):
        decrypt_bytes(envelope, other_private, PASSWORD)


def test_wrong_password_fails(keys):
    private, public = keys
    envelope = encrypt_bytes(b"secret", public)
    with pytest.raises(DecryptionError):
        decrypt_bytes(envelope, private, b"wrong-password")


def test_malformed_envelope_fails(keys):
    private, _ = keys
    with pytest.raises(EnvelopeError):
        decrypt_bytes(b'{"version":1}', private, PASSWORD)
