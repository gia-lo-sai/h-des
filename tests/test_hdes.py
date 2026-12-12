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


def test_boolean_version_is_rejected():
    from hdes.envelope import decode_envelope

    raw = (
        b'{"version":true,"suite":"ML-KEM-768+HKDF-SHA384+AES-256-GCM",'
        b'"kem_ciphertext":"","salt":"","nonce":"","ciphertext":""}'
    )
    with pytest.raises(EnvelopeError):
        decode_envelope(raw)


def test_duplicate_json_members_are_rejected(keys):
    from hdes.engine import encrypt_bytes

    _, public = keys
    envelope = encrypt_bytes(b"duplicate test", public)
    malformed = envelope.replace(b'{"ciphertext":', b'{"version":1,"ciphertext":', 1)

    with pytest.raises(EnvelopeError):
        from hdes.envelope import decode_envelope

        decode_envelope(malformed)


def test_oversized_envelope_is_rejected(monkeypatch):
    from hdes import envelope

    monkeypatch.setattr(envelope, "MAX_ENVELOPE_BYTES", 8)
    with pytest.raises(EnvelopeError, match="maximum allowed size"):
        envelope.decode_envelope(b" " * 9)


def test_non_standard_json_constants_are_rejected():
    from hdes.envelope import decode_envelope

    with pytest.raises(EnvelopeError):
        decode_envelope(b'{"version":NaN}')


def test_private_key_permissions_are_restrictive(tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX permission test")

    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"

    generate_keypair(private, public, PASSWORD)

    assert stat.S_IMODE(private.stat().st_mode) == 0o600


def test_key_generation_does_not_overwrite_existing_files(tmp_path):
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"

    private.write_bytes(b"existing private file")

    with pytest.raises(FileExistsError):
        generate_keypair(private, public, PASSWORD)

    assert private.read_bytes() == b"existing private file"
    assert not public.exists()


def test_key_paths_must_be_different(tmp_path):
    path = tmp_path / "same.pem"

    with pytest.raises(ValueError, match="must be different"):
        generate_keypair(path, path, PASSWORD)

    assert not path.exists()


def test_encrypt_file_creates_private_output(keys, tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX permission test")

    private, public = keys
    source = tmp_path / "source.txt"
    encrypted = tmp_path / "source.hdes"

    source.write_bytes(b"file encryption test")

    from hdes.engine import encrypt_file

    encrypt_file(source, encrypted, public)

    assert encrypted.exists()
    assert stat.S_IMODE(encrypted.stat().st_mode) == 0o600
    assert decrypt_bytes(encrypted.read_bytes(), private, PASSWORD) == (b"file encryption test")


def test_decrypt_file_creates_private_output(keys, tmp_path):
    import os
    import stat

    if os.name != "posix":
        pytest.skip("POSIX permission test")

    private, public = keys
    encrypted = tmp_path / "source.hdes"
    recovered = tmp_path / "recovered.txt"

    encrypted.write_bytes(encrypt_bytes(b"plaintext test", public))

    from hdes.engine import decrypt_file

    decrypt_file(encrypted, recovered, private, PASSWORD)

    assert recovered.read_bytes() == b"plaintext test"
    assert stat.S_IMODE(recovered.stat().st_mode) == 0o600


def test_encrypt_file_does_not_overwrite_existing_output(keys, tmp_path):
    _, public = keys
    source = tmp_path / "source.txt"
    output = tmp_path / "output.hdes"

    source.write_bytes(b"new content")
    output.write_bytes(b"existing content")

    from hdes.engine import encrypt_file

    with pytest.raises(FileExistsError):
        encrypt_file(source, output, public)

    assert output.read_bytes() == b"existing content"


def test_decrypt_file_does_not_overwrite_existing_output(keys, tmp_path):
    private, public = keys
    encrypted = tmp_path / "source.hdes"
    output = tmp_path / "output.txt"

    encrypted.write_bytes(encrypt_bytes(b"new plaintext", public))
    output.write_bytes(b"existing content")

    from hdes.engine import decrypt_file

    with pytest.raises(FileExistsError):
        decrypt_file(encrypted, output, private, PASSWORD)

    assert output.read_bytes() == b"existing content"


def test_failed_authentication_does_not_create_plaintext(keys, tmp_path):
    private, public = keys
    encrypted = tmp_path / "tampered.hdes"
    output = tmp_path / "plaintext.txt"

    tampered = bytearray(encrypt_bytes(b"secret plaintext", public))
    tampered[-4] = ord("A") if tampered[-4] != ord("A") else ord("B")
    encrypted.write_bytes(tampered)

    from hdes.engine import decrypt_file

    with pytest.raises((DecryptionError, EnvelopeError)):
        decrypt_file(encrypted, output, private, PASSWORD)

    assert not output.exists()


def test_failed_authentication_preserves_existing_output(keys, tmp_path):
    private, public = keys
    encrypted = tmp_path / "tampered.hdes"
    output = tmp_path / "existing.txt"

    tampered = bytearray(encrypt_bytes(b"secret plaintext", public))
    tampered[-4] = ord("A") if tampered[-4] != ord("A") else ord("B")
    encrypted.write_bytes(tampered)
    output.write_bytes(b"do not modify")

    from hdes.engine import decrypt_file

    with pytest.raises((DecryptionError, EnvelopeError)):
        decrypt_file(encrypted, output, private, PASSWORD)

    assert output.read_bytes() == b"do not modify"


def test_encrypt_bytes_rejects_oversized_plaintext(keys, monkeypatch):
    from hdes import engine

    _, public = keys
    monkeypatch.setattr(engine, "MAX_PLAINTEXT_BYTES", 8)

    with pytest.raises(ValueError, match="47 MiB"):
        engine.encrypt_bytes(b"A" * 9, public)


def test_encrypt_bytes_rejects_non_bytes(keys):
    _, public = keys

    with pytest.raises(TypeError, match="must be bytes"):
        encrypt_bytes("not bytes", public)


def test_decrypt_bytes_rejects_oversized_plaintext(keys, monkeypatch):
    from hdes import engine

    private, public = keys
    envelope = encrypt_bytes(b"A" * 9, public)

    monkeypatch.setattr(engine, "MAX_PLAINTEXT_BYTES", 8)

    with pytest.raises(ValueError, match="47 MiB"):
        engine.decrypt_bytes(envelope, private, PASSWORD)


def test_encrypt_file_rejects_oversized_input(keys, tmp_path, monkeypatch):
    from hdes import engine

    _, public = keys
    source = tmp_path / "large.txt"
    output = tmp_path / "large.hdes"

    source.write_bytes(b"A" * 9)
    monkeypatch.setattr(engine, "MAX_PLAINTEXT_BYTES", 8)

    with pytest.raises(ValueError, match="47 MiB"):
        engine.encrypt_file(source, output, public)

    assert not output.exists()


def test_decrypt_file_rejects_oversized_envelope(keys, tmp_path, monkeypatch):
    from hdes import engine

    private, _ = keys
    source = tmp_path / "large.hdes"
    output = tmp_path / "recovered.txt"

    source.write_bytes(b"A" * 9)
    monkeypatch.setattr(engine, "MAX_ENVELOPE_BYTES", 8)

    with pytest.raises(ValueError, match="64 MiB"):
        engine.decrypt_file(source, output, private, PASSWORD)

    assert not output.exists()


def test_deeply_nested_json_is_rejected():
    from hdes.envelope import decode_envelope

    raw = b'{"version":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}"

    with pytest.raises(EnvelopeError):
        decode_envelope(raw)
