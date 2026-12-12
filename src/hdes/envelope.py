"""Versioned JSON envelope encoding and strict validation."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from .errors import EnvelopeError

VERSION = 1
SUITE = "ML-KEM-768+HKDF-SHA384+AES-256-GCM"
MAX_ENVELOPE_BYTES = 64 * 1024 * 1024
MAX_PLAINTEXT_BYTES = 47 * 1024 * 1024

FIELDS = {
    "version",
    "suite",
    "kem_ciphertext",
    "salt",
    "nonce",
    "ciphertext",
}


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64d(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise EnvelopeError(f"Invalid envelope field: {field}")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise EnvelopeError(f"Invalid envelope field: {field}") from exc


def canonical_header(header: dict[str, Any]) -> bytes:
    return json.dumps(
        header,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def encode_envelope(header: dict[str, Any], ciphertext: bytes) -> bytes:
    document = dict(header)
    document["ciphertext"] = b64e(ciphertext)
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting duplicate member names."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON member: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise ValueError(f"Invalid JSON constant: {value}")


def decode_envelope(raw: bytes) -> tuple[dict[str, Any], bytes]:
    if not isinstance(raw, bytes):
        raise EnvelopeError("Invalid H-DES envelope")
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise EnvelopeError("H-DES envelope exceeds maximum allowed size")

    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise EnvelopeError("Invalid H-DES envelope") from exc

    if not isinstance(document, dict) or set(document) != FIELDS:
        raise EnvelopeError("Invalid H-DES envelope fields")

    # bool is a subclass of int in Python: require an actual integer.
    if type(document["version"]) is not int or document["version"] != VERSION:
        raise EnvelopeError("Unsupported H-DES version or cryptographic suite")
    if not isinstance(document["suite"], str) or document["suite"] != SUITE:
        raise EnvelopeError("Unsupported H-DES version or cryptographic suite")

    header = {key: document[key] for key in FIELDS - {"ciphertext"}}
    kem_ct = b64d(header["kem_ciphertext"], "kem_ciphertext")
    salt = b64d(header["salt"], "salt")
    nonce = b64d(header["nonce"], "nonce")
    ciphertext = b64d(document["ciphertext"], "ciphertext")

    if len(kem_ct) != 1088 or len(salt) != 32 or len(nonce) != 12:
        raise EnvelopeError("Invalid H-DES envelope lengths")
    if len(ciphertext) < 16:
        raise EnvelopeError("Invalid H-DES ciphertext length")

    return header, ciphertext
