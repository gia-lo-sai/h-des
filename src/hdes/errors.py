"""Public exception types."""


class HDESError(Exception):
    """Base exception for H-DES."""


class EnvelopeError(HDESError):
    """Malformed or unsupported H-DES envelope."""


class DecryptionError(HDESError):
    """Decryption or authentication failed."""
