"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .engine import decrypt_file, encrypt_file
from .keys import generate_keypair


def _password() -> bytes:
    value = os.environ.get("HDES_KEY_PASSWORD")
    if not value:
        raise SystemExit("Set HDES_KEY_PASSWORD in the environment")
    return value.encode("utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hdes")
    parser.add_argument("--version", action="version", version=f"H-DES {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="generate ML-KEM-768 recipient keys")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)

    encrypt = commands.add_parser("encrypt", help="encrypt a file")
    encrypt.add_argument("--public-key", required=True)
    encrypt.add_argument("--input", required=True)
    encrypt.add_argument("--output", required=True)

    decrypt = commands.add_parser("decrypt", help="decrypt and authenticate a file")
    decrypt.add_argument("--private-key", required=True)
    decrypt.add_argument("--input", required=True)
    decrypt.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        if args.command == "keygen":
            generate_keypair(args.private_key, args.public_key, _password())
        elif args.command == "encrypt":
            encrypt_file(args.input, args.output, args.public_key)
        elif args.command == "decrypt":
            decrypt_file(
                args.input, args.output, args.private_key, _password()
            )
    except Exception as exc:
        print(f"hdes: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
