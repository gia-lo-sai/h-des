# H-DES

H-DES 0.1.0 is a hybrid encryption envelope using:

- ML-KEM-768 (NIST FIPS 203) for recipient key encapsulation.
- HKDF-SHA-384 for deriving a 256-bit content-encryption key.
- AES-256-GCM for authenticated encryption.

This is an experimental reference implementation, **not an independently audited
cryptographic product**. Do not use it to protect production or high-value data
until reviewed by qualified cryptographers and tested against the relevant
standards and threat model.

## Requirements

Python 3.13+ and a `cryptography` build with ML-KEM support (cryptography 47+;
the linked OpenSSL backend must support ML-KEM).

## Install

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Generate recipient keys

Set a passphrase in the environment; never put it directly in shell history:

```bash
export HDES_KEY_PASSWORD='use-a-long-unique-passphrase'
hdes keygen --private-key recipient-private.pem --public-key recipient-public.pem
```

## Encrypt and decrypt

```bash
hdes encrypt --public-key recipient-public.pem --input message.txt --output message.hdes
hdes decrypt --private-key recipient-private.pem --input message.hdes --output recovered.txt
```

The private key is stored as encrypted PKCS#8 PEM. The public key is raw ML-KEM-768
material wrapped in PEM SubjectPublicKeyInfo. The `.hdes` envelope is UTF-8 JSON
with strict version/suite fields and Base64-encoded binary values.

## Input size limits

- Maximum plaintext size: 47 MiB per encryption operation.
- Maximum serialized envelope size: 64 MiB.
- Files are currently read entirely into memory; encryption and decryption
  are not streaming operations.
- Inputs exceeding these limits are rejected. For larger files, a future
  version will need a chunked format with independent authenticated records
  and carefully defined nonce and ordering rules.

## Security notes

- The recipient public key must be authenticated out of band. Encryption to an
  attacker-substituted public key does not provide recipient authenticity.
- AES-GCM nonce uniqueness under a given key is mandatory. H-DES generates a fresh
  KEM shared secret and a fresh random nonce for every encryption.
- The envelope header is authenticated as AES-GCM associated data.
- No sender authentication, forward secrecy across recipient key compromise,
  key rotation protocol, replay protection, or secure deletion is provided.
- Error handling intentionally avoids exposing low-level authentication details.
- Keep private keys backed up securely. The passphrase environment variable is
  only a convenience for this prototype, not a complete secrets-management system.

## Test

```bash
pytest -q
ruff check .
```
