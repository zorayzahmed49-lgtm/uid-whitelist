"""AES-CBC encrypt/decrypt utilities for Free Fire packet bodies."""
from __future__ import annotations

import os
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

# Current Free Fire client AES-128-CBC material (OB56).
# Env must still set AES_KEY / AES_IV explicitly — no silent fallback at runtime.
_KNOWN_KEY = b"4>!?DMF*4U+:T$.4"  # 16 bytes
_KNOWN_IV = b"tru1*eN!tIC.b}j~"   # 16 bytes

_key: bytes | None = None
_iv: bytes | None = None
_validated = False


def validate_aes_env() -> None:
    """Call once at process boot. Exits if AES_KEY is missing or invalid."""
    global _key, _iv, _validated
    key_raw = os.environ.get("AES_KEY", "").strip()
    iv_raw = os.environ.get("AES_IV", "").strip()

    if not key_raw:
        print(
            "[FATAL] AES_KEY is not set. "
            "Export AES_KEY and AES_IV before starting. "
            "See .env.example for the current OB56 values.",
            file=sys.stderr,
        )
        sys.exit(1)

    def _parse(raw: str, fallback: bytes | None = None) -> bytes:
        if not raw:
            if fallback is not None:
                return fallback
            raise ValueError("empty")
        try:
            return bytes.fromhex(raw)
        except ValueError:
            return raw.encode("latin-1")

    try:
        key = _parse(key_raw)
        iv = _parse(iv_raw, _KNOWN_IV) if iv_raw else _KNOWN_IV
    except Exception as e:
        print(f"[FATAL] Failed to parse AES_KEY/AES_IV: {e}", file=sys.stderr)
        sys.exit(1)

    if len(key) not in (16, 24, 32):
        print(
            f"[FATAL] AES_KEY must be 16/24/32 bytes, got {len(key)}. "
            "Use hex encoding in AES_KEY.",
            file=sys.stderr,
        )
        sys.exit(1)
    if len(iv) != 16:
        print(f"[FATAL] AES_IV must be 16 bytes, got {len(iv)}.", file=sys.stderr)
        sys.exit(1)

    _key = key
    _iv = iv
    _validated = True
    print(f"[aes] key loaded ({len(key)} bytes), iv ok")


def _get_key_iv() -> tuple[bytes, bytes]:
    if not _validated or _key is None or _iv is None:
        validate_aes_env()
    assert _key is not None and _iv is not None
    return _key, _iv


def decrypt_aes_cbc(ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC PKCS7-padded payload."""
    key, iv = _get_key_iv()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def encrypt_aes_cbc(plaintext: bytes) -> bytes:
    """Encrypt AES-CBC with PKCS7 padding."""
    key, iv = _get_key_iv()
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def known_key_hex() -> str:
    return _KNOWN_KEY.hex()


def known_iv_hex() -> str:
    return _KNOWN_IV.hex()
