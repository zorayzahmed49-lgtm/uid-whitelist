"""AES-CBC encrypt/decrypt utilities for Free Fire packet bodies."""
from __future__ import annotations

import os
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

# Reference OB56 material (also documented in KEYS.md).
_KNOWN_KEY = b"4>!?DMF*4U+:T$.4"
_KNOWN_IV = b"tru1*eN!tIC.b}j~"

_key: bytes | None = None
_iv: bytes | None = None
_validated = False
_key_format: str = ""


def _parse_key_material(raw: str, *, label: str, expected_lens: tuple[int, ...]) -> tuple[bytes, str]:
    """Try hex first, then raw UTF-8 / latin-1. Returns (bytes, format_used)."""
    raw = raw.strip()
    if not raw:
        raise ValueError(f"{label} is empty")

    try:
        hex_candidate = raw.replace(" ", "").replace("\n", "")
        if len(hex_candidate) % 2 == 0 and all(
            c in "0123456789abcdefABCDEF" for c in hex_candidate
        ):
            b = bytes.fromhex(hex_candidate)
            if len(b) in expected_lens:
                return b, "hex"
    except ValueError:
        pass

    for enc in ("utf-8", "latin-1"):
        try:
            b = raw.encode(enc)
            if len(b) in expected_lens:
                return b, f"raw/{enc}"
        except Exception:
            continue

    raise ValueError(
        f"{label} could not be parsed as hex or raw string of length {expected_lens}; "
        f"got {len(raw)!r} chars"
    )


def validate_aes_env() -> None:
    """Call once at process boot. Exits if AES_KEY is missing or self-test fails."""
    global _key, _iv, _validated, _key_format

    key_raw = os.environ.get("AES_KEY", "").strip()
    iv_raw = os.environ.get("AES_IV", "").strip()

    if not key_raw:
        print(
            "[FATAL] AES_KEY is not set. "
            "Export AES_KEY and AES_IV before starting. See KEYS.md and .env.example.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        key, key_fmt = _parse_key_material(key_raw, label="AES_KEY", expected_lens=(16, 24, 32))
        if iv_raw:
            iv, iv_fmt = _parse_key_material(iv_raw, label="AES_IV", expected_lens=(16,))
        else:
            iv, iv_fmt = _KNOWN_IV, "builtin"
    except ValueError as e:
        print(f"[FATAL] {e}", file=sys.stderr)
        sys.exit(1)

    _key = key
    _iv = iv
    _key_format = f"key={key_fmt} iv={iv_fmt}"
    _validated = True
    print(f"[aes] loaded key ({len(key)} bytes, {key_fmt}), iv ({len(iv)} bytes, {iv_fmt})")

    probe = b"ff-relay-aes-selftest-0123456789ab"
    try:
        ct = encrypt_aes_cbc(probe)
        pt = decrypt_aes_cbc(ct)
        if pt != probe:
            raise RuntimeError(f"round-trip mismatch: {pt!r}")
    except Exception as e:
        print(f"[FATAL] AES self-test failed: {e}", file=sys.stderr)
        sys.exit(1)
    print("[aes] self-test ok")


def _get_key_iv() -> tuple[bytes, bytes]:
    if not _validated or _key is None or _iv is None:
        validate_aes_env()
    assert _key is not None and _iv is not None
    return _key, _iv


def decrypt_aes_cbc(ciphertext: bytes) -> bytes:
    key, iv = _get_key_iv()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def encrypt_aes_cbc(plaintext: bytes) -> bytes:
    key, iv = _get_key_iv()
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def try_decrypt_with(key: bytes, iv: bytes, ciphertext: bytes) -> bytes | None:
    try:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except Exception:
        return None


def known_key_hex() -> str:
    return _KNOWN_KEY.hex()


def known_iv_hex() -> str:
    return _KNOWN_IV.hex()
