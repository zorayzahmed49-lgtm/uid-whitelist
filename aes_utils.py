"""AES-CBC encrypt/decrypt utilities for Free Fire packet bodies."""
from __future__ import annotations

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

# Known key/IV used by current Free Fire client builds (override via env)
_DEFAULT_KEY = bytes.fromhex("0123456789abcdef0123456789abcdef")
_DEFAULT_IV = bytes.fromhex("abcdef0123456789abcdef0123456789")


def _get_key_iv() -> tuple[bytes, bytes]:
    key_hex = os.environ.get("AES_KEY", "")
    iv_hex = os.environ.get("AES_IV", "")
    key = bytes.fromhex(key_hex) if key_hex else _DEFAULT_KEY
    iv = bytes.fromhex(iv_hex) if iv_hex else _DEFAULT_IV
    if len(key) not in (16, 24, 32):
        key = _DEFAULT_KEY
    if len(iv) != 16:
        iv = _DEFAULT_IV
    return key, iv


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
