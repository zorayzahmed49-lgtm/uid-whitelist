#!/usr/bin/env python3
"""
Test AES key candidates against a captured MajorLogin body.

Usage:
  python tools/test_key.py --hex 0123abcd...
  python tools/test_key.py --file captures/major.bin
"""
from __future__ import annotations

import argparse
import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aes_utils import try_decrypt_with  # noqa: E402

CANDIDATES = [
    {
        "name": "A-legacy",
        "source": "base64 WWcmdGMlREV1aDYlWmNeOA== / Nm95WkRyMjJFM3ljaGpNJQ==",
        "key": base64.b64decode("WWcmdGMlREV1aDYlWmNeOA=="),
        "iv": base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ=="),
    },
    {
        "name": "B-OB56",
        "source": "rajibmia32/ff-jwt-token",
        "key": b"4>!?DMF*4U+:T$.4",
        "iv": b"tru1*eN!tIC.b}j~",
    },
]


def looks_like_protobuf(data: bytes) -> bool:
    if not data or len(data) < 2:
        return False
    tag = data[0]
    wire = tag & 0x07
    field = tag >> 3
    if field == 0 or wire not in (0, 1, 2, 5):
        return False
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="Test FF AES keys against a MajorLogin capture")
    ap.add_argument("--hex", help="Hex-encoded ciphertext")
    ap.add_argument("--file", type=Path, help="Raw binary ciphertext file")
    args = ap.parse_args()

    if args.hex:
        data = bytes.fromhex(args.hex.replace(" ", "").replace("\n", ""))
    elif args.file:
        data = args.file.read_bytes()
    else:
        ap.error("Provide --hex or --file")

    print(f"ciphertext: {len(data)} bytes")
    any_ok = False
    for c in CANDIDATES:
        plain = try_decrypt_with(c["key"], c["iv"], data)
        if plain is None:
            print(f"  [{c['name']}] FAIL  decrypt/unpad  ({c['source']})")
            continue
        pb = looks_like_protobuf(plain)
        status = "OK " if pb else "WEAK"
        print(
            f"  [{c['name']}] {status}  plain={len(plain)} bytes  "
            f"protobuf_like={pb}  ({c['source']})"
        )
        print(f"           head_hex={plain[:32].hex()}")
        any_ok = any_ok or pb

    if not any_ok:
        print("\nNo candidate produced a clean protobuf-like plaintext.")
        print("Capture may be a different endpoint, wrong OB, or already decrypted.")
        sys.exit(1)
    print("\nUse the OK candidate as AES_KEY / AES_IV (ASCII or hex — both accepted).")


if __name__ == "__main__":
    main()
