#!/usr/bin/env python3
"""
Import a captured MajorLogin (or similar) packet for field comparison.

Usage:
  python tools/import_capture.py --hex 0123abcd... --name major_login_ob56
  python tools/import_capture.py --file raw.bin --name major_login_ob56
  python tools/import_capture.py --hex ... --decrypt   # also write decrypted body

Writes:
  ./captures/<name>.bin          – original bytes
  ./captures/<name>.hex          – hex dump
  ./captures/<name>.dec.bin      – decrypted (if --decrypt)
  ./captures/<name>.info.txt     – basic metadata + extracted fields
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aes_utils import decrypt_aes_cbc  # noqa: E402
from proto_mode import extract_account_id_raw, extract_jwt_from_payload  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="Import Free Fire capture for proto comparison")
    ap.add_argument("--hex", help="Hex-encoded packet body")
    ap.add_argument("--file", type=Path, help="Raw binary file")
    ap.add_argument("--name", required=True, help="Capture name (no spaces)")
    ap.add_argument("--decrypt", action="store_true", help="Also decrypt with current AES key")
    args = ap.parse_args()

    if args.hex:
        data = bytes.fromhex(args.hex.replace(" ", "").replace("\n", ""))
    elif args.file:
        data = args.file.read_bytes()
    else:
        ap.error("Provide --hex or --file")

    out_dir = ROOT / "captures"
    out_dir.mkdir(exist_ok=True)

    (out_dir / f"{args.name}.bin").write_bytes(data)
    (out_dir / f"{args.name}.hex").write_text(data.hex())

    info_lines = [
        f"name: {args.name}",
        f"size: {len(data)} bytes",
        f"sha256: {__import__('hashlib').sha256(data).hexdigest()}",
    ]

    if args.decrypt:
        try:
            plain = decrypt_aes_cbc(data)
            (out_dir / f"{args.name}.dec.bin").write_bytes(plain)
            info_lines.append(f"decrypted_size: {len(plain)}")
            aid = extract_account_id_raw(plain)
            jwt = extract_jwt_from_payload(plain)
            info_lines.append(f"account_id_guess: {aid}")
            info_lines.append(f"jwt_found: {bool(jwt)}")
            if jwt:
                info_lines.append(f"jwt_prefix: {jwt[:40]}...")
        except Exception as e:
            info_lines.append(f"decrypt_error: {e}")

    (out_dir / f"{args.name}.info.txt").write_text("\n".join(info_lines) + "\n")
    print(f"Wrote captures/{args.name}.*")
    for line in info_lines:
        print(" ", line)


if __name__ == "__main__":
    main()
