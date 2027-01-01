"""
Protobuf handling for MajorLogin / LoginRes packets.

PROTO_MODE=pyc  -> import compiled LoginRes_pb2 / LoginResNew_pb2 from ./proto/
PROTO_MODE=raw  -> pure-python byte manipulation (default, always works)
"""
from __future__ import annotations

import os
import struct
from typing import Optional, Tuple

PROTO_MODE = os.environ.get("PROTO_MODE", "raw").lower()


def _find_varint(data: bytes, start: int = 0) -> Tuple[int, int]:
    """Read protobuf varint starting at `start`. Returns (value, bytes_consumed)."""
    result = 0
    shift = 0
    i = start
    while i < len(data):
        b = data[i]
        result |= (b & 0x7F) << shift
        i += 1
        if not (b & 0x80):
            return result, i - start
        shift += 7
        if shift > 63:
            break
    return 0, 0


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def extract_account_id_raw(payload: bytes) -> Optional[str]:
    """
    Best-effort extraction of account_id from decrypted MajorLogin body.
    Looks for common field tags that hold the numeric UID / account string.
    """
    # Common patterns observed in Free Fire login packets:
    # - string field (tag wire-type 2) containing purely numeric account_id
    i = 0
    candidates: list[str] = []
    while i < len(payload) - 2:
        tag = payload[i]
        wire = tag & 0x07
        field = tag >> 3
        i += 1
        if wire == 0:  # varint
            val, n = _find_varint(payload, i)
            i += n
            if field in (1, 2, 3, 4, 5) and val > 10000:
                candidates.append(str(val))
        elif wire == 2:  # length-delimited
            length, n = _find_varint(payload, i)
            i += n
            if length > 0 and i + length <= len(payload):
                chunk = payload[i : i + length]
                i += length
                try:
                    s = chunk.decode("utf-8")
                    if s.isdigit() and len(s) >= 8:
                        candidates.append(s)
                except Exception:
                    pass
            else:
                break
        elif wire == 5:  # 32-bit
            i += 4
        elif wire == 1:  # 64-bit
            i += 8
        else:
            break
    return candidates[0] if candidates else None


def extract_jwt_from_payload(payload: bytes) -> Optional[str]:
    """Locate a JWT-looking string inside the decrypted body."""
    try:
        text = payload.decode("utf-8", errors="ignore")
    except Exception:
        return None
    # JWT is three base64url segments joined by dots
    import re
    m = re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", text)
    return m.group(0) if m else None


def inject_release_version_raw(payload: bytes, version: str = "OB56") -> bytes:
    """
    Attempt to locate an existing ReleaseVersion string field and replace it.
    If not found, append a simple string field (field number 99) as best-effort.
    """
    target = version.encode("utf-8")
    i = 0
    while i < len(payload) - 2:
        start = i
        tag = payload[i]
        wire = tag & 0x07
        field = tag >> 3
        i += 1
        if wire == 2:
            length, n = _find_varint(payload, i)
            i += n
            if length > 0 and i + length <= len(payload):
                chunk = payload[i : i + length]
                try:
                    s = chunk.decode("utf-8")
                    if s.startswith("OB") and len(s) <= 8:
                        # replace in place if same length, else rebuild
                        new_chunk = target
                        new_len = _encode_varint(len(new_chunk))
                        return (
                            payload[: start]
                            + bytes([tag])
                            + new_len
                            + new_chunk
                            + payload[i + length :]
                        )
                except Exception:
                    pass
                i += length
            else:
                break
        elif wire == 0:
            _, n = _find_varint(payload, i)
            i += n
        elif wire == 5:
            i += 4
        elif wire == 1:
            i += 8
        else:
            break
    # append synthetic field 99 (string)
    tag = (99 << 3) | 2
    return payload + bytes([tag]) + _encode_varint(len(target)) + target


# ---- pyc mode (optional compiled protos) ----

_pb2 = None
_pb2_new = None

if PROTO_MODE == "pyc":
    try:
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).parent / "proto"))
        import LoginRes_pb2 as _pb2  # type: ignore
        try:
            import LoginResNew_pb2 as _pb2_new  # type: ignore
        except ImportError:
            _pb2_new = None
    except Exception:
        PROTO_MODE = "raw"
        _pb2 = None


def parse_login_request(payload: bytes) -> dict:
    """
    Return dict with at least 'account_id' (str|None) and optionally other fields.
    """
    if PROTO_MODE == "pyc" and _pb2 is not None:
        try:
            msg = _pb2.LoginReq()  # type: ignore
            msg.ParseFromString(payload)
            account_id = getattr(msg, "account_id", None) or getattr(msg, "uid", None)
            if account_id is not None:
                account_id = str(account_id)
            return {"account_id": account_id, "raw": False}
        except Exception:
            pass
    # raw fallback
    account_id = extract_account_id_raw(payload)
    jwt = extract_jwt_from_payload(payload)
    return {"account_id": account_id, "jwt": jwt, "raw": True}


def build_login_response(original: bytes, force_version: str = "OB56") -> bytes:
    if PROTO_MODE == "pyc" and _pb2 is not None:
        try:
            msg = _pb2.LoginRes()  # type: ignore
            msg.ParseFromString(original)
            if hasattr(msg, "release_version"):
                msg.release_version = force_version
            elif hasattr(msg, "ReleaseVersion"):
                msg.ReleaseVersion = force_version
            return msg.SerializeToString()
        except Exception:
            pass
    return inject_release_version_raw(original, force_version)
