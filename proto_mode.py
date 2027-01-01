"""
Protobuf handling for MajorLogin / LoginRes packets.

PROTO_MODE=pyc  -> import compiled LoginRes_pb2 / LoginResNew_pb2 from ./proto/
PROTO_MODE=raw  -> pure-python byte manipulation (default, always works)
"""
from __future__ import annotations

import os
import re
from typing import Optional, Tuple

PROTO_MODE = os.environ.get("PROTO_MODE", "raw").lower()


def _find_varint(data: bytes, start: int = 0) -> Tuple[int, int]:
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


def _walk_fields(data: bytes, depth: int = 0, max_depth: int = 4) -> list[tuple[int, str, object]]:
    out: list[tuple[int, str, object]] = []
    i = 0
    while i < len(data) - 1:
        tag = data[i]
        wire = tag & 0x07
        field = tag >> 3
        i += 1
        if field == 0:
            break
        if wire == 0:
            val, n = _find_varint(data, i)
            if n == 0:
                break
            i += n
            out.append((field, "varint", val))
        elif wire == 2:
            length, n = _find_varint(data, i)
            if n == 0:
                break
            i += n
            if length < 0 or i + length > len(data):
                break
            chunk = data[i : i + length]
            i += length
            try:
                s = chunk.decode("utf-8")
                out.append((field, "string", s))
            except Exception:
                out.append((field, "bytes", chunk))
                if depth < max_depth and len(chunk) >= 2:
                    out.extend(_walk_fields(chunk, depth + 1, max_depth))
        elif wire == 5:
            if i + 4 > len(data):
                break
            i += 4
        elif wire == 1:
            if i + 8 > len(data):
                break
            i += 8
        else:
            break
    return out


def extract_account_id_raw(payload: bytes) -> Optional[str]:
    candidates: list[str] = []
    for field, kind, val in _walk_fields(payload):
        if kind == "string" and isinstance(val, str):
            if val.isdigit() and len(val) >= 8:
                candidates.append(val)
        elif kind == "varint" and isinstance(val, int):
            if val > 10_000_000:
                candidates.append(str(val))
    seen: set[str] = set()
    uniq: list[str] = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq[0] if uniq else None


def extract_all_account_candidates(payload: bytes) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for field, kind, val in _walk_fields(payload):
        c = None
        if kind == "string" and isinstance(val, str) and val.isdigit() and len(val) >= 8:
            c = val
        elif kind == "varint" and isinstance(val, int) and val > 10_000_000:
            c = str(val)
        if c and c not in seen:
            seen.add(c)
            out.append(c)
    return out


def extract_jwt_from_payload(payload: bytes) -> Optional[str]:
    try:
        text = payload.decode("utf-8", errors="ignore")
    except Exception:
        return None
    m = re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", text)
    return m.group(0) if m else None


def extract_hwid_raw(payload: bytes) -> Optional[str]:
    for field, kind, val in _walk_fields(payload):
        if kind != "string" or not isinstance(val, str):
            continue
        s = val.strip()
        if len(s) >= 16 and (
            s.startswith("Google|")
            or s.startswith("Android|")
            or re.fullmatch(r"[0-9a-fA-F-]{16,64}", s)
            or re.fullmatch(r"[0-9a-fA-F]{32,64}", s)
        ):
            return s
    return None


def inject_release_version_raw(payload: bytes, version: str = "OB56") -> bytes:
    target = version.encode("utf-8")
    i = 0
    while i < len(payload) - 2:
        start = i
        tag = payload[i]
        wire = tag & 0x07
        i += 1
        if wire == 2:
            length, n = _find_varint(payload, i)
            i += n
            if length > 0 and i + length <= len(payload):
                chunk = payload[i : i + length]
                try:
                    s = chunk.decode("utf-8")
                    if s.startswith("OB") and len(s) <= 8:
                        new_chunk = target
                        new_len = _encode_varint(len(new_chunk))
                        return (
                            payload[:start]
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
    tag = (99 << 3) | 2
    return payload + bytes([tag]) + _encode_varint(len(target)) + target


def build_rejection_body(reason: str = "forbidden") -> bytes:
    body = bytes([(1 << 3) | 0]) + _encode_varint(3)
    msg = reason.encode("utf-8")
    body += bytes([(2 << 3) | 2]) + _encode_varint(len(msg)) + msg
    return body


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
    jwt_str = extract_jwt_from_payload(payload)
    hwid = extract_hwid_raw(payload)
    jwt_uid: Optional[str] = None
    lock_region = None

    if jwt_str:
        try:
            import jwt as pyjwt
            claims = pyjwt.decode(jwt_str, options={"verify_signature": False})
            for k in ("account_id", "uid", "sub", "accountId"):
                if claims.get(k) is not None:
                    jwt_uid = str(claims[k])
                    break
            lock_region = claims.get("lock_region") or claims.get("region") or claims.get("lockRegion")
        except Exception:
            pass

    if PROTO_MODE == "pyc" and _pb2 is not None:
        try:
            msg = _pb2.LoginReq()  # type: ignore
            msg.ParseFromString(payload)
            account_id = getattr(msg, "account_id", None) or getattr(msg, "uid", None)
            if account_id is not None:
                account_id = str(account_id)
            if jwt_uid and account_id and account_id != jwt_uid:
                account_id = jwt_uid
            resolved = bool(account_id)
            return {
                "account_id": account_id or jwt_uid,
                "jwt": jwt_str,
                "hwid": hwid,
                "lock_region": lock_region,
                "resolved": resolved or bool(jwt_uid),
                "raw": False,
            }
        except Exception:
            pass

    candidates = extract_all_account_candidates(payload)
    account_id = None
    resolved = False
    if jwt_uid:
        account_id = jwt_uid
        resolved = True
    elif candidates:
        account_id = None
        resolved = False

    return {
        "account_id": account_id,
        "jwt": jwt_str,
        "hwid": hwid,
        "lock_region": lock_region,
        "resolved": resolved,
        "candidates": candidates,
        "raw": True,
    }


_DEVICE_FIELD_MAP = {
    "device_model": ("device_model", "deviceModel", "model", "systemhardware"),
    "gpu": ("gpu", "gpu_name", "gpuName"),
    "gpu_version": ("gpu_version", "gpuVersion"),
    "cpu_info": ("cpu_info", "cpuInfo", "cpu"),
    "total_ram": ("total_ram", "totalRam", "ram"),
    "dpi": ("dpi", "density"),
    "screen_w": ("screen_w", "screenWidth", "width"),
    "screen_h": ("screen_h", "screenHeight", "height"),
    "lib_path": ("lib_path", "libPath"),
    "apk_signature": ("apk_signature", "apkSignature"),
    "signature": ("signature", "sign"),
    "os_info": ("os_info", "osInfo", "systemsoftware"),
    "carrier": ("carrier", "telecomoper", "telecom"),
    "connection": ("connection", "network"),
    "arch": ("arch", "cpu_abi", "cpuAbi"),
}


def _set_first_attr(msg, names: tuple[str, ...], value) -> bool:
    for n in names:
        if hasattr(msg, n):
            try:
                setattr(msg, n, value)
                return True
            except Exception:
                continue
    return False


def overwrite_device_fields(payload: bytes, device: dict) -> bytes:
    if PROTO_MODE != "pyc" or _pb2 is None:
        return payload
    try:
        msg = _pb2.LoginReq()  # type: ignore
        msg.ParseFromString(payload)
    except Exception:
        return payload
    for logical, names in _DEVICE_FIELD_MAP.items():
        if logical not in device or device[logical] is None:
            continue
        _set_first_attr(msg, names, device[logical])
    try:
        return msg.SerializeToString()
    except Exception:
        return payload


def _replace_or_append_string_field(payload: bytes, field_num: int, value: str) -> bytes:
    target = value.encode("utf-8")
    tag_byte = (field_num << 3) | 2
    i = 0
    while i < len(payload) - 1:
        start = i
        tag = payload[i]
        wire = tag & 0x07
        field = tag >> 3
        i += 1
        if wire == 2:
            length, n = _find_varint(payload, i)
            i += n
            if length >= 0 and i + length <= len(payload):
                if field == field_num:
                    return (
                        payload[:start]
                        + bytes([tag_byte])
                        + _encode_varint(len(target))
                        + target
                        + payload[i + length :]
                    )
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
    return payload + bytes([tag_byte]) + _encode_varint(len(target)) + target


def inject_major_login_res_urls(payload: bytes, relay_url: str | None = None) -> bytes:
    if not relay_url:
        return payload
    if PROTO_MODE == "pyc" and _pb2 is not None:
        try:
            msg = _pb2.LoginRes()  # type: ignore
            msg.ParseFromString(payload)
            for name in ("uf_10", "serverUrl", "server_url", "ServerUrl"):
                if hasattr(msg, name):
                    setattr(msg, name, relay_url)
                    break
            return msg.SerializeToString()
        except Exception:
            pass
    return _replace_or_append_string_field(payload, field_num=10, value=relay_url)


def inject_get_login_data_urls(payload: bytes, gin_host: str = "gin.garenanow.live") -> bytes:
    if PROTO_MODE == "pyc" and _pb2 is not None:
        try:
            mod = _pb2_new or _pb2
            for cls_name in ("GetLoginDataRes", "LoginRes", "LoginDataRes"):
                if hasattr(mod, cls_name):
                    msg = getattr(mod, cls_name)()
                    msg.ParseFromString(payload)
                    if hasattr(msg, "uf_63"):
                        nested = getattr(msg, "uf_63")
                        if hasattr(nested, "uf_2"):
                            nested.uf_2 = gin_host
                    for name in ("uf_2", "gin_host", "ginHost"):
                        if hasattr(msg, name):
                            setattr(msg, name, gin_host)
                    return msg.SerializeToString()
        except Exception:
            pass
    return _replace_or_append_string_field(payload, field_num=2, value=gin_host)


def build_login_response(
    original: bytes,
    force_version: str = "OB56",
    *,
    relay_url: str | None = None,
    is_get_login_data: bool = False,
) -> bytes:
    body = original
    if is_get_login_data:
        body = inject_get_login_data_urls(body)
    else:
        body = inject_major_login_res_urls(body, relay_url)

    if PROTO_MODE == "pyc" and _pb2 is not None:
        try:
            msg = _pb2.LoginRes()  # type: ignore
            msg.ParseFromString(body)
            if hasattr(msg, "release_version"):
                msg.release_version = force_version
            elif hasattr(msg, "ReleaseVersion"):
                msg.ReleaseVersion = force_version
            return msg.SerializeToString()
        except Exception:
            pass
    return inject_release_version_raw(body, force_version)
