#!/usr/bin/env python3
"""Free Fire UID-whitelist relay + portal. Single process, single public port ($PORT)."""
from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Optional

import aiohttp
import jwt
from hypercorn.asyncio import serve
from hypercorn.config import Config
from quart import Quart, request, Response, jsonify

from aes_utils import decrypt_aes_cbc, encrypt_aes_cbc, validate_aes_env
from auth import check_rate_limit, check_ip_drift, LOGIN_LIMIT, PROXY_LIMIT
from db import Database
from portal import create_portal
from proto_mode import (
    parse_login_request,
    build_rejection_body,
    build_login_response,
    overwrite_device_fields,
    inject_get_login_data_urls,
    PROTO_MODE,
)

PORT = int(os.environ.get("PORT") or os.environ.get("SERVER_PORT") or 8000)
HOST = os.environ.get("HOST", "0.0.0.0")
RELEASE_VERSION = os.environ.get("RELEASE_VERSION", "OB56")
CERT_PATH = os.environ.get("CERT_PATH", "")
KEY_PATH = os.environ.get("KEY_PATH", "")
DB_PATH = os.environ.get("DB_PATH", "./data.db")

RELAY_URL_BR = os.environ.get("RELAY_URL_BR", "")
RELAY_URL_SG = os.environ.get("RELAY_URL_SG", "")
GIN_HOST = os.environ.get("GIN_HOST", "gin.garenanow.live")

DEVICE_SPOOF = {
    "device_model": os.environ.get("DEVICE_MODEL") or None,
    "gpu": os.environ.get("DEVICE_GPU") or None,
    "gpu_version": os.environ.get("DEVICE_GPU_VERSION") or None,
    "cpu_info": os.environ.get("DEVICE_CPU") or None,
    "total_ram": int(os.environ["DEVICE_RAM"]) if os.environ.get("DEVICE_RAM") else None,
    "dpi": int(os.environ["DEVICE_DPI"]) if os.environ.get("DEVICE_DPI") else None,
    "screen_w": int(os.environ["DEVICE_SCREEN_W"]) if os.environ.get("DEVICE_SCREEN_W") else None,
    "screen_h": int(os.environ["DEVICE_SCREEN_H"]) if os.environ.get("DEVICE_SCREEN_H") else None,
    "lib_path": os.environ.get("DEVICE_LIB_PATH") or None,
    "apk_signature": os.environ.get("DEVICE_APK_SIG") or None,
    "signature": os.environ.get("DEVICE_SIGNATURE") or None,
    "os_info": os.environ.get("DEVICE_OS") or None,
    "carrier": os.environ.get("DEVICE_CARRIER") or None,
    "connection": os.environ.get("DEVICE_CONNECTION") or None,
    "arch": os.environ.get("DEVICE_ARCH") or None,
}

UPSTREAMS = {
    "ind": "https://client.ind.freefiremobile.com",
    "us": "https://client.us.freefiremobile.com",
    "login": "https://loginbp.ggblueshark.com",
    "common": "https://clientbp.common.ggbluefox.com",
}

db = Database(DB_PATH)
http_session: Optional[aiohttp.ClientSession] = None
app = Quart(__name__)


def get_client_ip() -> str:
    xci = request.headers.get("X-Client-IP", "").strip()
    if xci:
        return xci
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


async def whitelist_check(
    uid: str,
    hwid: Optional[str] = None,
    *,
    bucket: str = "login",
) -> tuple[bool, str]:
    if not uid:
        return False, "no_uid"
    if await db.is_blacklisted(uid, hwid):
        return False, "blacklisted"
    limit = LOGIN_LIMIT if bucket == "login" else PROXY_LIMIT
    if not check_rate_limit(uid, bucket=bucket, limit=limit):
        return False, "rate_limit"
    device = await db.get_device(uid)
    if not device:
        return False, "not_bound"
    if device["expires_at"] < time.time():
        return False, "expired"
    strict = os.environ.get("STRICT_HWID", "0").strip() in ("1", "true", "True", "yes")
    if hwid and device.get("hwid"):
        if device["hwid"] != hwid:
            return False, "hwid_mismatch"
    elif strict and device.get("hwid") and not hwid:
        return False, "hwid_required"
    ip = get_client_ip()
    if not check_ip_drift(uid, ip):
        return False, "ip_drift"
    await db.update_last_seen(uid, ip)
    return True, "ok"


def pick_upstream(lock_region: Optional[str], path: str) -> str:
    region = (lock_region or "").lower()
    if "login" in path.lower() or path.startswith("/MajorLogin") or path.startswith("/GetLoginData"):
        return UPSTREAMS["login"]
    if region in ("ind", "in", "india"):
        return UPSTREAMS["ind"]
    if region in ("br", "us", "na", "sac", "brazil"):
        return UPSTREAMS["us"]
    return UPSTREAMS["common"]


def pick_relay_url(lock_region: Optional[str]) -> Optional[str]:
    region = (lock_region or "").lower()
    if region in ("br", "sac", "brazil"):
        return RELAY_URL_BR or RELAY_URL_SG or None
    if region in ("sg", "ind", "in", "india", "bd", "pk", "th", "vn", "id"):
        return RELAY_URL_SG or RELAY_URL_BR or None
    return RELAY_URL_SG or RELAY_URL_BR or None


async def forward_request(
    method: str, url: str, headers: dict, body: bytes
) -> tuple[int, dict, bytes]:
    assert http_session is not None
    skip = {"host", "content-length", "transfer-encoding", "connection", "keep-alive"}
    out_headers = {k: v for k, v in headers.items() if k.lower() not in skip}
    out_headers["ReleaseVersion"] = RELEASE_VERSION
    async with http_session.request(
        method, url, headers=out_headers, data=body, ssl=False, timeout=aiohttp.ClientTimeout(total=30)
    ) as resp:
        data = await resp.read()
        resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in skip}
        return resp.status, resp_headers, data


def plain_reject(reason: str) -> Response:
    """Garena clients expect plain protobuf on the response path."""
    body = build_rejection_body(reason)
    return Response(body, status=403, content_type="application/octet-stream")


def resolve_hwid(parsed: dict) -> Optional[str]:
    hwid = parsed.get("hwid") or request.headers.get("X-HWID") or None
    if hwid:
        return str(hwid).strip() or None
    return None


@app.route("/MajorLogin", methods=["POST"])
async def major_login():
    ip = get_client_ip()
    raw = await request.get_data()
    try:
        plain = decrypt_aes_cbc(raw)
    except Exception as e:
        await db.log("error", f"MajorLogin decrypt fail: {e}", ip=ip)
        return plain_reject("decrypt_fail")

    parsed = parse_login_request(plain)
    if not parsed.get("resolved"):
        await db.log(
            "warn",
            f"MajorLogin UID unresolved candidates={parsed.get('candidates')} jwt={bool(parsed.get('jwt'))}",
            ip=ip,
        )
        return plain_reject("uid_unresolved")

    uid = str(parsed.get("account_id") or "")
    hwid = resolve_hwid(parsed)
    lock_region = parsed.get("lock_region")

    allowed, reason = await whitelist_check(uid, hwid, bucket="login")
    if not allowed:
        await db.log("warn", f"MajorLogin denied: {reason}", uid=uid, ip=ip)
        return plain_reject(reason)

    upstream = pick_upstream(lock_region, "/MajorLogin")
    headers = dict(request.headers)
    headers["ReleaseVersion"] = RELEASE_VERSION
    if uid:
        headers["X-UID"] = uid
    if hwid:
        headers["X-HWID"] = hwid

    out_body = raw
    if PROTO_MODE == "pyc":
        spoofed = overwrite_device_fields(
            plain, {k: v for k, v in DEVICE_SPOOF.items() if v is not None}
        )
        if spoofed != plain:
            try:
                out_body = encrypt_aes_cbc(spoofed)
            except Exception:
                out_body = raw

    status, resp_headers, resp_body = await forward_request(
        "POST", f"{upstream}/MajorLogin", headers, out_body
    )

    # Upstream responses are PLAIN protobuf — do not AES-decrypt/re-encrypt
    relay = pick_relay_url(lock_region if isinstance(lock_region, str) else None)
    try:
        resp_body = build_login_response(
            resp_body, RELEASE_VERSION, relay_url=relay, is_get_login_data=False
        )
    except Exception as e:
        await db.log(
            "error",
            f"MajorLoginRes parse/inject fail: {e} hex={resp_body[:64].hex()}",
            uid=uid,
            ip=ip,
        )

    await db.log("info", f"MajorLogin ok uid={uid}", uid=uid, ip=ip)
    return Response(resp_body, status=status, headers=resp_headers)


@app.route("/GetLoginData", methods=["POST"])
async def get_login_data():
    ip = get_client_ip()
    raw = await request.get_data()
    try:
        plain = decrypt_aes_cbc(raw)
    except Exception:
        plain = raw

    parsed = parse_login_request(plain)
    if not parsed.get("resolved"):
        await db.log("warn", "GetLoginData UID unresolved", ip=ip)
        return plain_reject("uid_unresolved")

    uid = str(parsed.get("account_id") or "")
    hwid = resolve_hwid(parsed)
    lock_region = parsed.get("lock_region")

    allowed, reason = await whitelist_check(uid, hwid, bucket="login")
    if not allowed:
        await db.log("warn", f"GetLoginData denied: {reason}", uid=uid, ip=ip)
        return plain_reject(reason)

    upstream = pick_upstream(lock_region, "/GetLoginData")
    headers = dict(request.headers)
    headers["ReleaseVersion"] = RELEASE_VERSION
    if uid:
        headers["X-UID"] = uid
    if hwid:
        headers["X-HWID"] = hwid

    status, resp_headers, resp_body = await forward_request(
        "POST", f"{upstream}/GetLoginData", headers, raw
    )

    # Upstream responses are PLAIN protobuf
    try:
        resp_body = build_login_response(
            resp_body, RELEASE_VERSION, is_get_login_data=True
        )
        resp_body = inject_get_login_data_urls(resp_body, GIN_HOST)
    except Exception as e:
        await db.log(
            "error",
            f"GetLoginDataRes parse/inject fail: {e} hex={resp_body[:64].hex()}",
            uid=uid,
            ip=ip,
        )

    await db.log("info", f"GetLoginData ok uid={uid}", uid=uid, ip=ip)
    return Response(resp_body, status=status, headers=resp_headers)


@app.route("/proxy/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_any(subpath: str):
    ip = get_client_ip()
    uid = request.headers.get("X-UID") or request.headers.get("X-Account-Id") or ""
    hwid = request.headers.get("X-HWID") or ""

    if uid:
        allowed, reason = await whitelist_check(uid, hwid or None, bucket="proxy")
        if not allowed:
            await db.log("warn", f"proxy denied {subpath}: {reason}", uid=uid, ip=ip)
            return Response(b"Forbidden", status=403)

    region = request.headers.get("X-Region") or request.headers.get("lock_region") or ""
    upstream = pick_upstream(region, subpath)
    url = f"{upstream}/{subpath}"
    if request.query_string:
        url += "?" + request.query_string.decode()

    headers = dict(request.headers)
    headers["ReleaseVersion"] = RELEASE_VERSION
    if uid:
        headers["X-UID"] = uid

    body = await request.get_data()
    status, resp_headers, resp_body = await forward_request(request.method, url, headers, body)
    return Response(resp_body, status=status, headers=resp_headers)


@app.route("/health")
async def health():
    return jsonify({"ok": True, "ts": time.time()})


@app.route("/health/env")
async def health_env():
    """Report which DEVICE_* / RELAY_* vars are set (values withheld)."""
    device_keys = [
        "DEVICE_MODEL", "DEVICE_GPU", "DEVICE_GPU_VERSION", "DEVICE_CPU",
        "DEVICE_RAM", "DEVICE_DPI", "DEVICE_SCREEN_W", "DEVICE_SCREEN_H",
        "DEVICE_LIB_PATH", "DEVICE_APK_SIG", "DEVICE_SIGNATURE",
        "DEVICE_OS", "DEVICE_CARRIER", "DEVICE_CONNECTION", "DEVICE_ARCH",
    ]
    other_keys = [
        "AES_KEY", "AES_IV", "PROTO_MODE", "RELEASE_VERSION",
        "RELAY_URL_BR", "RELAY_URL_SG", "GIN_HOST", "STRICT_HWID",
    ]
    device = {k: ("set" if os.environ.get(k) else "missing") for k in device_keys}
    other = {k: ("set" if os.environ.get(k) else "missing") for k in other_keys}
    return jsonify({
        "ok": True,
        "proto_mode": PROTO_MODE,
        "device_spoof": device,
        "config": other,
        "device_spoof_active": any(v == "set" for v in device.values()),
    })


def mount_portal(main_app: Quart, database: Database) -> None:
    create_portal(database, app=main_app)


def ensure_self_signed_cert() -> tuple[str, str]:
    cert_file = Path("./data/cert.pem")
    key_file = Path("./data/key.pem")
    if cert_file.exists() and key_file.exists():
        return str(cert_file), str(key_file)
    cert_file.parent.mkdir(parents=True, exist_ok=True)
    import subprocess
    subprocess.check_call(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key_file), "-out", str(cert_file),
            "-days", "3650", "-nodes",
            "-subj", "/CN=ff-relay.local",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return str(cert_file), str(key_file)


async def main():
    global http_session
    validate_aes_env()
    await db.connect()
    await db.purge_expired()
    await db.log("info", "server starting")

    http_session = aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=False, limit=100),
        trust_env=True,
    )

    mount_portal(app, db)

    cfg = Config()
    cfg.bind = [f"{HOST}:{PORT}"]
    cfg.accesslog = "-"
    cfg.errorlog = "-"

    use_tls = True
    if CERT_PATH and KEY_PATH and Path(CERT_PATH).exists() and Path(KEY_PATH).exists():
        cfg.certfile = CERT_PATH
        cfg.keyfile = KEY_PATH
    else:
        try:
            cert, key = ensure_self_signed_cert()
            cfg.certfile = cert
            cfg.keyfile = key
        except Exception as e:
            print(f"[warn] self-signed cert generation failed ({e}), serving plain HTTP", file=sys.stderr)
            use_tls = False

    print(f"[ff-relay] listening on {HOST}:{PORT} (tls={use_tls})")

    try:
        await serve(app, cfg)
    finally:
        await http_session.close()
        await db.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
