"""Auth helpers: password hashing, API keys, rate limiting, IP checks."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections import defaultdict
from typing import Optional

# In-memory rate limit: uid -> list of timestamps
_rate_buckets: dict[str, list[float]] = defaultdict(list)
RATE_LIMIT = int(os.environ.get("RATE_LIMIT_PER_MIN", "10"))
RATE_WINDOW = 60.0

# IP drift tracking: uid -> last /24
_ip_last_net: dict[str, str] = {}
_ip_drift_count: dict[str, int] = defaultdict(int)
MAX_IP_DRIFT = int(os.environ.get("MAX_IP_DRIFT", "5"))


def hash_password(password: str, salt: Optional[str] = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, hashed = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
        return hmac.compare_digest(dk.hex(), hashed)
    except Exception:
        return False


def generate_api_key() -> str:
    return secrets.token_urlsafe(32)


def check_rate_limit(uid: str) -> bool:
    """Return True if under limit, False if exceeded."""
    now = time.time()
    bucket = _rate_buckets[uid]
    # prune old
    _rate_buckets[uid] = [t for t in bucket if now - t < RATE_WINDOW]
    if len(_rate_buckets[uid]) >= RATE_LIMIT:
        return False
    _rate_buckets[uid].append(now)
    return True


def ip_to_net24(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3])
    # IPv6 fallback – treat full as net
    return ip


def check_ip_drift(uid: str, ip: str) -> bool:
    """
    Allow same /24 freely. Count distinct /24 changes.
    Return True if still allowed, False if too many drifts.
    """
    net = ip_to_net24(ip)
    last = _ip_last_net.get(uid)
    if last is None:
        _ip_last_net[uid] = net
        return True
    if last == net:
        return True
    _ip_drift_count[uid] += 1
    _ip_last_net[uid] = net
    return _ip_drift_count[uid] <= MAX_IP_DRIFT


def reset_ip_drift(uid: str) -> None:
    _ip_last_net.pop(uid, None)
    _ip_drift_count.pop(uid, None)


def same_net24(ip1: str, ip2: str) -> bool:
    return ip_to_net24(ip1) == ip_to_net24(ip2)
