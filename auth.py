"""Auth helpers: password hashing, API keys, rate limiting, IP checks."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections import defaultdict
from typing import Optional

# bucket -> uid -> list of timestamps
_rate_buckets: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
RATE_WINDOW = 60.0
_last_prune = 0.0
PRUNE_INTERVAL = 120.0

LOGIN_LIMIT = int(os.environ.get("RATE_LIMIT_LOGIN", "10"))
PROXY_LIMIT = int(os.environ.get("RATE_LIMIT_PROXY", "600"))

# IP drift: uid -> (last_net, drift_count, window_start)
_ip_state: dict[str, tuple[str, int, float]] = {}
MAX_IP_DRIFT = int(os.environ.get("MAX_IP_DRIFT", "5"))
IP_DRIFT_WINDOW = float(os.environ.get("IP_DRIFT_WINDOW", str(24 * 3600)))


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


def _prune_buckets(now: float) -> None:
    global _last_prune
    if now - _last_prune < PRUNE_INTERVAL:
        return
    _last_prune = now
    empty_buckets: list[str] = []
    for bucket, uids in _rate_buckets.items():
        dead: list[str] = []
        for uid, times in uids.items():
            uids[uid] = [t for t in times if now - t < RATE_WINDOW]
            if not uids[uid]:
                dead.append(uid)
        for uid in dead:
            del uids[uid]
        if not uids:
            empty_buckets.append(bucket)
    for b in empty_buckets:
        del _rate_buckets[b]


def check_rate_limit(uid: str, bucket: str = "login", limit: int | None = None) -> bool:
    """
    Return True if under limit for this uid+bucket.
    bucket: "login" (default 10/min) or "proxy" (default 600/min).
    """
    if limit is None:
        limit = LOGIN_LIMIT if bucket == "login" else PROXY_LIMIT
    now = time.time()
    _prune_buckets(now)
    times = _rate_buckets[bucket][uid]
    times[:] = [t for t in times if now - t < RATE_WINDOW]
    if len(times) >= limit:
        return False
    times.append(now)
    return True


def ip_to_net24(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3])
    return ip


def check_ip_drift(uid: str, ip: str) -> bool:
    """
    Allow same /24 freely. Count distinct /24 changes within a rolling window.
    Window resets after IP_DRIFT_WINDOW seconds (default 24h).
    """
    net = ip_to_net24(ip)
    now = time.time()
    state = _ip_state.get(uid)
    if state is None:
        _ip_state[uid] = (net, 0, now)
        return True
    last_net, count, window_start = state
    if now - window_start > IP_DRIFT_WINDOW:
        _ip_state[uid] = (net, 0, now)
        return True
    if last_net == net:
        return True
    count += 1
    _ip_state[uid] = (net, count, window_start)
    return count <= MAX_IP_DRIFT


def reset_ip_drift(uid: str) -> None:
    _ip_state.pop(uid, None)


def same_net24(ip1: str, ip2: str) -> bool:
    return ip_to_net24(ip1) == ip_to_net24(ip2)
