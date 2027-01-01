"""Portal API + admin dashboard."""
from __future__ import annotations

import base64
import os
import time
from functools import wraps
from typing import Optional

from quart import (
    Quart,
    request,
    jsonify,
    Response,
    render_template_string,
)

from auth import (
    hash_password,
    generate_api_key,
    same_net24,
)
from db import Database

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "changeme")
BIND_DAYS = int(os.environ.get("BIND_DAYS", "30"))


def create_portal(db: Database, app: Optional[Quart] = None) -> Quart:
    if app is None:
        app = Quart(__name__)
        app.config["TEMPLATES_AUTO_RELOAD"] = True

    def require_basic_auth(f):
        @wraps(f)
        async def decorated(*args, **kwargs):
            auth = request.headers.get("Authorization")
            if not auth or not auth.startswith("Basic "):
                return Response(
                    "Authentication required",
                    401,
                    {"WWW-Authenticate": 'Basic realm="Admin"'},
                )
            try:
                decoded = base64.b64decode(auth[6:]).decode()
                user, passwd = decoded.split(":", 1)
            except Exception:
                return Response("Invalid auth", 401, {"WWW-Authenticate": 'Basic realm="Admin"'})
            if user != ADMIN_USER or passwd != ADMIN_PASS:
                return Response("Invalid credentials", 401, {"WWW-Authenticate": 'Basic realm="Admin"'})
            return await f(*args, **kwargs)
        return decorated

    @app.route("/api/register", methods=["POST"])
    async def register():
        data = await request.get_json(force=True, silent=True) or {}
        email = (data.get("email") or "").strip().lower()
        password = data.get("password") or ""
        if not email or not password or len(password) < 6:
            return jsonify({"ok": False, "error": "email and password (>=6) required"}), 400
        existing = await db.get_user_by_email(email)
        if existing:
            return jsonify({"ok": False, "error": "email already registered"}), 409
        api_key = generate_api_key()
        pw_hash = hash_password(password)
        try:
            uid = await db.create_user(email, pw_hash, api_key)
            await db.log("info", f"user registered: {email}", ip=request.remote_addr)
            return jsonify({"ok": True, "api_key": api_key, "user_id": uid})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 500

    @app.route("/api/bind", methods=["POST"])
    async def bind():
        data = await request.get_json(force=True, silent=True) or {}
        api_key = data.get("api_key") or ""
        uid = str(data.get("uid") or "").strip()
        hwid = str(data.get("hwid") or "").strip()
        if not api_key or not uid or not hwid:
            return jsonify({"ok": False, "error": "api_key, uid, hwid required"}), 400
        user = await db.get_user_by_api_key(api_key)
        if not user:
            return jsonify({"ok": False, "error": "invalid api_key"}), 403
        if await db.is_blacklisted(uid, hwid):
            return jsonify({"ok": False, "error": "uid/hwid blacklisted"}), 403
        expires = time.time() + BIND_DAYS * 86400
        ok = await db.bind_device(user["id"], uid, hwid, expires)
        if not ok:
            return jsonify({"ok": False, "error": "bind failed (UID already bound or user has device)"}), 409
        await db.log("info", f"bound uid={uid} hwid={hwid}", uid=uid, ip=request.remote_addr)
        return jsonify({"ok": True, "expires_at": expires, "days": BIND_DAYS})

    @app.route("/api/rebind", methods=["POST"])
    async def rebind():
        data = await request.get_json(force=True, silent=True) or {}
        api_key = data.get("api_key") or ""
        uid = str(data.get("uid") or "").strip()
        hwid = str(data.get("hwid") or "").strip()
        if not api_key or not uid or not hwid:
            return jsonify({"ok": False, "error": "api_key, uid, hwid required"}), 400
        user = await db.get_user_by_api_key(api_key)
        if not user:
            return jsonify({"ok": False, "error": "invalid api_key"}), 403
        if await db.is_blacklisted(uid, hwid):
            return jsonify({"ok": False, "error": "uid/hwid blacklisted"}), 403
        device = await db.get_device(uid)
        if device and device["user_id"] != user["id"]:
            return jsonify({"ok": False, "error": "uid owned by another account"}), 403
        if device:
            await db.unbind_uid(uid)
        expires = time.time() + BIND_DAYS * 86400
        ok = await db.bind_device(user["id"], uid, hwid, expires)
        if not ok:
            return jsonify({"ok": False, "error": "rebind failed"}), 409
        await db.log("info", f"rebound uid={uid} hwid={hwid}", uid=uid, ip=request.remote_addr)
        return jsonify({"ok": True, "expires_at": expires, "days": BIND_DAYS})

    @app.route("/api/auth-by-ip", methods=["GET"])
    async def auth_by_ip():
        uid = request.args.get("uid", "").strip()
        hwid = request.args.get("hwid", "").strip()
        client_ip = request.remote_addr or "0.0.0.0"
        if not uid or not hwid:
            return jsonify({"ok": False, "error": "uid and hwid required"}), 400
        if await db.is_blacklisted(uid, hwid):
            return jsonify({"ok": False, "error": "blacklisted"}), 403
        device = await db.get_device(uid)
        if not device:
            return jsonify({"ok": False, "error": "uid not bound"}), 403
        if device["hwid"] != hwid:
            return jsonify({"ok": False, "error": "hwid mismatch"}), 403
        if device["expires_at"] < time.time():
            return jsonify({"ok": False, "error": "expired"}), 403
        await db.update_last_seen(uid, client_ip)
        cur = await db.conn.execute(
            "SELECT id, email FROM users WHERE id = ?", (device["user_id"],)
        )
        urow = await cur.fetchone()
        user_info = dict(urow) if urow else {}
        return jsonify({
            "ok": True,
            "user": {
                "id": user_info.get("id"),
                "email": user_info.get("email"),
                "uid": uid,
                "expires_at": device["expires_at"],
            },
        })

    @app.route("/api/heartbeat", methods=["POST"])
    async def heartbeat():
        data = await request.get_json(force=True, silent=True) or {}
        uid = str(data.get("uid") or "").strip()
        hwid = str(data.get("hwid") or "").strip()
        if not uid:
            return jsonify({"ok": False}), 400
        device = await db.get_device(uid)
        if not device or (hwid and device["hwid"] != hwid):
            return jsonify({"ok": False}), 403
        if device["expires_at"] < time.time():
            return jsonify({"ok": False, "error": "expired"}), 403
        ip = request.remote_addr or "0.0.0.0"
        await db.update_last_seen(uid, ip)
        return jsonify({"ok": True, "expires_at": device["expires_at"]})

    ADMIN_HTML = """<!DOCTYPE html>
<html><head><meta charset=\"utf-8\"><title>FF Relay Admin</title>
<style>
body{font-family:system-ui,sans-serif;margin:1.5rem;background:#0f1115;color:#e6e6e6}
h1,h2{color:#7dd3fc}table{border-collapse:collapse;width:100%;margin-bottom:2rem}
th,td{border:1px solid #333;padding:.4rem .6rem;text-align:left;font-size:.9rem}
th{background:#1a1d24}tr:nth-child(even){background:#161920}
.btn{background:#2563eb;color:#fff;border:none;padding:.3rem .6rem;cursor:pointer;border-radius:4px}
.btn-danger{background:#dc2626}pre{background:#1a1d24;padding:1rem;overflow:auto;max-height:300px;font-size:.8rem}
form.inline{display:inline}
</style></head><body>
<h1>Free Fire Relay – Admin</h1>
<p>Server time: {{ now }}</p>
<h2>Users & Devices</h2>
<table><tr><th>Email</th><th>UID</th><th>HWID</th><th>Expires</th><th>Last IP</th><th>Last Seen</th><th>Actions</th></tr>
{% for u in users %}
<tr>
<td>{{ u.email }}</td><td>{{ u.uid or '-' }}</td>
<td style=\"font-size:0.75rem\">{{ u.hwid or '-' }}</td>
<td>{% if u.expires_at %}{{ expires_fmt(u.expires_at) }}{% else %}-{% endif %}</td>
<td>{{ u.last_ip or '-' }}</td>
<td>{% if u.last_seen %}{{ expires_fmt(u.last_seen) }}{% else %}-{% endif %}</td>
<td>{% if u.uid %}
<form class=\"inline\" method=\"POST\" action=\"/admin/unbind\"><input type=\"hidden\" name=\"uid\" value=\"{{ u.uid }}\"><button class=\"btn btn-danger\" type=\"submit\">Unbind</button></form>
<form class=\"inline\" method=\"POST\" action=\"/admin/blacklist\"><input type=\"hidden\" name=\"uid\" value=\"{{ u.uid }}\"><button class=\"btn btn-danger\" type=\"submit\">Blacklist</button></form>
{% endif %}</td></tr>
{% endfor %}</table>
<h2>Blacklist</h2>
<form method=\"POST\" action=\"/admin/blacklist\"><input name=\"uid\" placeholder=\"UID\" required> <input name=\"reason\" placeholder=\"Reason\"> <button class=\"btn\" type=\"submit\">Add</button></form>
<table><tr><th>UID</th><th>HWID</th><th>Reason</th><th>When</th><th></th></tr>
{% for b in blacklist %}
<tr><td>{{ b.uid }}</td><td>{{ b.hwid or '-' }}</td><td>{{ b.reason or '-' }}</td><td>{{ expires_fmt(b.created_at) }}</td>
<td><form class=\"inline\" method=\"POST\" action=\"/admin/unblacklist\"><input type=\"hidden\" name=\"uid\" value=\"{{ b.uid }}\"><button class=\"btn\" type=\"submit\">Remove</button></form></td></tr>
{% endfor %}</table>
<h2>Live Log (last 80)</h2>
<pre>{% for l in logs %}{{ expires_fmt(l.ts) }} [{{ l.level }}] {{ l.message }} uid={{ l.uid or '-' }} ip={{ l.ip or '-' }}
{% endfor %}</pre>
</body></html>"""

    def expires_fmt(ts: float) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))

    @app.route("/admin", methods=["GET"])
    @require_basic_auth
    async def admin_dashboard():
        users = await db.list_users()
        logs = await db.get_logs(80)
        cur = await db.conn.execute("SELECT * FROM blacklist ORDER BY created_at DESC")
        bl = [dict(r) for r in await cur.fetchall()]
        return await render_template_string(
            ADMIN_HTML,
            users=users,
            logs=logs,
            blacklist=bl,
            now=expires_fmt(time.time()),
            expires_fmt=expires_fmt,
        )

    @app.route("/admin/unbind", methods=["POST"])
    @require_basic_auth
    async def admin_unbind():
        form = await request.form
        uid = form.get("uid", "")
        if uid:
            await db.unbind_uid(uid)
            await db.log("warn", f"admin unbound uid={uid}")
        return Response(status=302, headers={"Location": "/admin"})

    @app.route("/admin/blacklist", methods=["POST"])
    @require_basic_auth
    async def admin_blacklist():
        form = await request.form
        uid = form.get("uid", "")
        reason = form.get("reason", "manual")
        if uid:
            await db.add_blacklist(uid, None, reason)
            await db.unbind_uid(uid)
            await db.log("warn", f"admin blacklisted uid={uid}: {reason}")
        return Response(status=302, headers={"Location": "/admin"})

    @app.route("/admin/unblacklist", methods=["POST"])
    @require_basic_auth
    async def admin_unblacklist():
        form = await request.form
        uid = form.get("uid", "")
        if uid:
            await db.remove_blacklist(uid)
            await db.log("info", f"admin removed blacklist uid={uid}")
        return Response(status=302, headers={"Location": "/admin"})

    return app
