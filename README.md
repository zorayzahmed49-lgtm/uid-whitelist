# Free Fire UID-Whitelist Relay + Portal

Single-process async relay that gates Free Fire login/proxy traffic by UID whitelist, with a small registration/bind API and basic-auth admin dashboard.

- **Public port only**: Hypercorn on `$PORT` (default 8000), TLS self-signed if no cert provided.
- **Portal**: `/api/*` and `/admin` are mounted on the same app (single public port).
- **Storage**: SQLite (`./data.db` / `$DB_PATH`), auto-migrated, WAL mode.
- **Crypto**: AES-CBC via env `AES_KEY` / `AES_IV` (required at boot).
- **Protobuf**: `PROTO_MODE=raw` (byte-level) or `pyc` (drop real `LoginRes_pb2.py` etc. into `./proto/`).

## Architecture

```
Client ──TLS──▶ :$PORT  (server.py)
                   │
                   ├─ POST /MajorLogin      ──AES decrypt──▶ whitelist ──▶ upstream
                   ├─ POST /GetLoginData
                   ├─ ANY  /proxy/*
                   │
                   └─ portal routes (/api/*, /admin)
```

`ReleaseVersion` is forced to `OB56`. Login denials return AES-encrypted MajorLoginRes-shaped bodies.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # AES_KEY is required
mkdir -p data proto captures
python server.py
```

```bash
curl -k -X POST https://127.0.0.1:8000/api/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"secret12"}'
```

## Rate limits

| Bucket | Default |
|--------|---------|
| login (`/MajorLogin`, `/GetLoginData`) | 10 / min / UID |
| proxy (`/proxy/*`) | 600 / min / UID |

## Known limitations

- **Railway TCP proxy has no client IP.** `X-Forwarded-For` is often missing or shared; IP-drift and same-/24 checks are weaker on Railway TCP. Prefer platforms that pass the real remote address, or terminate TLS at an edge that injects `X-Forwarded-For`.
- **`PROTO_MODE=pyc` needs real protos from the current APK.** Drop matching `LoginRes_pb2.py` / `LoginResNew_pb2.py` into `./proto/`. Without them the server falls back to `raw` byte walking.
- **AES key rotates with game builds.** Set `AES_KEY` / `AES_IV` from the current client; the process **exits at boot** if `AES_KEY` is unset.
- **UID resolution requires a JWT match** (or an explicit JWT claim). Payload-only numeric guesses are rejected and logged as `uid_unresolved`.

## Deploy – Railway

1. Deploy from this GitHub repo
2. Volume at `/app/data`
3. Env from `.env.example` (`ADMIN_PASS`, `AES_KEY`, `AES_IV`, `DB_PATH=/app/data/data.db`)
4. TCP proxy if client needs raw TLS on the port

## Deploy – Wispbyte

Startup: `python server.py` · Set `SERVER_PORT` · Persistent disk for SQLite · Same env vars
