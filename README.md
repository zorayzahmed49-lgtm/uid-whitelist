# Free Fire UID-Whitelist Relay + Portal

Single-process async relay that gates Free Fire login/proxy traffic by UID whitelist, with a small registration/bind API and basic-auth admin dashboard.

- **Public port only**: Hypercorn on `$PORT` (default 8000), TLS self-signed if no cert provided.
- **Portal**: `/api/*` and `/admin` are mounted on the same app (single public port).
- **Storage**: SQLite (`./data.db` / `$DB_PATH`), auto-migrated.
- **Crypto**: AES-CBC via env `AES_KEY` / `AES_IV`.
- **Protobuf**: `PROTO_MODE=raw` (byte-level) or `pyc` (drop real `LoginRes_pb2.py` etc. into `./proto/`).

## Architecture

```
Client ──TLS──▶ :$PORT  (server.py)
                   │
                   ├─ POST /MajorLogin      ──AES decrypt──▶ whitelist ──▶ upstream (loginbp / region)
                   ├─ POST /GetLoginData
                   ├─ ANY  /proxy/*
                   │
                   └─ portal routes (/api/*, /admin)
                         ├─ POST /api/register
                         ├─ POST /api/bind
                         ├─ GET  /api/auth-by-ip
                         ├─ POST /api/heartbeat
                         └─ GET  /admin  (basic auth)
```

Upstreams (chosen by `lock_region` from JWT or header):

| Region | Host |
|--------|------|
| ind    | client.ind.freefiremobile.com |
| else   | client.us.freefiremobile.com |
| login  | loginbp.ggblueshark.com |

`ReleaseVersion` is forced to `OB56` (or `$RELEASE_VERSION`) on every forward. `X-UID` is set when known.

## Quick start (local)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
mkdir -p data proto captures
python server.py
```

Relay + portal: `https://127.0.0.1:8000` (self-signed)

```bash
curl -k -X POST https://127.0.0.1:8000/api/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"secret12"}'
```

## PROTO_MODE

- **raw** (default): pure-Python field walk. No compiled protos required.
- **pyc**: drop `LoginRes_pb2.py` into `./proto/` and set `PROTO_MODE=pyc`.

```bash
python tools/import_capture.py --hex '<hex>' --name major_ob56 --decrypt
```

## Security

- 1 device per UID / 1 UID per user
- 30-day bind (`BIND_DAYS`)
- Rate limit 10/min per UID
- IP /24 drift throttle
- Blacklist + admin basic-auth

## Docker

```bash
docker build -t ff-relay .
docker run -d -p 8000:8000 -e ADMIN_PASS=strong -v $(pwd)/data:/app/data ff-relay
```

## Railway

1. Deploy from this GitHub repo
2. Volume at `/app/data`
3. Env from `.env.example` (`ADMIN_PASS`, `AES_KEY`, `AES_IV`, `DB_PATH=/app/data/data.db`)
4. TCP proxy if client needs raw TLS on the port

## Wispbyte

Startup: `python server.py`  ·  Set `SERVER_PORT`  ·  Persistent disk for SQLite  ·  Same env vars

## Client

Point emulator at `host:port`. Drop real OB56 protos into `./proto/` only for `PROTO_MODE=pyc`.
