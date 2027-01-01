FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser . .

RUN mkdir -p /app/data /app/captures /app/proto \
    && chown -R appuser:appuser /app

USER appuser

ENV PORT=8000 \
    HOST=0.0.0.0 \
    DB_PATH=/app/data/data.db \
    PROTO_MODE=raw \
    PYTHONUNBUFFERED=1

EXPOSE 8000

VOLUME ["/app/data"]

CMD ["python", "server.py"]
