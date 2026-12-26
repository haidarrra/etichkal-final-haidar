FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Jalankan sebagai non-root, tanpa shell login.
RUN groupadd --system docsentinel \
    && useradd --system --gid docsentinel --home-dir /app \
       --shell /usr/sbin/nologin docsentinel

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
# Modul IOC/skor murni dipakai web untuk defang dan hitung ulang skor;
# parser berat tetap hanya ada di image analyzer terpisah.
COPY analyzer/__init__.py analyzer/types.py analyzer/ioc.py analyzer/scoring.py ./analyzer/
COPY analyzer/rules ./analyzer/rules

RUN mkdir -p /data /quarantine \
    && chown -R docsentinel:docsentinel /app /data /quarantine

USER docsentinel

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --workers 1 --no-server-header"]
