FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TMPDIR=/tmp

# Non-root, tanpa shell login. UID/GID sama dengan image web agar volume
# database yang dibuat web dapat ditulis analyzer.
RUN groupadd --system docsentinel \
    && useradd --system --gid docsentinel --home-dir /app \
       --shell /usr/sbin/nologin docsentinel

WORKDIR /app

COPY analyzer/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY analyzer ./analyzer

RUN mkdir -p /data /quarantine \
    && chown -R docsentinel:docsentinel /app

USER docsentinel

# Worker berjalan terus; jaringan container ini internal tanpa internet.
CMD ["python", "-m", "analyzer.worker"]
