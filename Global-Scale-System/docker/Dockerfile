FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/services

RUN apt-get update \
    && apt-get install -y --no-install-recommends nfs-common ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services /app/services
COPY web /app/web
COPY docker/app-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080 8443
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
