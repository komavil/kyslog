# kyslog — serveur syslog (réception UDP/TCP, SQLite FTS5, API FastAPI + SPA). Déploiement : deploiement/installer.sh
# images de base épinglées par empreinte (tag@sha256) ; Dependabot (.github/dependabot.yml) propose les mises à jour
FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017
ARG VERSION=dev
LABEL org.opencontainers.image.title="kyslog" \
      org.opencontainers.image.description="Self-hosted syslog server with a web UI" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/komavil/kyslog" \
      org.opencontainers.image.vendor="Gregory Roche"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 TZ=Europe/Paris

WORKDIR /app
# libnfs : destination NFS des sauvegardes de l'application, sans montage ni droit root
RUN apt-get update && apt-get install -y --no-install-recommends libnfs13 && rm -rf /var/lib/apt/lists/*
COPY site/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY site/app/ /app/app/
# console de secours : docker exec kyslog kyslog-ctl reset-admin | enroll-code [--new] | version
RUN printf '#!/bin/sh\ncd /app && exec python -m app.ctl "$@"\n' > /usr/local/bin/kyslog-ctl && chmod 755 /usr/local/bin/kyslog-ctl

RUN groupadd -g 1000 kyslog && useradd -u 1000 -g 1000 -M -d /tmp -s /usr/sbin/nologin kyslog \
 && mkdir -p /data && chown 1000:1000 /data
USER 1000:1000

# 8080 = API/SPA ; 5514 udp/tcp = syslog (publié en 514 sur l'hôte)
EXPOSE 8080 5514/udp 5514/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health', timeout=4)" || exit 1

# Un seul worker : les écoutes syslog, la file d'insertion et le direct (SSE) vivent dans le processus.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header"]
