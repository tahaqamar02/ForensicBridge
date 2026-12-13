# Offline local fallback. Build with scripts/build-docker-local-cache.sh.
FROM python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
WORKDIR /opt/forensicbridge
COPY site-packages/ /usr/local/lib/python3.12/site-packages/
COPY backend/ ./backend/
COPY frontend-dist/ ./frontend/dist/
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/opt/forensicbridge/backend FORENSICBRIDGE_UI_DIR=/opt/forensicbridge/frontend/dist
ENTRYPOINT ["python", "-m", "forensicbridge.docker_entrypoint"]
