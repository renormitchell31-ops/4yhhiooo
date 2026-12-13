# PTESG v1.5 public read-only scanner.
# Stdlib only (no pip / no third-party deps). Non-root. Zero keys, zero wallet-connect.
FROM python:3.12-slim-bookworm

WORKDIR /app
COPY . /app

ENV PYTHONDONTWRITEBYTECODE=1

USER nobody
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=4)"]

CMD ["python3", "guard.py", "serve", "--host", "0.0.0.0", "--port", "8787", "--allow-remote"]
