# syntax=docker/dockerfile:1
FROM python:3.14-slim-trixie AS native
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN python -m pip install --no-cache-dir certifi
COPY backend/tests/native/ ./native/
COPY docker/build_native.py .
RUN python build_native.py native /opt/tls-lab
RUN mkdir -p /opt/tls-lab/licenses/certifi && find /usr/local/lib -ipath '*/certifi*.dist-info/*license*' -type f -exec cp {} /opt/tls-lab/licenses/certifi/ \;

FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS ui
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY index.html tsconfig*.json vite.config.ts ./
COPY public/ public/
COPY src/ src/
COPY --from=native /opt/tls-lab/roots.json /tmp/roots.json
RUN npm test -- --maxWorkers=4 && VITE_LAB_CONTAINER=1 VITE_LAB_ROOTS="$(node -p 'require("/tmp/roots.json").roots.join(",")')" npm run build
RUN mkdir -p dist/notices && for dep in react react-dom scheduler; do cp "node_modules/$dep/LICENSE" "dist/notices/$dep.txt"; done

FROM python:3.14-slim-trixie AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY backend/requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt && python -m pip check
COPY --from=native /opt/tls-lab/ /opt/tls-lab/
COPY --from=ui /web/dist/ /opt/tls-lab/web/
COPY backend/app/ ./app/
COPY LICENSE /opt/tls-lab/LICENSE
RUN ldd /opt/tls-lab/client && /opt/tls-lab/client 2>&1 | grep -q INVALID_ARGUMENT_COUNT
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=20s --timeout=4s --start-period=10s --retries=3 CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2).read()"]
CMD ["python","-m","uvicorn","app.api.container_local:create_app","--factory","--host","0.0.0.0","--port","8080","--workers","1","--no-proxy-headers","--no-access-log"]

FROM runtime AS test
USER 0
RUN python -m pip install --no-cache-dir httpx
USER 10001:10001
COPY docker/test_local.py .
RUN python -m pip --version && python -m unittest test_local

FROM runtime AS final
