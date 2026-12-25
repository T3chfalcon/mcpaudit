# syntax=docker/dockerfile:1
# MCPAudit container image: the CLI plus the local API and dashboard.
#
#   docker build -t mcpaudit .
#   docker run --rm -v "$PWD:/scan:ro" mcpaudit scan /scan
#   docker run --rm -e MCPAUDIT_API_TOKEN=<24+ chars> -p 127.0.0.1:8765:8765 mcpaudit
#
# Base images are pinned by tag; pin them by digest in your own registry mirror for
# fully reproducible builds (docs/INSTALLATION.md).

# ---- 1. dashboard ---------------------------------------------------------------------------
FROM node:22-slim AS dashboard
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
# vite writes to ../src/mcpaudit/api/webui
RUN mkdir -p /build/src/mcpaudit/api && npm run build

# ---- 2. Python wheel and locked dependencies ------------------------------------------------
FROM python:3.12-slim AS wheel
ARG EXTRAS=server
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN pip install uv==0.14.0
WORKDIR /build
COPY pyproject.toml uv.lock README.md ./
COPY src/ src/
COPY --from=dashboard /build/src/mcpaudit/api/webui/ src/mcpaudit/api/webui/
# Exact versions and hashes from uv.lock; the wheel itself is installed without resolving.
RUN extras=$(printf -- '--extra %s ' $(echo "$EXTRAS" | tr ',' ' ')) \
 && uv export --frozen --no-dev $extras --no-emit-project -o /build/requirements.txt \
 && uv build --wheel --out-dir /build/dist

# ---- 3. runtime -----------------------------------------------------------------------------
FROM python:3.12-slim AS runtime
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    MCPAUDIT_HOME=/data
COPY --from=wheel /build/requirements.txt /build/dist/ /tmp/install/
RUN pip install --require-hashes -r /tmp/install/requirements.txt \
 && pip install --no-deps /tmp/install/*.whl \
 && rm -rf /tmp/install \
 && useradd --uid 10001 --home-dir /data --create-home --shell /usr/sbin/nologin mcpaudit \
 && chmod 0700 /data
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8765
ENTRYPOINT ["mcpaudit"]
# Listening on 0.0.0.0 is refused unless MCPAUDIT_API_TOKEN is set (THREAT_MODEL T-11).
CMD ["serve", "--host", "0.0.0.0", "--port", "8765"]
