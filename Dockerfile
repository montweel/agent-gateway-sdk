# syntax=docker/dockerfile:1.7
#
# Mont Agent Gateway: standalone no-code proxy + admin console.
#
#   docker run -d --name mont \
#     -p 8080:8080 -p 127.0.0.1:3000:3000 \
#     -v mont-data:/data -v mont-anchor:/home/node/.montweel \
#     ghcr.io/montweel/agent-gateway:latest
#
# Agents call  http://<host>:8080/api/...      Admin console  http://127.0.0.1:3000/agent-admin/
# Everything that must survive a restart (logs.db + WAL, rules.json, config.json, mont-state.json)
# lives in the /data volume.
#
# Base image: Debian trixie-slim (glibc 2.41). The `sqlite3` driver is a native addon; glibc prebuilt
# binaries are the best-supported path, so this avoids musl/Alpine surprises on amd64 and arm64.
# Not bookworm: its glibc 2.36 is too old for the prebuilt sqlite3 6 addon, which needs 2.38.

# ---------------------------------------------------------------------------
# 1. build: compile the gateway (tsc) and the React dashboard (vite).
#    Output is plain JS/HTML, so it runs once on the build machine's own CPU even for
#    multi-arch images (no slow QEMU emulation for this stage).
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:22-trixie-slim AS build
WORKDIR /app

COPY package.json package-lock.json ./
# --ignore-scripts: only the TypeScript compiler is needed here; the native sqlite3 addon is built in `deps`.
RUN npm ci --ignore-scripts --no-audit --no-fund

COPY dashboard/package.json dashboard/package-lock.json ./dashboard/
RUN npm --prefix dashboard ci --no-audit --no-fund

COPY tsconfig.json ./
COPY src ./src
COPY dashboard ./dashboard
RUN npm run build:all

# ---------------------------------------------------------------------------
# 2. deps: production dependencies for the TARGET platform (sqlite3 native addon).
#    The full trixie image already has python3/make/g++ in case no prebuilt binary matches.
# ---------------------------------------------------------------------------
FROM node:22-trixie AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# ---------------------------------------------------------------------------
# 3. runtime: production files only, non-root, data on a volume.
# ---------------------------------------------------------------------------
FROM node:22-trixie-slim AS runtime

LABEL org.opencontainers.image.title="Mont Agent Gateway" \
      org.opencontainers.image.description="Access control, approvals and audit trail for AI agents calling your APIs and MCP tools." \
      org.opencontainers.image.source="https://github.com/montweel/agent-gateway-sdk" \
      org.opencontainers.image.url="https://montweel.com" \
      io.modelcontextprotocol.server.name="io.github.montweel/agent-gateway-sdk"

# tini runs as PID 1 and forwards SIGTERM so the gateway closes SQLite cleanly (WAL checkpoint, ledger sealed).
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini \
 && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    # Bind on all interfaces INSIDE the container. Restrict exposure with the published ports
    # (docker-compose.yml publishes the admin console on 127.0.0.1 only).
    HOST=0.0.0.0 \
    PORT=8080 \
    ADMIN_HOST=0.0.0.0 \
    ADMIN_PORT=3000

# Application files stay root-owned (read-only for the app user).
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
# An addon that does not load on this base image must fail the build, not the first start.
RUN ["node", "-e", "require('sqlite3')"]
COPY --from=build /app/dist ./dist
COPY --from=build /app/dashboard/dist ./dashboard/dist
COPY package.json README.md TERMS.md ./

# Writable state: /data (database, rules, config) and the license install anchor.
RUN mkdir -p /data /home/node/.montweel \
 && chown node:node /data /home/node/.montweel

USER node
# Working directory = data folder, so even a custom `command:` without --data-dir keeps state in /data.
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080 3000

# Admin API auth status: public, tiny, and it only answers 200 once the SQLite database is ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.ADMIN_PORT||3000)+'/api/agent-admin/auth/status').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]

ENTRYPOINT ["/usr/bin/tini", "--", "node", "/app/dist/cli.js"]
CMD ["start", "--data-dir", "/data"]
