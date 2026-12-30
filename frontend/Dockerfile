# FreeSDN Frontend Dockerfile
# Node LTS build; patched Alpine production runtime
# Multi-stage build for development and production

# ============================================
# Stage 1: Base Node image (Trixie)
# ============================================
# Release policy: stay on Node 24 LTS; qualify LTS major migrations explicitly.
FROM node:24.22.2-trixie-slim@sha256:0820eaa85e07d0490446dd01d14707e17e6108a36988cf374899cd057eb3812d AS base
# npm (and pnpm) come from registry tarballs pinned by sha256, so a build never takes
# whatever the registry serves that day (SORT bug 143); a bump changes URL and checksum.
ADD --checksum=sha256:07fecbf753e2c3bc10ebeb3e9ed8738f6a0cc1292998b79e2e9f1dd2a5525e0c \
    https://registry.npmjs.org/npm/-/npm-12.2.2.tgz /tmp/npm.tgz
RUN npm install -g /tmp/npm.tgz && rm /tmp/npm.tgz
WORKDIR /app

# ============================================
# Stage 2: Development image
# ============================================
FROM base AS development

# Install the LOCKED dependency set (.npmrc carries legacy-peer-deps=true - see
# that file). `npm install` could re-resolve ranges at build time and pull a
# release no review or 72-hour hold had seen; `npm ci` installs the lock or fails.
COPY package.json package-lock.json* .npmrc* ./
RUN npm ci --legacy-peer-deps

# Copy source code
COPY . .

EXPOSE 5173

# Start development server
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]

# ============================================
# Stage 3: Build stage
# ============================================
FROM base AS builder

# Prevent tsc OOM during build (305k LOC codebase)
ENV NODE_OPTIONS="--max-old-space-size=4096"

# Install dependencies. --legacy-peer-deps (also in .npmrc) because
# openapi-typescript@7.x peer-pins typescript@^5.x while the project tracks
# typescript@^6; the lockfile is resolved under that flag, so a bare `npm ci`
# fails ERESOLVE. Copy .npmrc first so it's honored at install time.
COPY package.json package-lock.json* .npmrc* ./
RUN npm ci --legacy-peer-deps

# Copy source code
COPY . .

# Build the application
RUN npm run build

# Rebuild the released Caddy source with a patched Go toolchain and dependency
# graph. apk upgrade cannot replace libraries compiled into the upstream binary.
# go.sum verifies downloaded modules; -mod=readonly forbids resolution at build.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS caddy-builder
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /build
COPY caddy-build/go.mod caddy-build/go.sum ./
RUN go mod download && go mod verify
COPY caddy-build/ ./
# The installer sets -p=1 here on a machine with little free memory: one compiler at a time.
ARG GOFLAGS
# Caddy 2.11.9 builds against its own CEL release (cel.dev/cel-go), so the
# 2.11.4 celmatcher.go compatibility patch and its private vendor tree are gone:
# the shipped source is the released, checksum-verified module graph unmodified.
RUN go test -mod=readonly . \
    && go build -mod=readonly -trimpath \
       -ldflags="-s -w -X github.com/caddyserver/caddy/v2.CustomVersion=v2.11.9-freesdn" \
       -o /usr/bin/caddy .

# ============================================
# Stage 4: Production image with Nginx (Alpine)
# Uses the official NGINX stable branch with current Alpine security patches.
# Keep the explicit patch version aligned with the upstream stable/security
# advisories and the HA proxy default; do not silently switch release channels.
# Non-root 'nginx' user for security hardening.
# ============================================
# The patched Alpine variant avoids Debian media/system packages that have
# unresolved advisories. Preserve UID/GID 999 for existing Compose tmpfs mounts.
FROM nginx:1.30.7-alpine@sha256:caf4e1e032a20f9c3c5e28fc7f25ffd768ad8677b4975c54193075997b3a97e3 AS production
# install.sh sets this to the FreeSDN version: each release re-runs the upgrade.
ARG FREESDN_OS_REFRESH
RUN apk upgrade --no-cache && apk add --no-cache curl \
    && deluser nginx \
    && delgroup ping \
    && addgroup -S -g 999 nginx \
    && adduser -S -D -H -u 999 -G nginx nginx

# Prepare for non-root operation.
# The nginx.org package creates a 'nginx' user/group automatically.
# We disable the 'user' directive (not needed when master runs as
# non-root) and fix directory ownership so nginx can write temp
# files, PID, and serve content.
RUN sed -i 's/^user  nginx;/# user directive disabled - running as non-root/' /etc/nginx/nginx.conf \
    && mkdir -p /var/cache/nginx/client_temp /var/cache/nginx/proxy_temp \
       /var/cache/nginx/fastcgi_temp /var/cache/nginx/uwsgi_temp \
       /var/cache/nginx/scgi_temp /etc/nginx/ssl \
    && chown -R nginx:nginx /var/cache/nginx /var/log/nginx /usr/share/nginx/html /etc/nginx/ssl \
    && touch /run/nginx.pid && chown nginx:nginx /run/nginx.pid

# Copy nginx config templates (entrypoint selects based on SSL_MODE)
COPY nginx/http-only.conf /etc/nginx/templates/http-only.conf
COPY nginx/ssl.conf /etc/nginx/templates/ssl.conf
COPY nginx/docker-entrypoint.sh /docker-entrypoint.sh

# Default config (overridden by entrypoint at runtime)
COPY nginx.conf /etc/nginx/conf.d/default.conf

# Copy built assets
COPY --from=builder --chown=nginx:nginx /app/dist /usr/share/nginx/html

# Fix line endings (Windows → Unix) and make entrypoint executable
RUN sed -i 's/\r$//' /docker-entrypoint.sh /etc/nginx/templates/*.conf \
    && chmod +x /docker-entrypoint.sh \
    && chown nginx:nginx /etc/nginx/conf.d/default.conf

USER nginx

EXPOSE 8080 8443

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]

# ============================================
# Stage 5: Caddy edge (DEFAULT production edge)
# ============================================
# Reuses the `builder` stage's compiled SPA and serves it through Caddy, which
# also reverse-proxies /api (HTTP + WebSocket + streams) and manages TLS
# automatically (see ./Caddyfile). This single image replaces the nginx
# `production` stage + the certbot container + the cert scripts. The nginx
# stage above is retained as an opt-in escape hatch (`nginx` compose profile)
# for shops that standardize on nginx / terminate TLS upstream.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS caddy

# Apply the latest Alpine security patches (openssl libcrypto3/libssl3, etc.) on
# top of the pinned caddy base, so a freshly built edge image picks up CVE fixes
# even before caddy ships a new tag. Replace its compiled binary with the
# versioned, checksum-locked build above; see caddy-build/README.md.
# install.sh sets this to the FreeSDN version: each release re-runs the upgrade.
ARG FREESDN_OS_REFRESH
RUN apk upgrade --no-cache
COPY --from=caddy-builder /usr/bin/caddy /usr/bin/caddy
COPY caddy-build/LICENSE /usr/share/licenses/caddy/LICENSE
COPY caddy-build/NOTICE /usr/share/licenses/caddy/NOTICE

# Built SPA assets (fingerprinted) served from /srv.
COPY --from=builder /app/dist /srv
# Edge config (env-driven; TLS follows CADDY_SITE_ADDRESS).
COPY Caddyfile /etc/caddy/Caddyfile

# Caddy validates its own config on start; fail fast on a bad Caddyfile.
RUN caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile

EXPOSE 80 443

# The official caddy image's entrypoint runs `caddy run` with this config.
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
