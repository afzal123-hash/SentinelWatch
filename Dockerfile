# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# SentinelWatch frontend (React SPA + Express 4 server) - multi-stage image
#
#   Build stage : node 22, npm ci (lockfile-exact), vite + esbuild production build
#   Runtime     : node 22 alpine, production-only deps, non-root user
#
# Build:
#   docker build -t sentinelwatch-frontend .
# ---------------------------------------------------------------------------

FROM node:22-alpine AS build
WORKDIR /app

# Install dependencies from lockfile for reproducible builds.
COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

# ---------------------------------------------------------------------------

FROM node:22-alpine AS runtime

ENV NODE_ENV=production
ENV PORT=3000

RUN addgroup -S app && adduser -S -G app app

WORKDIR /app

# Production-only dependencies. The bundled server.cjs only requires
# express/dotenv/@google/genai at runtime (vite is lazy-loaded in dev only).
COPY --from=build /app/package.json /app/package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Bundled SPA assets + server bundle from the build stage.
COPY --from=build /app/dist ./dist

RUN chown -R app:app /app

USER app

EXPOSE 3000

CMD ["node", "dist/server.cjs"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD-SHELL "wget -q -O /dev/null http://127.0.0.1:3000/api/health || exit 1"
