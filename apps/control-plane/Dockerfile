# Control plane. Build from the repository root:
#   docker build -f apps/control-plane/Dockerfile -t agentshield/control-plane .
#
# Runs as the unprivileged "node" user with production dependencies only.
# The bootstrap command is in the image:
#   docker run --rm ... agentshield/control-plane node apps/control-plane/dist/bootstrap.js

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/control-plane/package.json apps/control-plane/
COPY apps/dashboard/package.json apps/dashboard/
COPY sdk/typescript/package.json sdk/typescript/
RUN npm ci --workspace @agentshield/control-plane --include-workspace-root=false --ignore-scripts --no-audit --no-fund
COPY apps/control-plane/ apps/control-plane/
RUN npm run build --workspace @agentshield/control-plane

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/control-plane/package.json apps/control-plane/
COPY apps/dashboard/package.json apps/dashboard/
COPY sdk/typescript/package.json sdk/typescript/
# Install scripts stay off. @node-rs/argon2 ships a prebuilt musl binary as an
# optional dependency, so nothing has to compile.
RUN npm ci --workspace @agentshield/control-plane --include-workspace-root=false --omit=dev --ignore-scripts --no-audit --no-fund

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
WORKDIR /app
ENV NODE_ENV=production CONTROL_PLANE_HOST=0.0.0.0 CONTROL_PLANE_PORT=8080 CONTROL_PLANE_METRICS_ADDR=0.0.0.0:9080
COPY --from=deps --chown=root:root /app/node_modules ./node_modules
COPY --from=deps --chown=root:root /app/package.json ./package.json
COPY --from=build --chown=root:root /app/apps/control-plane/package.json ./apps/control-plane/package.json
COPY --from=build --chown=root:root /app/apps/control-plane/dist ./apps/control-plane/dist
EXPOSE 8080 9080
USER node
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8080/health/ready').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "apps/control-plane/dist/main.js"]
