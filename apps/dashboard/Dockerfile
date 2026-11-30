# Dashboard. Build from the repository root:
#   docker build -f apps/dashboard/Dockerfile -t agentshield/dashboard .
#
# Next.js standalone output: the server and only the files it traces.
# Runs as the unprivileged "node" user. CONTROL_PLANE_URL is read at runtime.

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/control-plane/package.json apps/control-plane/
COPY apps/dashboard/package.json apps/dashboard/
COPY sdk/typescript/package.json sdk/typescript/
RUN npm ci --workspace @agentshield/dashboard --include-workspace-root=false --no-audit --no-fund
COPY apps/dashboard/ apps/dashboard/
ENV NEXT_TELEMETRY_DISABLED=1 NEXT_OUTPUT=standalone
RUN npm run build --workspace @agentshield/dashboard

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
COPY --from=build --chown=root:root /app/apps/dashboard/.next/standalone ./
COPY --from=build --chown=root:root /app/apps/dashboard/.next/static ./apps/dashboard/.next/static
EXPOSE 3000
USER node
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "apps/dashboard/server.js"]
