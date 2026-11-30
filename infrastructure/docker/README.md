# Local infrastructure

`docker compose up -d` from the repository root starts PostgreSQL 16, Redis 7, NATS with JetStream, and MinIO. Ports are published on `127.0.0.1`.

The Postgres image runs every SQL file in `postgres/migrations` on first volume creation only. `docker compose down -v` deletes that volume. Apply a later file with `psql` when the volume already exists. `0002_user_sessions.sql` adds human session storage.

MinIO's own images are no longer published for anonymous download. Compose uses `cgr.dev/chainguard/minio` and `cgr.dev/chainguard/minio-client`. The server runs as uid 65532, and `minio-perms` gives that user the data volume. The client image has no shell, so bucket creation is one `mc mb --ignore-existing` command that Compose restarts until MinIO answers.

Every image in `docker-compose.yml` is pinned by digest, including the Chainguard MinIO images. Apply `0004_app_role_rls.sql` on an existing volume before pointing processes at `agentshield_app`.

## Application images

`docker compose --profile app up -d --build` also builds and runs the five application services. The Dockerfiles take the repository root as their build context:

| Image | Dockerfile | Base | Runs as |
| --- | --- | --- | --- |
| gateway | `runtime/gateway/Dockerfile`, target `gateway` | distroless static | `nonroot` (65532) |
| event-relay | `runtime/gateway/Dockerfile`, target `event-relay` | distroless static | `nonroot` (65532) |
| control-plane | `apps/control-plane/Dockerfile` | `node:22-alpine` | `node` (1000) |
| dashboard | `apps/dashboard/Dockerfile` | `node:22-alpine`, Next.js standalone output | `node` (1000) |
| intelligence | `apps/intelligence-engine/Dockerfile` | `python:3.12-slim`, standard library only | 10001 |

Base images are pinned by digest. Builds are multi-stage, so compilers and dev dependencies stay out of the final image. Go binaries are static and stripped, and the Node images carry production dependencies only. npm install scripts are off. Each image has a `HEALTHCHECK`, and distroless images, which have no shell, check themselves with `gateway healthcheck` and `event-relay healthcheck`.

Compose also runs them with a read-only root filesystem, `no-new-privileges`, and every Linux capability dropped. Inside the network they reach each other by service name. Published ports stay on loopback.

Kubernetes manifests are in `../kubernetes`. The dev overlay mounts these same migration files through `postgres/kustomization.yaml`.
