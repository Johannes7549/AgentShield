# Gateway and event relay. Build from the repository root:
#   docker build -f runtime/gateway/Dockerfile --target gateway -t agentshield/gateway .
#   docker build -f runtime/gateway/Dockerfile --target event-relay -t agentshield/event-relay .
#
# Static binaries on distroless: no shell, no package manager, uid 65532.
# Each binary checks its own readiness with "<binary> healthcheck".

FROM golang:1.23-alpine@sha256:383395b794dffa5b53012a212365d40c8e37109a626ca30d6151c8348d380b5f AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
# Module files first, so dependency downloads are cached across code changes.
COPY go.work go.work.sum ./
COPY runtime/gateway/go.mod runtime/gateway/go.sum runtime/gateway/
COPY runtime/identity/go.mod runtime/identity/
COPY runtime/policy-engine/go.mod runtime/policy-engine/
RUN go mod download
COPY runtime/ runtime/
RUN go build -ldflags "-s -w" -o /out/gateway ./runtime/gateway/cmd/gateway \
 && go build -ldflags "-s -w" -o /out/event-relay ./runtime/gateway/cmd/event-relay

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS gateway
COPY --from=build /out/gateway /usr/local/bin/gateway
ENV GATEWAY_HTTP_ADDR=0.0.0.0:8081 GATEWAY_METRICS_ADDR=0.0.0.0:9081
EXPOSE 8081 9081
USER nonroot:nonroot
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 CMD ["/usr/local/bin/gateway", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/gateway"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS event-relay
COPY --from=build /out/event-relay /usr/local/bin/event-relay
ENV RELAY_HTTP_ADDR=0.0.0.0:8083
EXPOSE 8083
USER nonroot:nonroot
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 CMD ["/usr/local/bin/event-relay", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/event-relay"]
