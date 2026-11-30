# Intelligence engine. Build from the repository root:
#   docker build -f apps/intelligence-engine/Dockerfile -t agentshield/intelligence .
#
# Standard library only, so there is nothing to install. Runs as uid 10001.

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app INTELLIGENCE_HTTP_ADDR=0.0.0.0:8082 INTELLIGENCE_METRICS_ADDR=0.0.0.0:9082
WORKDIR /app
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin intelligence
COPY --chown=root:root apps/intelligence-engine/agentshield_intelligence ./agentshield_intelligence
EXPOSE 8082 9082
USER 10001
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-I", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8082/health/ready', timeout=2).status == 200 else 1)"]
CMD ["python", "-m", "agentshield_intelligence"]
