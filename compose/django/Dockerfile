# syntax=docker/dockerfile:1
#
# Two targets from one build:
#   runtime  — Django web, AI worker, beat (no JVM)
#   analyzer — runtime + JRE 17 + JADX; runs the `analysis` Celery queue
#
# JADX needs 64-bit Java 11+. Bookworm ships openjdk-17-jre-headless.

FROM python:3.12-slim-bookworm AS builder
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libffi-dev \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt requirements-dev.txt ./
# Dev wheels are built too so the runtime image can install them without a
# compiler; the runtime stage decides whether to actually install them.
RUN pip wheel --wheel-dir /wheels -r requirements.txt \
    && pip wheel --wheel-dir /wheels -r requirements-dev.txt

# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
        # WeasyPrint runtime
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core shared-mime-info \
        # androguard's apk signature parsing shells out to nothing, but zip tools help debugging
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 appuser
COPY --from=builder /wheels /wheels
COPY requirements.txt requirements-dev.txt ./
# INSTALL_DEV=1 adds pytest and the linters, so `docker compose run web pytest`
# works without a pip install on every invocation. Off by default to keep the
# production image free of test tooling.
ARG INSTALL_DEV=0
RUN pip install --no-index --find-links=/wheels -r requirements.txt \
    && if [ "$INSTALL_DEV" = "1" ]; then \
         pip install --no-index --find-links=/wheels -r requirements-dev.txt; \
       fi \
    && rm -rf /wheels
COPY --chown=appuser:appuser . .
RUN sed -i 's/\r$//' compose/django/*.sh && chmod +x compose/django/*.sh \
    && mkdir -p /app/var /app/staticfiles \
    && chown -R appuser:appuser /app/var /app/staticfiles
USER appuser
EXPOSE 8000
ENTRYPOINT ["/app/compose/django/entrypoint.sh"]
CMD ["/app/compose/django/start-web.sh"]

# ---------------------------------------------------------------------------
FROM runtime AS analyzer
USER root
ARG JADX_VERSION=1.5.6
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jre-headless curl unzip \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/jadx.zip \
        "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
    && mkdir -p /opt/jadx && unzip -q /tmp/jadx.zip -d /opt/jadx && rm /tmp/jadx.zip \
    && chmod +x /opt/jadx/bin/jadx && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && apt-get purge -y curl unzip && apt-get autoremove -y
ENV JADX_BIN=/usr/local/bin/jadx
USER appuser
CMD ["/app/compose/django/start-worker.sh", "analysis"]
