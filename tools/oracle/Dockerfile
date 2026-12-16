FROM python:3.13.9-slim-bookworm@sha256:b685a4fa58bb19d1814d78a1ec0f0208f351452724f78b20212c984d6e124a34 AS build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
ARG IRRD_ORACLE_VERSION=4.5.4
ARG IRRD_ORACLE_REVISION=8e8080dab744a348b7d0e6efcb53f403301dd075
COPY oracle_release.py /tmp/oracle_release.py
RUN python -m venv /opt/irrd \
    && /opt/irrd/bin/pip install --no-cache-dir "$(python /tmp/oracle_release.py)"

FROM python:3.13.9-slim-bookworm@sha256:b685a4fa58bb19d1814d78a1ec0f0208f351452724f78b20212c984d6e124a34
ARG IRRD_ORACLE_VERSION=4.5.4
ARG IRRD_ORACLE_REVISION=8e8080dab744a348b7d0e6efcb53f403301dd075
LABEL org.opencontainers.image.source="https://github.com/irrdnet/irrd" \
      org.opencontainers.image.revision="$IRRD_ORACLE_REVISION" \
      org.opencontainers.image.version="$IRRD_ORACLE_VERSION"
RUN apt-get update && apt-get install -y --no-install-recommends gnupg \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system irrd \
    && useradd --system --gid irrd --home-dir /var/lib/irrd --create-home irrd \
    && install -d -m 0700 -o irrd -g irrd /var/lib/irrd/gnupg
COPY --from=build /opt/irrd /opt/irrd
COPY irrd.yaml /etc/irrd.yaml
ENV PATH="/opt/irrd/bin:${PATH}" PYTHONUNBUFFERED=1
USER irrd
WORKDIR /var/lib/irrd
