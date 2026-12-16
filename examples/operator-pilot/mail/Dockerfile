FROM debian@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4
ARG MTA_UID
ARG MTA_GID
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends exim4-daemon-light ca-certificates && rm -rf /var/lib/apt/lists/* && groupmod -g "$MTA_GID" Debian-exim && usermod -u "$MTA_UID" -g "$MTA_GID" Debian-exim && install -d -m0700 -o Debian-exim -g Debian-exim /mail && chmod 0755 /usr/sbin/exim4
USER Debian-exim
WORKDIR /mail
