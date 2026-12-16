FROM debian@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends exim4-daemon-light python3 python3-bcrypt python3-cryptography openssl && mkdir -m 0700 /scratch && chown Debian-exim:Debian-exim /scratch
USER Debian-exim
WORKDIR /scratch
