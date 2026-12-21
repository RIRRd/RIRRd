FROM docker.io/library/rust:1.99.1-bookworm@sha256:9181b56c2a21ab1d5e73cffe04fc762426d30aa7fac3c91141dd033f49a7fc8b AS build
WORKDIR /build
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake python3 \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY .cargo/config.toml ./.cargo/
COPY src ./src
COPY web ./web
COPY LICENSE NOTICE.md THIRD_PARTY_NOTICES.md ./
COPY licenses ./licenses
COPY tools/release/license-notices.py ./tools/release/
RUN cargo build --locked --release \
    && python3 tools/release/license-notices.py --target "$(rustc -vV | sed -n 's/^host: //p')" --output /build/THIRD_PARTY_LICENSES.txt

FROM docker.io/library/debian:12.15-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates rsync \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 rust-irrd \
    && useradd --uid 65532 --gid 65532 --home-dir /var/lib/rust-irrd \
        --no-create-home --shell /usr/sbin/nologin rust-irrd \
    && install -d -m 0755 /etc/rust-irrd \
    && install -d -m 0700 -o rust-irrd -g rust-irrd /var/lib/rust-irrd/state
COPY --from=build /build/target/release/rust-irrd /usr/local/bin/rust-irrd
COPY --from=build /build/LICENSE /build/NOTICE.md /build/THIRD_PARTY_NOTICES.md /build/THIRD_PARTY_LICENSES.txt /usr/share/licenses/rust-irrd/
COPY --from=build /build/licenses/ /usr/share/licenses/rust-irrd/licenses/
WORKDIR /var/lib/rust-irrd/state
ENV TMPDIR=/var/lib/rust-irrd/state
USER 65532:65532
EXPOSE 4343/tcp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/bin/sh", "-c", "umask 077; exec /usr/local/bin/rust-irrd --config /etc/rust-irrd/irrd.toml \"$@\"", "rust-irrd"]
CMD ["server"]
