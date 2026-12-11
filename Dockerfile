# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder

WORKDIR /build

# Copy workspace manifests and sources (clean-room .dockerignore excludes target/ and local data).
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY examples ./examples

RUN cargo build --release --locked --bin valleyd -p valleyd-server \
    && strip /build/target/release/valleyd \
    && mkdir -p /build/runtime-data

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

COPY --from=builder --chown=65532:65532 /build/runtime-data /var/lib/valleyd
COPY --from=builder /build/target/release/valleyd /usr/local/bin/valleyd
COPY server.toml.example /etc/valleyd/server.toml.example

USER 65532:65532
WORKDIR /var/lib/valleyd

ENV VALLEYD_LOG_FORMAT=json \
    VALLEYD_CONSOLE_ENABLED=false \
    VALLEYD_STORAGE_SQLITE_PATH=/var/lib/valleyd/world.db

EXPOSE 24642/udp
EXPOSE 8080/tcp

ENTRYPOINT ["/usr/local/bin/valleyd"]
CMD ["start", "--no-console"]
