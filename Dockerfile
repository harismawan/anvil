# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Release Builder (Rust edition 2024, fat LTO, panic=abort)
# ==============================================================================
FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# Copy manifests & source
COPY Cargo.toml Cargo.lock ./
COPY src ./src

# Build all production binaries with warnings denied
RUN RUSTFLAGS="-D warnings" cargo build --release \
    --bin anvil-server \
    --bin anvil-router \
    --bin anvil-cdc \
    --bin anvil-cluster \
    --bin anvil-cli && \
    strip \
      /src/target/release/anvil-server \
      /src/target/release/anvil-router \
      /src/target/release/anvil-cdc \
      /src/target/release/anvil-cluster \
      /src/target/release/anvil-cli

# ==============================================================================
# Stage 2: Minimal Non-Root Runtime Image
# ==============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 --system anvil && \
    useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/anvil --shell /usr/sbin/nologin anvil && \
    mkdir -p /var/lib/anvil && \
    chown -R 10001:10001 /var/lib/anvil && \
    chmod 0750 /var/lib/anvil

COPY --from=builder --chmod=0755 /src/target/release/anvil-server  /usr/local/bin/anvil-server
COPY --from=builder --chmod=0755 /src/target/release/anvil-router  /usr/local/bin/anvil-router
COPY --from=builder --chmod=0755 /src/target/release/anvil-cdc     /usr/local/bin/anvil-cdc
COPY --from=builder --chmod=0755 /src/target/release/anvil-cluster /usr/local/bin/anvil-cluster
COPY --from=builder --chmod=0755 /src/target/release/anvil-cli     /usr/local/bin/anvil-cli

WORKDIR /var/lib/anvil
USER 10001:10001

# 7000: Binary TCP wire & WAL replication
# 8080: Client HTTP/1.1 REST API
# 9090: Isolated Admin HTTP/1.1 REST API
EXPOSE 7000 8080 9090

ENTRYPOINT ["/usr/local/bin/anvil-server"]
CMD ["--data-dir", "/var/lib/anvil", "--bin-addr", "0.0.0.0:7000", "--http-addr", "0.0.0.0:8080"]
