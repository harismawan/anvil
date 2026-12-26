# syntax=docker/dockerfile:1.20@sha256:26147acbda4f14c5add9946e2fd2ed543fc402884fd75146bd342a7f6271dc1d

# ==============================================================================
# Stage 1: Release / PGO Builder (Rust 1.100 edition 2024, fat LTO, panic=abort)
# ==============================================================================

FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder

ARG CARGO_PROFILE=release
ARG ENABLE_PGO=false
ENV CARGO_INCREMENTAL=0

WORKDIR /src

# Install PGO training tools when ENABLE_PGO=true before copying source so edits do not bust this layer.
RUN set -eu; \
    case "$CARGO_PROFILE" in \
        release|ci-release) ;; \
        *) echo "ERROR: CARGO_PROFILE must be release or ci-release (got '$CARGO_PROFILE')" >&2; exit 1 ;; \
    esac; \
    case "$ENABLE_PGO" in \
        true|1) \
            if [ "$CARGO_PROFILE" != "release" ]; then \
                echo "ERROR: ENABLE_PGO=true requires CARGO_PROFILE=release (got '$CARGO_PROFILE')" >&2; \
                exit 1; \
            fi; \
            apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*; \
            rustup component add llvm-tools ;; \
        false|0) ;; \
        *) echo "ERROR: ENABLE_PGO must be true or false (got '$ENABLE_PGO')" >&2; exit 1 ;; \
    esac

# Pre-build Cargo dependencies with matching RUSTFLAGS (when ENABLE_PGO=false) so BuildKit
# GHA caches reuse compiled deps across PRs; for PGO builds fetch sources without wasting
# a throwaway fat-LTO stub build that cannot be reused by -Cprofile-generate / -Cprofile-use.
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    set -eu; \
    case "$ENABLE_PGO" in \
        true|1) \
            cargo fetch --locked ;; \
        false|0) \
            mkdir -p src/bin && touch src/lib.rs; \
            for b in anvil-server anvil-cli anvil-bench anvil-cluster anvil-router anvil-cdc; do \
                echo "fn main() {}" > "src/bin/${b}.rs"; \
            done; \
            RUSTFLAGS="-D warnings" cargo build --profile "$CARGO_PROFILE" --bin anvil-server --locked; \
            rm -rf src ;; \
    esac

# Build production binaries (standard or LLVM PGO)
COPY src ./src
COPY scripts/build_pgo.sh ./scripts/build_pgo.sh
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    set -eu; \
    touch src/lib.rs src/bin/*.rs; \
    mkdir -p /tmp/anvil-bin; \
    case "$ENABLE_PGO" in \
        true|1) \
            OUT_DIR=/tmp/anvil-bin bash ./scripts/build_pgo.sh ;; \
        false|0) \
            RUSTFLAGS="-D warnings" cargo build --profile "$CARGO_PROFILE" --locked \
                --bin anvil-server \
                --bin anvil-router \
                --bin anvil-cdc \
                --bin anvil-cluster \
                --bin anvil-cli; \
            for b in anvil-server anvil-router anvil-cdc anvil-cluster anvil-cli; do \
                cp "/src/target/${CARGO_PROFILE}/${b}" "/tmp/anvil-bin/${b}"; \
            done ;; \
    esac; \
    rm -rf /src/target

# ==============================================================================
# Stage 2: Minimal Non-Root Runtime Image (keeps /bin/sh for K8s StatefulSet bootstrap)
# ==============================================================================

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

ARG VERSION=0.1.0
ARG REVISION=unknown
ARG CREATED=unknown

LABEL org.opencontainers.image.title="anvil" \
      org.opencontainers.image.description="Pure-Rust retail core banking engine with double-entry ledger, SyncQuorum HA, elastic sharding, and PostgreSQL CDC" \
      org.opencontainers.image.source="https://github.com/harismawan/anvil" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 --system anvil && \
    useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/anvil --shell /usr/sbin/nologin anvil && \
    mkdir -p /var/lib/anvil && \
    chown -R 10001:10001 /var/lib/anvil && \
    chmod 0750 /var/lib/anvil

COPY --from=builder --chown=0:0 --chmod=0555 /tmp/anvil-bin/anvil-server  /usr/local/bin/anvil-server
COPY --from=builder --chown=0:0 --chmod=0555 /tmp/anvil-bin/anvil-router  /usr/local/bin/anvil-router
COPY --from=builder --chown=0:0 --chmod=0555 /tmp/anvil-bin/anvil-cdc     /usr/local/bin/anvil-cdc
COPY --from=builder --chown=0:0 --chmod=0555 /tmp/anvil-bin/anvil-cluster /usr/local/bin/anvil-cluster
COPY --from=builder --chown=0:0 --chmod=0555 /tmp/anvil-bin/anvil-cli     /usr/local/bin/anvil-cli

WORKDIR /var/lib/anvil
USER 10001:10001

# 7000: Binary TCP wire & WAL replication
# 8080: Client HTTP/1.1 REST API
# 9090: Isolated Admin HTTP/1.1 REST API
EXPOSE 7000 8080 9090

ENTRYPOINT ["/usr/local/bin/anvil-server"]
CMD ["--data-dir", "/var/lib/anvil", "--bin-addr", "0.0.0.0:7000", "--http-addr", "0.0.0.0:8080"]
