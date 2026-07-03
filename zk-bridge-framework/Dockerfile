# syntax=docker/dockerfile:1.7
#
# Multi-stage build for the zk-bridge relayer.
#
#   builder  — compiles the workspace `relayer` binary (release) against the
#              vendored arkworks patch set (vendor/ark-groth16, vendor/r1cs-std)
#              and the Sonobe git deps.
#   runtime  — a slim Debian image carrying only the binary + the one-time
#              proving-parameter bundle (baked in; see PARAMS below).
#
# Param strategy = BAKE INTO IMAGE (the safe choice): the prover params and the
# matching on-chain verifier (NovaDecider.sol) are a single setup ceremony's
# output, so they are version-locked together inside the image. No runtime
# bucket fetch, no auth, nothing to drift at deploy time — `docker run` is
# self-contained. The params bundle is produced ONCE (see scripts/gen-params.sh)
# and dropped into `params/`; rebuilding the image re-bakes whatever is there.

# ── builder ────────────────────────────────────────────────────────────────────
FROM rust:1.95-slim-bookworm AS builder

# git: fetch Sonobe + arkworks git deps.  build-essential/pkg-config/libssl-dev:
# native bits some transitive deps link against.
RUN apt-get update && apt-get install -y --no-install-recommends \
        git build-essential pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Workspace manifests + lockfile first (kept minimal; the cache mounts below do
# the heavy lifting for incremental rebuilds).
COPY Cargo.toml Cargo.lock ./
COPY vendor/ vendor/
COPY framework/ framework/
COPY circuits/ circuits/
COPY relayer/ relayer/

# Build only the relayer (pulls framework + circuits transitively). BuildKit
# cache mounts keep the cargo registry and target dir warm across rebuilds; the
# binary is copied out because cache-mounted /app/target is not in the layer.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo build --release -p relayer \
    && cp target/release/relayer /usr/local/bin/relayer

# ── runtime ────────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# ca-certificates: TLS to the source/destination JSON-RPC endpoints.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 relayer

COPY --from=builder /usr/local/bin/relayer /usr/local/bin/relayer

# Baked proving-parameter bundle (one-time ceremony output). `params/` holds the
# serialized prover params + the generated NovaDecider.sol / sample artifacts
# that the deployed verifier was generated from. Created by scripts/gen-params.sh;
# the relayer reads it via PARAMS_DIR (default below).
COPY params/ /opt/zk-bridge/params/
ENV PARAMS_DIR=/opt/zk-bridge/params

USER relayer
WORKDIR /home/relayer

# Config is entirely env-driven (see .env.example / README §6.5). No secrets or
# chain IDs are baked in.
ENV RUST_LOG=info
ENTRYPOINT ["relayer"]
