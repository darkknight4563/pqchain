# ==============================================================================
# PQChain Production Seed Node — Multi-Stage Rust Build
# ==============================================================================
FROM rust:1-bookworm AS builder

WORKDIR /usr/src/pqchain

# Copy manifests and source (Windows-specific .cargo/config.toml & rust-toolchain.toml
# are excluded via .dockerignore so Linux builds natively for x86_64/arm64).
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
COPY site ./site

RUN cargo build --release --locked

# ==============================================================================
# Minimal Runtime Image (non-root user, persistent /data volume, healthcheck)
# ==============================================================================
FROM debian:bookworm-slim

LABEL org.opencontainers.image.source="https://github.com/darkknight4563/pqchain"
LABEL org.opencontainers.image.description="PQChain Protocol v4 Post-Quantum UTXO Blockchain Seed Node"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 -s /usr/sbin/nologin pqchain \
    && mkdir -p /data /etc/pqchain \
    && chown -R pqchain:pqchain /data /etc/pqchain

COPY --from=builder /usr/src/pqchain/target/release/pqchain /usr/local/bin/pqchain
COPY --chown=pqchain:pqchain config/testnet.json /etc/pqchain/testnet.json

USER pqchain
WORKDIR /data

# 19001 = ML-KEM-768 + ChaCha20-Poly1305 encrypted P2P
# 8081  = HTTP RPC, Block Explorer (/), Launch Site (/launch), Whitepaper (/whitepaper), Mesh/Rosetta (/rosetta/*)
# 3333  = Optional Stratum v1 TCP mining pool
EXPOSE 19001 8081 3333

VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8081/api/status >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/pqchain"]
CMD ["node", "--data-dir", "/data", "--p2p", "0.0.0.0:19001", "--rpc", "0.0.0.0:8081", "--difficulty", "16"]
