# Stage 1: Build React 19 Unified Admin Console (embedded into cp-server via rust-embed)
FROM node:24-slim AS web-builder
RUN corepack enable && corepack prepare pnpm@10 --activate
WORKDIR /app/web
COPY web/package.json web/pnpm-workspace.yaml ./
RUN pnpm install --no-frozen-lockfile
COPY web/ ./
RUN pnpm build

# Stage 2: Build Rust Workspace Binaries (cp-server, cp-worker, cp-ctl)
FROM rust:1.90-slim-bookworm AS rust-builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY migrations/ ./migrations/
COPY crates/ ./crates/
COPY --from=web-builder /app/web/dist ./web/dist
RUN cargo build --release --bin cp-server --bin cp-worker --bin cp-ctl

# Stage 3: Minimal Non-Root Runtime Image
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10001 -m -s /usr/sbin/nologin cpuser
WORKDIR /app
COPY --from=rust-builder /app/target/release/cp-server /usr/local/bin/cp-server
COPY --from=rust-builder /app/target/release/cp-worker /usr/local/bin/cp-worker
COPY --from=rust-builder /app/target/release/cp-ctl /usr/local/bin/cp-ctl
USER cpuser
EXPOSE 8400
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD curl -fsS http://127.0.0.1:8400/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/cp-server"]
