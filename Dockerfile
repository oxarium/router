# syntax=docker/dockerfile:1
#
# Static musl binary (mimalloc allocator) on an empty `scratch` image, running
# as an unprivileged user. Base images are pinned by digest; dependencies are
# locked (`--locked`) and cached in their own layer with cargo-chef.

ARG CHEF_IMAGE=lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine@sha256:315132933502dc191eeb673883ed3d8ea89828d03f614c60b4fd7c1044c24620

FROM ${CHEF_IMAGE} AS chef
WORKDIR /build

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
ENV CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0
COPY --from=planner /build/recipe.json recipe.json
# Dependencies only: this layer is reused until Cargo.toml/Cargo.lock change.
RUN cargo chef cook --release --locked --recipe-path recipe.json --package oxarium-router
COPY . .
# A profiling build only (perf): line tables for the router's own code, symbols kept. The
# defaults are the release profile's; dependencies above are built without them either way.
ARG CARGO_PROFILE_RELEASE_DEBUG=false
ARG CARGO_PROFILE_RELEASE_STRIP=true
RUN cargo build --release --locked --package oxarium-router --bin oxarium-router \
 && mkdir -p /out \
 && cp target/release/oxarium-router /out/oxarium-router

FROM scratch
COPY --from=builder /out/oxarium-router /oxarium-router
COPY LICENSE THIRD-PARTY-NOTICES.md /
USER 65532:65532
ENV OXARIUM_ROUTER_LOG_FORMAT=json
# 5432: `pg` listener (overlay). 7432: `control` listener (TLS 1.3, mTLS).
# 9432: health (loopback). The agent runs the router with host networking.
EXPOSE 5432 7432
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["/oxarium-router", "healthcheck"]
ENTRYPOINT ["/oxarium-router"]
CMD ["serve"]
