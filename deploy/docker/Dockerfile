# syntax=docker/dockerfile:1
# Production image for the Trihelm home-server agent.
# Multi-stage build keeps the runtime image slim; dependencies are compiled in a cache mount.
ARG TRIHELM_UID=1000
ARG TRIHELM_GID=1000

FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN --mount=type=cache,id=trihelm-docker-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=trihelm-docker-target,target=/src/target \
    cargo build --locked --release -p trihelm-agent -p trihelm-helper -p trihelmctl \
    && mkdir -p /out \
    && cp target/release/trihelm-agent target/release/trihelm-helper target/release/trihelmctl /out/

# Web client (Rune wasm32). Built separately so the server build cache stays warm.
FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS web
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates git pkg-config python3 \
    && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install 1.99.1 --profile minimal --target wasm32-unknown-unknown
RUN --mount=type=cache,id=trihelm-docker-registry,target=/usr/local/cargo/registry \
    cargo install wasm-bindgen-cli --version 0.2.130 --locked
WORKDIR /src
COPY Cargo.toml ./
COPY client ./client
COPY crates ./crates
COPY .github/scripts/web-build.sh ./.github/scripts/web-build.sh
RUN --mount=type=cache,id=trihelm-docker-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=trihelm-docker-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=trihelm-web-target,target=/src/client/target \
    ./.github/scripts/web-build.sh --out /out/web \
    && chmod -R a+rX /out/web

# Docker CLI is only used for the Docker module (socket API via the command line).
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS dockercli

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ARG TRIHELM_UID
ARG TRIHELM_GID
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates bash curl procps tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g "${TRIHELM_GID}" admin \
    && useradd -m -u "${TRIHELM_UID}" -g admin -s /bin/bash admin \
    && install -d -m 0700 -o admin -g admin /var/lib/trihelm /var/lib/trihelm/updates /var/log/trihelm /home/admin \
    && install -d -m 0755 /etc/trihelm
COPY --from=build /out/trihelm-agent /usr/local/bin/trihelm-agent
COPY --from=build /out/trihelm-helper /usr/local/bin/trihelm-helper
COPY --from=build /out/trihelmctl /usr/local/bin/trihelmctl
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=web /out/web /usr/share/trihelm/web
COPY deploy/docker/trihelm.toml /etc/trihelm/trihelm.toml
COPY deploy/docker/entrypoint.sh /usr/local/bin/trihelm-entrypoint
RUN chmod 0755 /usr/local/bin/trihelm-entrypoint /usr/local/bin/trihelm-agent /usr/local/bin/trihelm-helper /usr/local/bin/trihelmctl /usr/local/bin/docker \
    && ln -s /usr/local/bin/trihelm-agent /usr/local/bin/trihelm \
    && chown root:admin /etc/trihelm/trihelm.toml \
    && chmod 0640 /etc/trihelm/trihelm.toml

USER admin
ENV HOME=/home/admin \
    TRIHELM_CONFIG=/etc/trihelm/trihelm.toml \
    TRIHELM_WEB_DIR=/usr/share/trihelm/web
EXPOSE 9443
VOLUME ["/var/lib/trihelm"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/trihelm-entrypoint"]
CMD ["serve"]
