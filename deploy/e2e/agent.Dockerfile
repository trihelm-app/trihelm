# syntax=docker/dockerfile:1
FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN --mount=type=cache,id=trihelm-agent-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=trihelm-agent-target,target=/src/target \
    cargo build --locked --release -p trihelm-agent && cp target/release/trihelm-agent /tmp/trihelm-agent

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates procps bash && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 -s /bin/bash admin \
    && mkdir -p /home/admin /var/lib/trihelm /var/log/trihelm /etc/trihelm /shared/updates \
    && chown -R admin:admin /home/admin /var/lib/trihelm /var/log/trihelm /shared
COPY --from=build /tmp/trihelm-agent /usr/local/bin/trihelm-agent
COPY deploy/e2e/agent.toml /etc/trihelm/trihelm.toml
COPY deploy/e2e/agent-entrypoint.sh /usr/local/bin/agent-entrypoint.sh
RUN chmod +x /usr/local/bin/agent-entrypoint.sh && ln -s /usr/local/bin/trihelm-agent /usr/local/bin/trihelm
USER admin
ENV HOME=/home/admin TRIHELM_CONFIG=/etc/trihelm/trihelm.toml TRIHELM_PASSWORD="trihelm-e2e-passphrase"
EXPOSE 9443
ENTRYPOINT ["/usr/local/bin/agent-entrypoint.sh"]
