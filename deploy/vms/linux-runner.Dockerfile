# syntax=docker/dockerfile:1
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
    && apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils genisoimage ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY start-linux-vm.sh /usr/local/bin/start-linux-vm.sh
RUN chmod +x /usr/local/bin/start-linux-vm.sh
ENTRYPOINT ["/usr/local/bin/start-linux-vm.sh"]
