# Resident Bambu MQTT signing service — builds from source, fetches the plugin.
#
# Easiest path is `docker compose up -d --build` (see docker-compose.yml), which
# also applies the seccomp/apparmor/ptrace relaxations the plugin's anti-debug
# needs. To build/run by hand instead:
#
#   docker build -t bambu-signer .
#   docker run -d -p 127.0.0.1:4253:4253 -p 127.0.0.1:8253:8253 \
#       --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
#       --cap-add=SYS_PTRACE --name bambu-signer bambu-signer
#
# The plugin only ever talks to the in-process fake printer; it is blocked from
# every non-loopback connection at the application level (BAMBU_BLOCK_EXTERNAL),
# so no cloud traffic leaves the container.

# ---- build stage: compile the signer and fetch + verify the plugin ----
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build xxd curl unzip ca-certificates jq \
        libssl-dev libcurl4-openssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
RUN make -C src -j"$(nproc)"

# Pinned networking plugin (linux 02.09.02.50); sha256 is of the extracted .so.
ARG PLUGIN_URL=https://public-cdn.bblmw.com/upgrade/studio/plugins/02.09.02.50/8c6a3bef27/linux_02.09.02.50.zip
ARG PLUGIN_SHA256=45321484b612e493296c92236062fec2326c3d4a92cc3d089df26a685fe0eadb
RUN curl -fSL -o /tmp/plugin.zip "$PLUGIN_URL" \
    && unzip -o -q /tmp/plugin.zip libbambu_networking.so -d /tmp \
    && echo "$PLUGIN_SHA256  /tmp/libbambu_networking.so" | sha256sum -c -

# Certificate chain and CRL for the key embedded in the plugin above
# Rebuild with --no-cache to pick up a renewed cert.
ARG CERTS_URL=https://api.bambulab.com/v1/iot-service/api/user/applications/GLOF3813734089-c0cf542a0000/status
RUN mkdir /tmp/certs \
    && curl -fsS -o /tmp/certs/status.json "$CERTS_URL" \
    && jq -er '.cert' /tmp/certs/status.json > /tmp/certs/chain.pem \
    && jq -er '.crl | join("\n")' /tmp/certs/status.json > /tmp/certs/crl.pem \
    && grep -q 'BEGIN CERTIFICATE' /tmp/certs/chain.pem \
    && grep -q 'BEGIN X509 CRL' /tmp/certs/crl.pem \
    && rm /tmp/certs/status.json

# ---- runtime stage ----
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
        libssl3 libstdc++6 zlib1g ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /build/src/bambu_slicer_key_saver /app/bambu-signer
COPY --from=build /tmp/libbambu_networking.so       /app/libbambu_networking.so
COPY --from=build /tmp/certs                          /app/certs
COPY integrations/rest_server.py /app/rest_server.py
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh
# 4253: TCP line protocol; 8253: REST (see integrations/rest_server.py).
EXPOSE 4253 8253
# Healthy only once the signer has warmed up and is accepting connections.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["/app/docker-entrypoint.sh", "healthcheck"]
ENTRYPOINT ["/app/docker-entrypoint.sh"]
