FROM debian:trixie-slim

RUN apt update && apt install -y \
        softhsm2 opensc curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/install

# step CLI (precompiled, arm64 — native on Apple Silicon, no emulation)
# Check https://github.com/smallstep/cli/releases for a newer tag if you like
RUN curl -LO https://github.com/smallstep/cli/releases/download/v0.30.6/step_linux_0.30.6_arm64.tar.gz  \
    && tar -xzf step_linux_0.30.6_arm64.tar.gz \
    && find . -type f -name step -exec cp {} /usr/local/bin/step \; \
    && chmod +x /usr/local/bin/step

# step-kms-plugin (precompiled, arm64, PKCS#11-aware)
# Check https://github.com/smallstep/step-kms-plugin/releases for a newer tag if you like
RUN mkdir -p /root/.step/plugins \
    && curl -LO https://github.com/smallstep/step-kms-plugin/releases/download/v0.17.0/step-kms-plugin_0.17.0_linux_arm64.tar.gz \
    && tar -xzf step-kms-plugin_0.17.0_linux_arm64.tar.gz \
    && find . -type f -name step-kms-plugin -exec cp {} /root/.step/plugins/step-kms-plugin \; \
    && chmod +x /root/.step/plugins/step-kms-plugin

WORKDIR /root
CMD ["sleep", "infinity"]