# syntax=docker/dockerfile:1
# The build runs natively on the build host and cross-compiles a static musl
# binary, so multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM rust:1.101.0-slim-trixie AS build
ARG BUILDARCH
ARG TARGETARCH
ARG NIGHTLY=nightly-2026-12-29
ARG BPF_LINKER=0.13.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates zstd musl-tools gcc-aarch64-linux-gnu gcc-x86-64-linux-gnu libc6-dev-arm64-cross libc6-dev-amd64-cross \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    case "$BUILDARCH" in amd64) host=x86_64 ;; arm64) host=aarch64 ;; *) exit 1 ;; esac; \
    curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/download/v${BPF_LINKER}/bpf-linker-${host}-unknown-linux-musl.tar.zst" \
      | tar --zstd -x -C /usr/local/cargo/bin; \
    rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src

WORKDIR /src
COPY . .
# Separate caches per architecture: parallel multi-arch builds race on a shared registry.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=kernelwatch-registry-${TARGETARCH} \
    --mount=type=cache,target=/src/target,id=kernelwatch-${TARGETARCH} \
    set -eux; \
    case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac; \
    target="${arch}-unknown-linux-musl"; \
    rustup target add "$target"; \
    upper="$(echo "$target" | tr 'a-z-' 'A-Z_')"; \
    lower="$(echo "$target" | tr '-' '_')"; \
    export "CARGO_TARGET_${upper}_LINKER=${arch}-linux-gnu-gcc"; \
    export "CC_${lower}=${arch}-linux-gnu-gcc"; \
    export "AR_${lower}=${arch}-linux-gnu-ar"; \
    KERNELWATCH_ARCH="$arch" KERNELWATCH_TARGET="$target" cargo xtask build --release; \
    install -D "target/${target}/release/kernelwatch" /out/kernelwatch

# Static binary, so the runtime holds only CA certificates for HTTPS webhooks.
# The agent runs as root: loading tracing eBPF programs and reading tracefs
# need privileges that a non-root user in a container does not get.
FROM gcr.io/distroless/static-debian13:latest
LABEL org.opencontainers.image.source="https://github.com/Kayd-06/kernelwatch" \
      org.opencontainers.image.description="eBPF runtime security agent for Kubernetes" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/kernelwatch /usr/local/bin/kernelwatch
USER 0:0
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/kernelwatch"]
