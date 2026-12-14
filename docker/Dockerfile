# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS development
RUN rustup toolchain install stable --profile minimal --component rustfmt --component clippy
RUN apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 update && apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 install -y --no-install-recommends protobuf-compiler bubblewrap libseccomp-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app

FROM development AS builder
ARG TARGETARCH
ARG LPS_BUILD_PROFILE=release
COPY . .
RUN --mount=type=cache,id=lps-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=lps-build-${TARGETARCH},target=/app/target \
    case "$LPS_BUILD_PROFILE" in release|quickstart) ;; *) exit 1;; esac && \
    cargo build --locked --profile "$LPS_BUILD_PROFILE" --bin lpsd --bin lps --bin lps-tool --bin lps-demo && \
    mkdir /out && cp "target/$LPS_BUILD_PROFILE/lpsd" "target/$LPS_BUILD_PROFILE/lps" "target/$LPS_BUILD_PROFILE/lps-tool" "target/$LPS_BUILD_PROFILE/lps-demo" /out/


FROM debian:bookworm-slim AS runtime
RUN apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 update && apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 install -y --no-install-recommends ca-certificates curl util-linux bubblewrap libseccomp2 && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 lps && useradd --uid 10001 --gid lps --no-create-home lps \
    && mkdir -p /var/lib/lps && chown lps:lps /var/lib/lps && chmod 0700 /var/lib/lps
COPY --from=builder --chmod=0755 /out/lpsd /out/lps /out/lps-tool /out/lps-demo /usr/local/bin/
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/lps-entrypoint
USER 0:0
ENV LPS_STATE_DIR=/var/lib/lps
ENTRYPOINT ["/usr/local/bin/lps-entrypoint"]
CMD ["/usr/local/bin/lpsd"]
