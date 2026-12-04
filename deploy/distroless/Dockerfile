FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS toolchain
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src

FROM toolchain AS roots
RUN set -eu; \
    install -D -m 0444 /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt; \
    dpkg-query -s ca-certificates > /tmp/ca-status; \
    install -D -m 0444 /tmp/ca-status /rootfs/var/lib/dpkg/status.d/ca-certificates; \
    install -D -m 0444 /usr/share/doc/ca-certificates/copyright /rootfs/usr/share/doc/ca-certificates/copyright; \
    install -D -m 0444 /usr/lib/os-release /rootfs/usr/lib/os-release

FROM scratch AS runtime
COPY --from=roots /rootfs/ /
ENV VULNSCAN_CACHE_DIR=/tmp/vulnscan
USER 65532:65532

FROM toolchain AS source
COPY . .
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH

FROM source AS build-standard
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/vulnscan ./cmd/vulnscan && chmod 0555 /out/vulnscan

FROM source AS build-module
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOFIPS140=v1.0.0-c2097c7c go build -tags telesis_fips -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/vulnscan ./cmd/vulnscan && chmod 0555 /out/vulnscan

FROM runtime AS module-candidate
COPY --from=build-module /out/vulnscan /usr/bin/vulnscan
ENTRYPOINT ["/usr/bin/vulnscan"]

FROM gcr.io/distroless/base-debian13@sha256:7088bf1cdc94a65af4e0d5ad94518ed489a372dec1ece38ff4411c6c15fb5864 AS debian
USER 65532:65532

FROM docker.io/oven/bun@sha256:3a210956422ad81cf7532e1fc1f2eb9275d6ef4c2337a9d25d530f798e80726a AS bun
USER 65532:65532

FROM runtime AS standard
COPY --from=build-standard /out/vulnscan /usr/bin/vulnscan
ENTRYPOINT ["/usr/bin/vulnscan"]
