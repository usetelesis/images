FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS toolchain
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src

FROM toolchain AS roots
RUN mkdir -p /out && cp /etc/ssl/certs/ca-certificates.crt /out/ && \
    dpkg-query -s ca-certificates > /out/ca-certificates.status

FROM scratch AS runtime
COPY --chmod=0444 --from=roots /out/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=0444 --from=roots /out/ca-certificates.status /var/lib/dpkg/status.d/ca-certificates
COPY --chmod=0444 --from=roots /usr/share/doc/ca-certificates/copyright /usr/share/doc/ca-certificates/copyright
COPY --chmod=0444 --from=roots /usr/lib/os-release /usr/lib/os-release
ENV VULNSCAN_CACHE_DIR=/tmp/vulnscan
USER 65532:65532

FROM toolchain AS source
COPY . .
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH

FROM source AS build-standard
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/vulnscan ./cmd/vulnscan

FROM source AS build-module
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOFIPS140=v1.0.0-c2097c7c go build -tags telesis_fips -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/vulnscan ./cmd/vulnscan

FROM runtime AS module-candidate
COPY --chmod=0555 --from=build-module /out/vulnscan /usr/bin/vulnscan
ENTRYPOINT ["/usr/bin/vulnscan"]

FROM runtime AS standard
COPY --chmod=0555 --from=build-standard /out/vulnscan /usr/bin/vulnscan
ENTRYPOINT ["/usr/bin/vulnscan"]
