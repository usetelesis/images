#!/usr/bin/env bash
set -euo pipefail

target=${1:?usage: build.sh <runtime|standard|module-candidate|debian|bun> <linux/arm64|linux/amd64> <output.tar>}
platform=${2:?missing platform}
output=${3:?missing output archive}
case "$target" in runtime|standard|module-candidate|debian|bun) ;; *) echo "unknown target: $target" >&2; exit 2 ;; esac
case "$platform" in linux/arm64|linux/amd64) ;; *) echo "unsupported platform: $platform" >&2; exit 2 ;; esac

here=$(cd "$(dirname "$0")" && pwd)
source_url=https://github.com/usetelesis/images
# The publisher passes the identity of its clean git archive explicitly.
revision=${4:-}
epoch=${5:-}
dirty=false
if [[ -z "$revision" && -z "$epoch" ]]; then
  revision=$(git -C "$here" rev-parse HEAD)
  epoch=$(git -C "$here" show -s --format=%ct HEAD)
  if [[ -n "$(git -C "$here" status --porcelain -- . ../../backend)" ]]; then dirty=true; fi
fi
[[ "$revision" =~ ^[0-9a-f]{40}$ && "$epoch" =~ ^[0-9]+$ ]] || exit 2
version="git-$revision"
if [[ "$dirty" == true ]]; then version="$version-dirty"; fi
created=$(python3 -c 'import datetime, sys; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$epoch")
case "$target" in
  bun) description="Non-root Bun 1.4.5 runtime for JavaScript and TypeScript services" ;;
  debian) description="Debian 13 distroless runtime with glibc and OpenSSL" ;;
  runtime) description="Minimal non-root runtime with Debian CA certificates" ;;
  standard) description="Standalone Telesis vulnerability scanner" ;;
  module-candidate) description="Telesis vulnerability scanner with the pinned Go Cryptographic Module" ;;
esac
metadata=()
for field in "title=Telesis distroless $target" "description=$description" "vendor=Telesis" \
  "source=$source_url" "url=https://telesis.dev" "documentation=$source_url/tree/$revision/deploy/distroless" \
  "revision=$revision" "version=$version" "created=$created"; do
  metadata+=(--label "org.opencontainers.image.$field" --annotation "index,manifest:org.opencontainers.image.$field")
done
scanner=docker.io/docker/buildkit-syft-scanner@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430
layer_options=",rewrite-timestamp=true,compression=gzip,compression-level=9,force-compression=true"
case "$target" in debian|bun) layer_options="" ;; esac
docker buildx build --platform "$platform" --target "$target" \
  --file "$here/Dockerfile" --build-arg "SOURCE_DATE_EPOCH=$epoch" "${metadata[@]}" \
  --provenance=mode=max --attest "type=sbom,generator=$scanner" \
  --tag "telesis-local/vulnscan:$target" \
  --output "type=oci,dest=$output$layer_options" "$here/../../backend"
