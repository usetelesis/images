<p align="center"><a href="https://telesis.dev"><img src="docs/assets/telesis-logo.png" width="76" alt="Telesis"></a></p>
<h1 align="center">Telesis Distroless Images</h1>

![Telesis Distroless Images — an exploded graphite module with an amber core](docs/assets/distroless-cover.webp)

[![Docker Hub tags](https://img.shields.io/badge/Docker_Hub-Tags-086DD7?logo=docker&logoColor=white)](https://hub.docker.com/r/usetelesis/images/tags) [![GitHub Packages](https://img.shields.io/badge/GitHub_Packages-GHCR-24292F?logo=github&logoColor=white)](https://github.com/orgs/usetelesis/packages/container/package/images) [![CI](https://github.com/usetelesis/images/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/usetelesis/images/actions/workflows/ci.yml) [![Live image security analysis](https://github.com/usetelesis/images/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/usetelesis/images/actions/workflows/security.yml)

**Start with four files for a static application, or choose Debian or Bun when your application needs a runtime.** The shared layer carries CA roots, package metadata and licensing. The scanner adds one statically linked Go executable. Each release lets you trace those files from a signed registry digest back to their source and build record.

[Telesis landing page](https://telesis.dev/#distroless-images)　·　[📦 Images](#image-catalog)　·　[⬇ Pull and verify](#pull-and-verify)　·　[🔧 Cross-compilation](#cross-compilation)　·　[🔎 Security reports](#security-reports)　·　[🛠 Build and release](#build-and-release)

## Image catalog

All targets run as a non-root user on Linux ARM64 and AMD64. Sizes below are compressed layer bytes for [v0.1.0](https://github.com/usetelesis/images/releases/tag/v0.1.0), rounded in decimal units.

| Preview | Use case | Signed image record |
| :---: | :--- | :--- |
| <img src="docs/assets/runtime.webp" alt="Graphite foundation tile with an amber notch" width="104"> | 📦 **Static app runtime**<br><code>runtime</code><br>Run your own static binary with a CA trust store. | [ARM64 · 136 kB](https://github.com/usetelesis/images/releases/download/v0.1.0/runtime-arm64.json)<br>[AMD64 · 136 kB](https://github.com/usetelesis/images/releases/download/v0.1.0/runtime-amd64.json)<br>[Docker Hub tags ↗](https://hub.docker.com/r/usetelesis/images/tags?name=v0.1.0-runtime-) |
| <img src="docs/assets/standard.webp" alt="Optical scanner examining a graphite tile" width="104"> | 🔍 **Vulnerability scanner**<br><code>standard</code><br>Inventory container images and filesystems, then match packages against advisories. | [ARM64 · 6.21 MB](https://github.com/usetelesis/images/releases/download/v0.1.0/standard-arm64.json)<br>[AMD64 · 6.69 MB](https://github.com/usetelesis/images/releases/download/v0.1.0/standard-amd64.json)<br>[Docker Hub tags ↗](https://hub.docker.com/r/usetelesis/images/tags?name=v0.1.0-standard-) |
| <img src="docs/assets/module-candidate.webp" alt="Exposed cryptographic chip in a gold contact frame" width="104"> | 🔐 **Crypto module evaluation**<br><code>module-candidate</code><br>Check the scanner’s pinned Go Cryptographic Module and startup mode. | [ARM64 · 6.17 MB](https://github.com/usetelesis/images/releases/download/v0.1.0/module-candidate-arm64.json)<br>[AMD64 · 6.66 MB](https://github.com/usetelesis/images/releases/download/v0.1.0/module-candidate-amd64.json)<br>[Docker Hub tags ↗](https://hub.docker.com/r/usetelesis/images/tags?name=v0.1.0-module-candidate-) |

### Preview application bases

| Target | Use it when | Release records |
| :--- | :--- | :--- |
| 🥟 **Bun** · `bun` | Your API, worker or CLI executes JavaScript or TypeScript using Bun. Copy a bundle or production dependencies from a build stage. | [ARM64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/bun-arm64.json) · [AMD64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/bun-amd64.json)<br>[Docker Hub tags ↗](https://hub.docker.com/r/usetelesis/images/tags?name=v0.1.0-rc.6-bun-) |
| 🌀 **Debian 13** · `debian` | Your native Linux binary needs the glibc loader or system OpenSSL. Typical consumers include cgo services and dynamically linked Rust or C applications. | [ARM64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/debian-arm64.json) · [AMD64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/debian-amd64.json)<br>[Docker Hub tags ↗](https://hub.docker.com/r/usetelesis/images/tags?name=v0.1.0-rc.6-debian-) |

**RC6 evaluation status.** The [4 December 2026 scan](https://github.com/usetelesis/images/actions/runs/47271933505) found zero matches for the static runtime and both scanners on AMD64 and ARM64. On each architecture Bun had three High matches in glibc, and Debian had ten High matches across glibc and OpenSSL. All five targets had zero Critical matches. Two Bun matches refer to glibc fixes newer than the bundled version. These findings block stable promotion. [Per-digest results and full reports](https://github.com/usetelesis/images/releases/tag/v0.1.0-rc.6)

Use the smaller `runtime` when your executable is fully static. For Bun and Debian, Telesis preserves pinned upstream filesystem layers and adds non-root execution, signed release records, SBOM verification and daily scans. [Application Dockerfile examples](deploy/distroless/README.md#bun-and-debian-application-runtimes)

The module candidate checks the cryptographic module version and mode at startup. Deployment-level FIPS compliance requires evaluating the operating environment and cryptographic services against the module security policy. [Cryptographic boundary](deploy/distroless/README.md#cryptographic-boundary)

## Pull and verify

Stable and preview images are distributed through [GitHub Packages](https://github.com/orgs/usetelesis/packages/container/package/images) and [Docker Hub](https://hub.docker.com/r/usetelesis/images/tags). Docker Hub tags include the release, target and CPU architecture. For example:

```sh
docker pull usetelesis/images:v0.1.0-standard-arm64
docker pull usetelesis/images:v0.1.0-rc.6-debian-amd64
```

Choose a [release](https://github.com/usetelesis/images/releases) and its platform record. The example runs the ARM64 standard scanner. For an AMD64 host, set `name=standard-amd64`. The GHCR image is publicly pullable.

```sh
set -eu
TAG=v0.1.0
name=standard-arm64
gh release download "$TAG" -R usetelesis/images -p "$name.json" -p SHA256SUMS
grep "  $name.json$" SHA256SUMS | sha256sum -c -
ref=$(jq -er .reference "$name.json")
# For Docker Hub, use the same signed digest in its repository:
# ref="docker.io/usetelesis/images@$(jq -er .image_index "$name.json")"
commit=$(jq -er .source_commit "$name.json")
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/usetelesis/images/.github/workflows/release.yml@refs/tags/$TAG" \
  -a "source_commit=$commit" "$ref"
docker pull "$ref"
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges "$ref" crypto-status
```

<details>
<summary><strong>Inspect an OCI archive offline</strong></summary>

Download the matching OCI tar, JSON record and SHA256SUMS from the release. Verify the archive checksum and run the archive verifier from the source revision in the record. Compare its `image_index` with the digest you verified using Cosign. The index binds the platform filesystem, SPDX inventory and SLSA provenance. [Archive verification commands](deploy/distroless/README.md#build-and-inspect)

</details>

## Cross-compilation

Select the Linux architecture where your application will run. On Apple Silicon, we built the AMD64 scanner with the commands below. The archive verifier confirmed the platform, Go binary settings, SPDX inventory and SLSA provenance. Its compressed layers totaled 6.69 MB.

```sh
deploy/distroless/build.sh standard linux/amd64 /tmp/standard-amd64.oci.tar
python3 deploy/distroless/verify.py /tmp/standard-amd64.oci.tar standard linux/amd64
```

For an ARM64 deployment from an AMD64 builder, use `linux/arm64` in both commands and choose an ARM64 output filename. The Go compiler runs on the builder with cgo disabled. Release CI runs the scanner on native runners for both architectures before signing. To execute a foreign binary locally, use emulation or a matching remote runner. [Build prerequisites](deploy/distroless/README.md#build-and-inspect) · [Docker multi-platform builds](https://docs.docker.com/build/building/multi-platform/)

| Your application | What changes between AMD64 and ARM64 |
| :--- | :--- |
| Static Go service on `runtime` | Set `CGO_ENABLED=0`, `GOOS=linux` and the deployment `GOARCH` when compiling. Copy the binary into the matching runtime. |
| Native service on `debian` | Use a native builder or a cross-compiler with a compatible Debian sysroot. Check that the final image contains the shared libraries your binary links against. |
| JavaScript or TypeScript on `bun` | Pure JS bundles can run on either Bun image. Build native addons for the deployment architecture and its Linux ABI. |

## Security reports

| Question | Where to look |
| :--- | :--- |
| What did the scanner find at release time? | [Release notes](https://github.com/usetelesis/images/releases) list matches by platform digest. The attached security report includes advisories, affected versions and available fixes. |
| Has a new advisory appeared since release? | [Daily analysis](https://github.com/usetelesis/images/actions/workflows/security.yml) checks the latest preview and stable releases. Open a run summary for scan time and counts, or select **Run workflow** to check an older tag. |
| What happens when a scan fails? | An incomplete scan blocks publication. Stable releases also require zero High or Critical matches across every released platform image. [Release policy](RELEASING.md) |

## Build and release

| Explore | Source |
| :--- | :--- |
| **Build an image** | [Dockerfile](deploy/distroless/Dockerfile) · [Build and verification runbook](deploy/distroless/README.md) |
| **Review the implementation** | [Scanner source](backend/cmd/vulnscan) · [OCI archive verifier](deploy/distroless/verify.py) |
| **Ship or roll back** | [Maintainer procedure](RELEASING.md) · [Write release notes](RELEASING.md#write-release-notes) · [Native release jobs](https://github.com/usetelesis/images/actions/workflows/release.yml) |
| **Get the artifacts** | [Container registry](https://github.com/orgs/usetelesis/packages/container/package/images) · [Docker Hub](https://hub.docker.com/r/usetelesis/images) · [Downloads and checksums](https://github.com/usetelesis/images/releases) |
