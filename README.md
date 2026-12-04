![Telesis Distroless Images — an exploded graphite module with an amber core](docs/assets/distroless-cover.webp)

[![CI](https://github.com/usetelesis/images/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/usetelesis/images/actions/workflows/ci.yml) [![Live image security analysis](https://github.com/usetelesis/images/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/usetelesis/images/actions/workflows/security.yml)

**Start with four files for a static application, or choose Debian or Bun when your application needs a runtime.** The shared layer carries CA roots, package metadata and licensing. The scanner adds one statically linked Go executable. Each release lets you trace those files from a signed registry digest back to their source and build record.

[📦 Images](#image-catalog)　·　[⬇ Pull and verify](#pull-and-verify)　·　[🔎 Security reports](#security-reports)　·　[🛠 Build and release](#build-and-release)

## Image catalog

All targets run as a non-root user on Linux ARM64 and AMD64. Sizes below are compressed layer bytes for [v0.1.0-rc.5](https://github.com/usetelesis/images/releases/tag/v0.1.0-rc.5), rounded in decimal units.

| Preview | Use case | Signed image record |
| :---: | :--- | :--- |
| <img src="docs/assets/runtime.webp" alt="Graphite foundation tile with an amber notch" width="104"> | 📦 **Static app runtime**<br><code>runtime</code><br>Run your own static binary with a CA trust store. | [ARM64 · 136 kB](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.5/runtime-arm64.json)<br>[AMD64 · 136 kB](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.5/runtime-amd64.json) |
| <img src="docs/assets/standard.webp" alt="Optical scanner examining a graphite tile" width="104"> | 🔍 **Vulnerability scanner**<br><code>standard</code><br>Inventory container images and filesystems, then match packages against advisories. | [ARM64 · 6.21 MB](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.5/standard-arm64.json)<br>[AMD64 · 6.69 MB](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.5/standard-amd64.json) |
| <img src="docs/assets/module-candidate.webp" alt="Exposed cryptographic chip in a gold contact frame" width="104"> | 🔐 **Crypto module evaluation**<br><code>module-candidate</code><br>Check the scanner’s pinned Go Cryptographic Module and startup mode. | [ARM64 · 6.17 MB](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.5/module-candidate-arm64.json)<br>[AMD64 · 6.66 MB](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.5/module-candidate-amd64.json) |

### Application bases

| Target | Use it when | Release records |
| :--- | :--- | :--- |
| 🥟 **Bun** · `bun` | Your API, worker or CLI executes JavaScript or TypeScript using Bun. Copy a bundle or production dependencies from a build stage. | [ARM64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/bun-arm64.json) · [AMD64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/bun-amd64.json) |
| 🌀 **Debian 13** · `debian` | Your native Linux binary needs the glibc loader or system OpenSSL. Typical consumers include cgo services and dynamically linked Rust or C applications. | [ARM64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/debian-arm64.json) · [AMD64](https://github.com/usetelesis/images/releases/download/v0.1.0-rc.6/debian-amd64.json) |

**RC6 evaluation status.** On each architecture the release scan reported zero Critical matches, three High for Bun and ten High for Debian. Two Bun matches refer to glibc fixes newer than the bundled version. These findings block stable promotion. [Per-digest results and full reports](https://github.com/usetelesis/images/releases/tag/v0.1.0-rc.6)

Use the smaller `runtime` when your executable is fully static. For Bun and Debian, Telesis preserves pinned upstream filesystem layers and adds non-root execution, signed release records, SBOM verification and daily scans. [Application Dockerfile examples](deploy/distroless/README.md#bun-and-debian-application-runtimes)

The module candidate checks the cryptographic module version and mode at startup. Deployment-level FIPS compliance requires evaluating the operating environment and cryptographic services against the module security policy. [Cryptographic boundary](deploy/distroless/README.md#cryptographic-boundary)

## Pull and verify

RC6 is distributed through [GitHub Packages](https://github.com/orgs/usetelesis/packages/container/package/images) and [Docker Hub](https://hub.docker.com/r/usetelesis/images/tags). Docker Hub tags include the release, target and CPU architecture. For example:

```sh
docker pull usetelesis/images:v0.1.0-rc.6-bun-arm64
docker pull usetelesis/images:v0.1.0-rc.6-debian-amd64
```

Choose a [release](https://github.com/usetelesis/images/releases) and its platform record. The example runs the ARM64 standard scanner. For an AMD64 host, set `name=standard-amd64`. The GHCR image is publicly pullable.

```sh
set -eu
TAG=v0.1.0-rc.6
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

## Security reports

| Question | Where to look |
| :--- | :--- |
| What did the scanner find at release time? | [Release notes](https://github.com/usetelesis/images/releases) list matches by platform digest. The attached security report includes advisories, affected versions and available fixes. |
| Has a new advisory appeared since release? | [Daily analysis](https://github.com/usetelesis/images/actions/workflows/security.yml) checks the newest published release and newest stable release. Open a run summary for scan time and counts, or select **Run workflow** to check an older tag. |
| What happens when a scan fails? | An incomplete scan blocks publication. Stable releases also require zero High or Critical matches across every released platform image. [Release policy](RELEASING.md) |

## Build and release

| Explore | Source |
| :--- | :--- |
| **Build an image** | [Dockerfile](deploy/distroless/Dockerfile) · [Build and verification runbook](deploy/distroless/README.md) |
| **Review the implementation** | [Scanner source](backend/cmd/vulnscan) · [OCI archive verifier](deploy/distroless/verify.py) |
| **Ship or roll back** | [Maintainer procedure](RELEASING.md) · [Native release jobs](https://github.com/usetelesis/images/actions/workflows/release.yml) |
| **Get the artifacts** | [Container registry](https://github.com/orgs/usetelesis/packages/container/package/images) · [Downloads and checksums](https://github.com/usetelesis/images/releases) |
