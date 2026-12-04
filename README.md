![Telesis Distroless Images — an exploded graphite module with an amber core](docs/assets/distroless-cover.webp)

[![CI](https://github.com/usetelesis/images/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/usetelesis/images/actions/workflows/ci.yml) [![Live image security analysis](https://github.com/usetelesis/images/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/usetelesis/images/actions/workflows/security.yml)

**Four files make up the runtime. A fifth turns it into a vulnerability scanner.** The shared layer carries CA roots, package metadata and licensing. The scanner adds one statically linked Go executable. Each release lets you trace those files from a signed registry digest back to their source and build record.

[📦 Images](#image-catalog)　·　[⬇ Pull and verify](#pull-and-verify)　·　[🔎 Security reports](#security-reports)　·　[🛠 Build and release](#build-and-release)

## Image catalog

All three targets run as a non-root user on Linux ARM64 and AMD64. Sizes below are compressed layer bytes for [v0.1.0-rc.5](https://github.com/usetelesis/images/releases/tag/v0.1.0-rc.5), rounded in decimal units.

| Target | Choose it for | ARM64 | AMD64 |
| :--- | :--- | ---: | ---: |
| **`runtime`** | Running your own static application with a CA trust store | 136 kB | 136 kB |
| **`standard`** | Scanning container images and filesystem inventories | 6.21 MB | 6.69 MB |
| **`module-candidate`** | Evaluating the scanner with the pinned Go Cryptographic Module and a startup mode check | 6.17 MB | 6.66 MB |

The module candidate checks the cryptographic module version and mode at startup. Deployment-level FIPS compliance requires evaluating the operating environment and cryptographic services against the module security policy. [Cryptographic boundary](deploy/distroless/README.md#cryptographic-boundary)

## Pull and verify

Choose a [release](https://github.com/usetelesis/images/releases) and its platform record. The example runs the ARM64 standard scanner. For an AMD64 host, set `name=standard-amd64`. The GHCR image is publicly pullable.

```sh
set -eu
TAG=v0.1.0-rc.5
name=standard-arm64
gh release download "$TAG" -R usetelesis/images -p "$name.json" -p SHA256SUMS
grep "  $name.json$" SHA256SUMS | sha256sum -c -
ref=$(jq -er .reference "$name.json")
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
| What happens when a scan fails? | An incomplete scan blocks publication. Stable releases also require zero High or Critical matches across all six platform images. [Release policy](RELEASING.md) |

## Build and release

| Explore | Source |
| :--- | :--- |
| **Build an image** | [Dockerfile](deploy/distroless/Dockerfile) · [Build and verification runbook](deploy/distroless/README.md) |
| **Review the implementation** | [Scanner source](backend/cmd/vulnscan) · [OCI archive verifier](deploy/distroless/verify.py) |
| **Ship or roll back** | [Maintainer procedure](RELEASING.md) · [Native release jobs](https://github.com/usetelesis/images/actions/workflows/release.yml) |
| **Get the artifacts** | [Container registry](https://github.com/orgs/usetelesis/packages/container/package/images) · [Downloads and checksums](https://github.com/usetelesis/images/releases) |
