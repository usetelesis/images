# Telesis distroless images

[Release downloads](https://github.com/usetelesis/images/releases) · [Container registry](https://github.com/orgs/usetelesis/packages/container/package/images) · [Live vulnerability analysis](https://github.com/usetelesis/images/actions/workflows/security.yml) · [Build and verification runbook](deploy/distroless/README.md)

| Target | Contents | Supported platforms |
| --- | --- | --- |
| runtime | CA roots, license and package metadata for static applications | Linux AMD64 and ARM64 |
| standard | Runtime plus the Telesis vulnerability scanner | Linux AMD64 and ARM64 |
| module-candidate | Scanner using the pinned Go Cryptographic Module with a startup mode check | Linux AMD64 and ARM64 |

Inspect the [Dockerfile](deploy/distroless/Dockerfile), [scanner](backend/cmd/vulnscan) and [archive verifier](deploy/distroless/verify.py). The module candidate is available for deployment evaluation. Its startup check establishes the module version and mode. Deployment-level compliance requires assessment against the module security policy.

## Pull and verify

Choose a tag from Releases and set TAG below. Each platform record contains the exact signed index reference, platform manifest, source revision and OCI labels. Public pulls work without a registry account.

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

For offline review, download the matching OCI tar and verify its SHA-256 against SHA256SUMS. Run the archive verifier from the recorded source revision and compare its image_index value with the signed digest. The signed index binds the platform filesystem, SPDX inventory and SLSA build provenance.

## Security reports

The [scan workflow](https://github.com/usetelesis/images/actions/workflows/security.yml) refreshes the advisory database and scans the newest published release and newest stable release daily. Maintainers can select an older tag with **Run workflow**. Open a run summary for the digest, scan time and Critical, High and total match counts. Download the security-analysis artifact for individual advisories, affected package versions and available fixes. A failed scan or missing database is an incomplete assessment. A completed scan with High or Critical matches requires triage. New advisories can affect an unchanged image.

## Maintenance

See the [release procedure](RELEASING.md) for tagging, release notes, promotion, recovery and rollback.
