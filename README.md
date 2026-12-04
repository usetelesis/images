# Telesis images

Build and inspect the Telesis distroless runtime, standalone vulnerability scanner, and scanner candidate using the pinned Go Cryptographic Module. Each archive includes a package inventory and build provenance.

The [Dockerfile](deploy/distroless/Dockerfile) and [scanner source](backend/cmd/vulnscan) are in this repository. Follow the [build and release guide](deploy/distroless/README.md) to build a target, verify its OCI metadata, inspect its contents and check its cryptographic mode.

Tagged releases use native Linux runners for ARM64 and AMD64. The publisher checks the image archive and signs the index digest with the GitHub Actions workflow identity. For a release record from a tag, verify the digest and exact tag before pulling:

```sh
ref=$(jq -er .reference record.json)
commit=$(jq -er .source_commit record.json)
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/usetelesis/images/.github/workflows/release.yml@refs/tags/$TAG" \
  -a "source_commit=$commit" "$ref"
```
