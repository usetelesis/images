# Telesis images

Build and inspect the Telesis distroless runtime, standalone vulnerability scanner, and scanner candidate using the pinned Go Cryptographic Module. Each archive includes a package inventory and build provenance.

The [Dockerfile](deploy/distroless/Dockerfile) and [scanner source](backend/cmd/vulnscan) are in this repository. Follow the [build and release guide](deploy/distroless/README.md) to build a target, verify its OCI metadata, inspect its contents and check its cryptographic mode.
