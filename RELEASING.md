# Release procedure

1. Review the source and pinned dependencies on main. Record user-visible changes and any compatibility or crypto-boundary changes in the pull request. For security fixes, migrations or direct commits, add releases/TAG.md before tagging. Its contents are included verbatim above the generated notes. Use vMAJOR.MINOR.PATCH-rc.N for a candidate and vMAJOR.MINOR.PATCH for a stable release.
2. Tag the reviewed commit and push the new tag. The [release workflow](.github/workflows/release.yml) builds all three targets on native AMD64 and ARM64. Each job verifies the archive contents, metadata, SBOM and provenance. Scanner jobs run the binary in a restricted container. The module candidate must refuse startup when FIPS mode is disabled.
3. Each job preserves the OCI index on GHCR, verifies the remote digest, signs it with the tag workflow identity and verifies the signature. The final job waits for all six records and archives. It verifies the signed indexes and their platform descriptors before scanning the actual platform images with Grype.
4. Candidates publish their findings. Stable releases require zero High and Critical matches across all six images. Investigate findings by package, installed version, advisory, fixed version and digest. Resolve the dependency or upstream image and rebuild under a new tag. A scanner error blocks publication.
5. The final job generates notes using GitHub changes, adds the scan table, source and workflow links, and uploads all archives, records, SHA256SUMS and the full scan report to a draft. It publishes after upload succeeds. Confirm anonymous access to one recorded digest and the checksum file from the resulting release.
6. For an interrupted job, inspect the failing step and rerun failed jobs. Uploads can be retried against an unpublished draft. For a public release, create a new tag. Keep previous records, signatures, archives and advisories available to consumers.

## Rollback and incident response

Pin deployments back to a previously verified index digest and verify its current scan results. For a newly disclosed vulnerability, run the security workflow for the affected tag, identify affected manifests and publish remediation in the next release notes. If a signing workflow is compromised, block the affected workflow identity or digests at admission and investigate before trusting later signatures.

## Release evidence

[Releases and notes](https://github.com/usetelesis/images/releases) · [Registry](https://github.com/orgs/usetelesis/packages/container/package/images) · [Build history](https://github.com/usetelesis/images/actions/workflows/release.yml) · [Daily scan history](https://github.com/usetelesis/images/actions/workflows/security.yml)
