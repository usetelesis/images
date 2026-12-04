# Release procedure

1. Review the source and pinned dependencies on main. Record user-visible changes and any compatibility or crypto-boundary changes in the pull request. For security fixes, migrations or direct commits, add releases/TAG.md before tagging. Its contents are included verbatim above the generated notes. Use vMAJOR.MINOR.PATCH-rc.N for a candidate and vMAJOR.MINOR.PATCH for a stable release.
2. Tag the reviewed commit and push the new tag. The [release workflow](.github/workflows/release.yml) builds the versioned target list on native AMD64 and ARM64. Each job verifies the archive contents, metadata, SBOM and provenance. Scanner jobs run the binary in a restricted container. The module candidate must refuse startup when FIPS mode is disabled.
3. Each job preserves the OCI index on GHCR, verifies the remote digest, signs it with the tag workflow identity and verifies the signature. The final job waits for all target and architecture records and archives. It verifies the signed indexes and their platform descriptors before scanning the actual platform images with Grype.
4. Candidates publish their findings. Stable releases require zero High and Critical matches across all published images. Investigate findings by package, installed version, advisory, fixed version and digest. Resolve the dependency or upstream image and rebuild under a new tag. A scanner error blocks publication.
5. The final job generates notes using GitHub changes, adds the scan table, source and workflow links, and uploads all archives, records, SHA256SUMS and the full scan report to a draft. It publishes after upload succeeds. Confirm anonymous access to one recorded digest and the checksum file from the resulting release.
6. For an interrupted job, inspect the failing step and rerun failed jobs. Uploads can be retried against an unpublished draft. For a public release, create a new tag. Keep previous records, signatures, archives and advisories available to consumers.

## Check a candidate before tagging stable

Run the [live scan](https://github.com/usetelesis/images/actions/workflows/security.yml) with the candidate tag. Download its `security-analysis` artifact and run the same gate the publisher uses:

```sh
gh run download "$RUN_ID" -R usetelesis/images -n security-analysis -D analysis
scripts/check-stable.sh "analysis/$TAG" "analysis/$TAG/targets.txt"
```

Each expected architecture needs a complete report. For a blocked image, the output includes the advisory, installed package, fix status and known fixed versions. After changing a base, scan the rebuilt digests.

## Rollback and incident response

Pin deployments back to a previously verified index digest and verify its current scan results. For a newly disclosed vulnerability, run the security workflow for the affected tag, identify affected manifests and publish remediation in the next release notes. If a signing workflow is compromised, block the affected workflow identity or digests at admission and investigate before trusting later signatures.

## Release evidence

[Releases and notes](https://github.com/usetelesis/images/releases) · [Registry](https://github.com/orgs/usetelesis/packages/container/package/images) · [Build history](https://github.com/usetelesis/images/actions/workflows/release.yml) · [Daily scan history](https://github.com/usetelesis/images/actions/workflows/security.yml)

## CI on GitHub-hosted runners

Pull requests and pushes to main run one read-only check on GitHub-hosted Ubuntu. It checks script syntax and Go formatting, builds the scanner with a dependency/build cache, then exercises crypto status and a local package inventory. Markdown-only changes skip this workflow. A new push cancels obsolete CI for the same pull request. [CI runs and timings](https://github.com/usetelesis/images/actions/workflows/ci.yml)

Native AMD64 and ARM64 image builds, signing and release scans run on tags. Each architecture builds its targets on one runner so they share BuildKit layers, Go modules and compiler cache entries. Release notes report compressed bytes and runtime file counts per target. Scheduled security analysis runs on a GitHub-hosted Ubuntu runner. Release jobs upload the already compressed image layers without another compression pass.

## Mirror a release to Docker Hub

GHCR is the primary registry. The optional mirror copies each signed OCI index, its platform manifest, SBOM, provenance and Cosign signature to the public Docker Hub repository `usetelesis/images`. It verifies the destination signature and checks the anonymously readable tag against the original digest. Platform tags use the form `v0.1.0-rc.6-bun-arm64`. A successful [mirror run](https://github.com/usetelesis/images/actions/workflows/dockerhub.yml) lists the available references.

Create the public Hub repository, configure the repository Actions secret `DOCKERHUB_TOKEN` with write access to that destination and set the Actions variable `DOCKERHUB_USERNAME` to the token’s login identity. Run the mirror workflow with an existing release tag to backfill it. Subsequent tagged releases call the same workflow after publishing. A failed mirror can be rerun for the same release without rebuilding.
