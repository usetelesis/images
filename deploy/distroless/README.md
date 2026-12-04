# Telesis distroless images

The first consumer is the standalone vulnerability scanner. The reusable runtime contains a Debian CA bundle, its package record and copyright, and Debian release metadata. The application image adds one statically compiled Go executable. Both default to UID and GID 65532. Tools that need Git, a shell, shared libraries or timezone data need their own runtime design.

## Build and inspect

From the repository root, use Docker Buildx with an OCI-capable builder, Python 3 and Go with support for `go version -m -json`.

```sh
deploy/distroless/build.sh module-candidate linux/arm64 /tmp/scanner.oci.tar
python3 deploy/distroless/verify.py /tmp/scanner.oci.tar module-candidate linux/arm64
docker load --input /tmp/scanner.oci.tar
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  telesis-local/vulnscan:module-candidate crypto-status
```

Select `runtime` for the empty application base or `standard` for the default scanner. Both Linux ARM64 and AMD64 build targets are available. Load the archive on a compatible host. For scans, add `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m` to give the process temporary writable cache space. Adjust the limit for the workload.

The verifier checks the selected platform, layer contents, user, entrypoint, Go binary build settings, SPDX inventory and SLSA provenance against the application manifest digest. Buildx exports the evidence alongside the image in the local archive. These attestations are unsigned. A party able to replace the archive can also replace its evidence.

## Cross-compilation

Choose the **deployment** platform when calling the builder. For example, on Apple Silicon with a Linux ARM64 Buildx worker, build and inspect the Linux AMD64 scanner with:

```sh
deploy/distroless/build.sh standard linux/amd64 /tmp/standard-amd64.oci.tar
python3 deploy/distroless/verify.py /tmp/standard-amd64.oci.tar standard linux/amd64
```

For the reverse direction, select `linux/arm64` on an AMD64 worker. The Go compiler runs on the worker architecture. BuildKit passes the requested OS and architecture to Go, with cgo disabled. The verifier reads the binary's build settings from the archive. Release smoke tests then execute the workload on a native runner for each architecture before signing.

| Application | What to build for the deployment platform |
| --- | --- |
| Static Go service on `runtime` | Compile the application with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` or `arm64`. Copy the executable into the matching runtime image. |
| Native service on `debian` | Build on the target architecture or use a target C/C++ toolchain and a compatible Debian sysroot. Check all linked libraries are present. |
| JavaScript or TypeScript on `bun` | A pure JS bundle can be shared by both platforms. Select the matching Bun image and build any native addons for its Linux architecture and ABI. |

Published tags carry an architecture suffix. Supply the matching tag or verified digest as the final base for each platform. Running a foreign binary locally requires emulation or a remote runner of that architecture.

## Cryptographic boundary

The candidate pins Go 1.27.4 and the v1.0.0-c2097c7c snapshot of the Go Cryptographic Module. At startup the scanner checks that Go reports module version v1.0.0 and FIPS mode enabled. Setting `GODEBUG=fips140=off` must make the candidate exit with status 1 before processing a command. The standard scanner also exposes `crypto-status` for comparison.

CMVP certificate 5247 applies to the Go Cryptographic Module. A deployment claim requires mapping the actual host, entropy source, services and cryptographic call paths to the module security policy. The startup check alone cannot establish those conditions or validate the entire scanner image. See the [Go FIPS guidance](https://go.dev/doc/security/fips140) and [NIST certificate and linked security policy](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5247).

## Public releases

See the [maintainer release procedure](../../RELEASING.md) and [public keyless signature verification instructions](../../README.md). The following KMS procedure is an alternative for independently hosted builds.

## Host a reviewable release

Use a dedicated OCI repository with TLS, immutable release tags and read-only consumer access. Give the release job short-lived credentials for that repository and signing access to the release KMS key. Keep deletion and retention administration separate. Retain the index, platform images, evidence and signatures together. Configure the registry to support Cosign signatures and OCI indexes with attestation manifests.

Run the publisher from a protected release job against an approved full Git commit, after the native checks above pass. It builds from tracked files at that revision, verifies the archive, copies all manifests, checks the remote index bytes, signs the digest and source commit, and verifies the signature. An interrupted job can leave an unsigned image in the registry. Admission must require the trusted signature before deployment. Configure a registry and KMS identity before using this workflow.

```sh
export COSIGN_KMS_KEY='gcpkms://projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY/versions/VERSION'
export COSIGN_PUBLIC_KEY=/path/to/trusted-release.pub
deploy/distroless/publish.sh "$REGISTRY_REPOSITORY" standard linux/arm64 "$APPROVED_COMMIT" > release.json
```

Distribute the completed JSON record alongside the release and publish the trusted verification key through an independently controlled channel. Include reviewer-accessible source at the recorded commit, the Dockerfile and the SBOM and provenance from the index. Provide source access to the intended audience before calling a release publicly reviewable. The index SHA-256 covers the platform image and both build evidence documents. Pin deployments to the full reference in the record. Consumers can independently verify the signature, copy the evidence and inspect the filesystem inventory:

```sh
ref=$(jq -er .reference release.json)
commit=$(jq -er .source_commit release.json)
cosign verify --key /path/to/trusted-release.pub -a "source_commit=$commit" "$ref"
skopeo copy --all --preserve-digests "docker://$ref" oci-archive:review.oci.tar
python3 deploy/distroless/verify.py review.oci.tar "$(jq -r .target release.json)" \
  "$(jq -r '.platform | .os + "/" + .architecture' release.json)"
```

Compare the verified image_index with the digest in the signed reference. On a vulnerability or signing-key incident, block affected digests in admission, rotate compromised credentials, and publish a new signed release record.

## Inspect image metadata

Every target carries OCI title, description, vendor, project URL, source repository, revision-specific documentation, full Git revision, version and UTC creation time. These appear in the Docker config labels and in both the OCI image manifest and index annotations. The build normalizes creation time to the source commit timestamp. Local builds with pending source changes append `-dirty` to the version. The publisher builds a clean Git archive and checks the embedded revision and version before signing. License terms for bundled packages are recorded in the inventory and package copyright file. The runtime starts from scratch, so the Go builder digest belongs in provenance.

```sh
python3 deploy/distroless/verify.py "$archive" "$target" "$platform" | jq .metadata
docker image inspect "telesis-local/vulnscan:$target" --format '{{json .Config.Labels}}' | jq
```


## Runtime contents and dependency budget

The shared base is one layer with four data files. The scanner adds one statically linked Go executable in a second layer. The verifier checks exact paths, root ownership, file and directory modes, and rejects extra files, special files, links and extended attributes. Read-only deployment and dropped capabilities are runtime settings.

SQLite reads RPM inventories, the PostgreSQL client builds offline advisory indexes, and the container registry client supports registry authentication and image transport. The Docker build toolchain and SBOM generator run outside the final image. The release footprint table reports compressed layer bytes per architecture. The release JSON records include the inventory count and exact runtime paths.

When inventorying a specific released platform, use its recorded image_manifest digest. The signed reference identifies the index that binds that manifest and the build evidence. Scanning the ARM64 platform manifest directly avoids the scanner registry client's default AMD64 index selection.

## Bun and Debian application runtimes

Use **bun** for a JS or TS service that requires the Bun runtime. Bundle your entry point with Bun's target set to bun in a build stage, or copy the production dependency tree alongside your source. Native addons must match the Linux architecture and libraries of the runtime. Use the JSON-array form of CMD, since the base sets Bun as its entrypoint.

```dockerfile
ARG BASE
FROM ${BASE}
WORKDIR /app
COPY dist/server.js .
CMD ["/app/server.js"]
```

Use **debian** for an ELF executable that requires glibc or system OpenSSL. Compile against compatible Debian libraries for the target architecture. Check the executable's shared library requirements in the build stage and supply any additional runtime libraries deliberately. The runtime omits the shell and apt.

```dockerfile
ARG BASE
FROM ${BASE}
COPY --chmod=0555 my-service /app/my-service
ENTRYPOINT ["/app/my-service"]
```

For either example, choose the matching target and architecture from Releases, verify the signed reference as described in the README, and build with `docker build --build-arg BASE="$ref" .`. Keep the four-file **runtime** for statically linked services. Bun and Debian are application bases with separate upstream lifecycles from the Telesis scanner. See the [Bun deployment guide](https://bun.com/guides/ecosystem/docker), [distroless base documentation](https://github.com/GoogleContainerTools/distroless/blob/main/base/README.md) and [locked upstream layers](upstreams.json).
