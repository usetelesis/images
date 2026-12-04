#!/usr/bin/env bash
# Publish from a protected release job. Stdout is the verified JSON release record.
set -euo pipefail
repo=${1:?usage: publish.sh <registry/repository> <runtime|standard|module-candidate> <linux/arch> <commit>}
target=${2:?missing target}
platform=${3:?missing platform}
commit=${4:?missing source commit}
if [[ "${GITHUB_WORKFLOW_REF:-}" == "usetelesis/images/.github/workflows/release.yml@refs/tags/"* && "${GITHUB_SHA:-}" == "$commit" ]]; then
  sign_args=()
  verify_args=(--certificate-identity "https://github.com/$GITHUB_WORKFLOW_REF" --certificate-oidc-issuer https://token.actions.githubusercontent.com)
else
  : "${COSIGN_KMS_KEY:?set the release KMS key URI}"
  : "${COSIGN_PUBLIC_KEY:?set the independently trusted public key path}"
  [[ -r "$COSIGN_PUBLIC_KEY" && "$COSIGN_KMS_KEY" == *kms://* ]] || exit 2
  sign_args=(--key "$COSIGN_KMS_KEY")
  verify_args=(--key "$COSIGN_PUBLIC_KEY")
fi
[[ "$repo" =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+$ && "$commit" =~ ^[a-f0-9]{40}$ ]] || exit 2
for command in git python3 go docker skopeo cosign jq; do command -v "$command" >/dev/null; done
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Use only tracked inputs from this revision, including its builder and verifier.
root=$(git -C "$here" rev-parse --show-toplevel)
git -C "$root" archive "$commit" backend deploy/distroless | tar -x -C "$work"
builder="$work/deploy/distroless"
archive="$work/image.tar"
"$builder/build.sh" "$target" "$platform" "$archive" "$commit" "$(git -C "$root" show -s --format=%ct "$commit")" >&2
python3 "$builder/verify.py" "$archive" "$target" "$platform" > "$work/inspection.json"
jq -e --arg commit "$commit" '(.metadata.revision == $commit) and (.metadata.version == ("git-" + $commit))' "$work/inspection.json" >/dev/null
digest=$(jq -er '.image_index | select(test("^sha256:[a-f0-9]{64}$"))' "$work/inspection.json")
ref="$repo@$digest"
if [[ "$target" != runtime ]]; then
  local_image="telesis-release-check:$target"
  skopeo copy "oci-archive:$archive" "docker-daemon:$local_image" >&2
  run=(docker run --rm --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges)
  case "$target" in
    debian)
      cat > "$work/hello.c" <<'C'
#include <stdio.h>
#include <unistd.h>
#include <gnu/libc-version.h>
int main(void) {
    printf("glibc %s, uid %u\n", gnu_get_libc_version(), (unsigned)getuid());
    return getuid() == 65532 ? 0 : 1;
}
C
      cc "$work/hello.c" -o "$work/hello"
      "${run[@]}" -v "$work/hello:/app:ro" "$local_image" /app >&2
      ;;
    bun)
      cat > "$work/server.ts" <<'TS'
const expected: string = "Telesis";
if (process.getuid?.() !== 65532 || Bun.version !== "1.4.5") throw Error("unexpected runtime");
const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(expected) });
try {
  if (await (await fetch(server.url)).text() !== expected) throw Error("HTTP response mismatch");
} finally { server.stop(true); }
TS
      chmod 0444 "$work/server.ts"
      "${run[@]}" -v "$work/server.ts:/server.ts:ro" "$local_image" /server.ts >&2
      ;;
    *) "${run[@]}" "$local_image" crypto-status >&2 ;;
  esac
  if [[ "$target" == module-candidate ]]; then
    rc=0
    "${run[@]}" -e GODEBUG=fips140=off "$local_image" crypto-status >"$work/disabled.log" 2>&1 || rc=$?
    [[ "$rc" == 1 ]] && grep -Fxq 'vulnscan requires Go Cryptographic Module v1.0.0 in FIPS mode' "$work/disabled.log" || exit 1
  fi
fi
# The content-derived tag also permits retries when BuildKit evidence timestamps change.
tag="$target-${platform#linux/}-${digest#sha256:}"
skopeo copy --all --preserve-digests "oci-archive:$archive" "docker://$repo:$tag" >&2
skopeo inspect --raw "docker://$repo:$tag" > "$work/remote-index"
python3 - "$work/remote-index" "$digest" <<'PY'
import hashlib, pathlib, sys
if "sha256:" + hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    sys.exit("registry index differs from the verified archive")
PY
cosign sign --yes "${sign_args[@]}" -a "source_commit=$commit" "$ref" >&2
cosign verify "${verify_args[@]}" -a "source_commit=$commit" "$ref" >&2
if [[ -n "${RELEASE_ARCHIVE:-}" ]]; then
  cp "$archive" "$RELEASE_ARCHIVE"
fi
jq --arg ref "$ref" --arg commit "$commit" --arg target "$target" \
  '. + {reference: $ref, source_commit: $commit, target: $target}' "$work/inspection.json"
