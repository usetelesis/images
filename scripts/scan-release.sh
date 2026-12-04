#!/usr/bin/env bash
set -euo pipefail
records=${1:?directory containing release records}
tag=${2:?release tag}
commit=${3:?release commit}
out=${4:?report directory}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ && "$commit" =~ ^[0-9a-f]{40}$ ]]
mkdir -p "$out"
grype=${GRYPE:-grype}
"$grype" db update
"$grype" db status -o json > "$out/database.json"
identity="https://github.com/usetelesis/images/.github/workflows/release.yml@refs/tags/$tag"
# Older release records predate the versioned target list.
case "$tag" in
  v0.1.0-rc.1|v0.1.0-rc.2|v0.1.0-rc.3|v0.1.0-rc.5) printf '%s\n' runtime standard module-candidate > "$out/targets.txt" ;;
  *) gh api -H 'Accept: application/vnd.github.raw+json' "repos/usetelesis/images/contents/deploy/distroless/targets.txt?ref=$commit" > "$out/targets.txt" ;;
esac
test -s "$out/targets.txt"
while read -r target; do
  [[ "$target" =~ ^[a-z][a-z0-9-]*$ ]]
  for arch in arm64 amd64; do
    name="$target-$arch"
    record="$records/$name.json"
    ref=$(jq -er --arg t "$target" --arg a "$arch" --arg c "$commit" '
      select(.target==$t and .platform=={os:"linux",architecture:$a} and .source_commit==$c)
      | select(.image_index|test("^sha256:[0-9a-f]{64}$"))
      | select(.reference=="ghcr.io/usetelesis/images@"+.image_index) | .reference' "$record")
    cosign verify --certificate-identity "$identity" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      -a "source_commit=$commit" "$ref" > /dev/null
    manifest=$(jq -er '.image_manifest | select(test("^sha256:[0-9a-f]{64}$"))' "$record")
    skopeo inspect --raw "docker://$ref" | jq -e --arg m "$manifest" --arg a "$arch" \
      'any(.manifests[]; .digest==$m and .platform=={os:"linux",architecture:$a})' >/dev/null
    GRYPE_DB_AUTO_UPDATE=false "$grype" "registry:ghcr.io/usetelesis/images@$manifest" -o json > "$out/$name.json"
    jq -e '(.matches|type)=="array" and (.descriptor.version|length)>0' "$out/$name.json" >/dev/null
    jq -r --arg n "$name" --arg d "$manifest" \
      '[ $n, ("\u0060"+$d+"\u0060"), ([.matches[]|select(.vulnerability.severity=="Critical")]|length), ([.matches[]|select(.vulnerability.severity=="High")]|length), (.matches|length)] | "| "+(map(tostring)|join(" | "))+" |"' \
      "$out/$name.json" >> "$out/rows.tmp"
  done
done < "$out/targets.txt"
{
  echo "## Vulnerability matches for $tag"
  echo
  echo "Scanned at $(date -u +%FT%TZ) with Grype $("$grype" version -o json | jq -r .version). Counts are package/advisory matches."
  echo
  echo '| Image | Platform manifest | Critical | High | Total |'
  echo '| --- | --- | ---: | ---: | ---: |'
  cat "$out/rows.tmp"
} > "$out/summary.md"
rm "$out/rows.tmp"
cat "$out/summary.md" >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
