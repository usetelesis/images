#!/usr/bin/env bash
set -euo pipefail
tag=${GITHUB_REF_NAME:?}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]]
pre=false
if [[ "$tag" == *-* ]]; then
  pre=true
else
  jq -es '[.[] | .matches[]? | select(.vulnerability.severity=="Critical" or .vulnerability.severity=="High")] | length==0' analysis/*.json >/dev/null
fi
while read -r t; do
  for a in amd64 arm64; do test -s "assets/$t-$a.oci.tar"; test -s "assets/$t-$a.json"; done
done < deploy/distroless/targets.txt
tar czf assets/security-analysis.tar.gz -C analysis .
(cd assets && sha256sum *.tar *.json *.gz > SHA256SUMS)
notes=$(mktemp)
trap 'rm -f "$notes"' EXIT
{
  if [[ -f "releases/$tag.md" ]]; then cat "releases/$tag.md"; echo; fi
  gh api --method POST "repos/$GITHUB_REPOSITORY/releases/generate-notes" -f tag_name="$tag" --jq .body
  echo
  echo '### Image footprint'
  echo
  echo '| Target | Architecture | Compressed layer bytes | Runtime files |'
  echo '| --- | --- | ---: | ---: |'
  jq -r '"| \(.target) | \(.platform.architecture) | \(.compressed_layers_bytes) | \(.runtime_files|length) |"' assets/*.json
  echo
  cat analysis/summary.md
  echo
  echo "Download the OCI archive and JSON record for your platform. Verify SHA256SUMS and the signed index before deployment."
  echo
  echo "[Pinned source](https://github.com/$GITHUB_REPOSITORY/tree/$GITHUB_SHA) · [Verification guide](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/README.md) · [Native builds and signatures](https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID) · [Ongoing scans](https://github.com/$GITHUB_REPOSITORY/actions/workflows/security.yml)"
} > "$notes"
if state=$(gh release view "$tag" --json isDraft --jq .isDraft); then
  if [[ "$state" != true ]]; then echo 'Release is already public. Use a new tag for changes.' >&2; exit 1; fi
else
  gh release create "$tag" --verify-tag --draft --prerelease="$pre" --title "Telesis distroless images $tag" --notes-file "$notes"
fi
gh release upload "$tag" assets/* --clobber
gh release edit "$tag" --draft=false --prerelease="$pre" --notes-file "$notes"
