#!/usr/bin/env bash
set -euo pipefail
tag=${1:?expected release tag}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]]
repo=usetelesis/images
src=ghcr.io/$repo
dst=docker.io/$repo
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release view "$tag" -R "$repo" --json isDraft --jq .isDraft | grep -qx false
commit=$(gh api "repos/$repo/commits/$tag" --jq .sha)
gh release download "$tag" -R "$repo" -p '*.json' -D "$work"
case "$tag" in
  v0.1.0-rc.1|v0.1.0-rc.2|v0.1.0-rc.3|v0.1.0-rc.5) printf '%s\n' runtime standard module-candidate > "$work/targets" ;;
  *) gh api -H 'Accept: application/vnd.github.raw+json' "repos/$repo/contents/deploy/distroless/targets.txt?ref=$commit" > "$work/targets" ;;
esac
test -s "$work/targets"
trust=(--certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
       --certificate-oidc-issuer https://token.actions.githubusercontent.com -a "source_commit=$commit")
while read -r target; do
  [[ "$target" =~ ^[a-z][a-z0-9-]*$ ]]
  for arch in amd64 arm64; do
    digest=$(jq -er --arg t "$target" --arg a "$arch" --arg c "$commit" --arg src "$src" '
      select(.target==$t and .platform=={os:"linux",architecture:$a} and .source_commit==$c)
      | select(.reference==($src+"@"+.image_index)) | .image_index | select(test("^sha256:[0-9a-f]{64}$"))' "$work/$target-$arch.json")
    ref="$src@$digest"
    dest_tag="$tag-$target-$arch"
    cosign verify "${trust[@]}" "$ref" >/dev/null
    skopeo copy --all --preserve-digests "docker://$ref" "docker://$dst:$dest_tag"
    # The pinned release signer publishes tag-based Cosign signatures.
    sig=$(cosign triangulate "$ref")
    skopeo copy --all --preserve-digests "docker://$sig" "docker://$dst:${sig##*:}"
    cosign verify "${trust[@]}" "$dst@$digest" >/dev/null
    skopeo inspect --no-creds --raw "docker://$dst:$dest_tag" > "$work/index"
    [[ "sha256:$(sha256sum "$work/index" | cut -d' ' -f1)" == "$digest" ]]
    printf '`%s` → `%s`\n' "$dst:$dest_tag" "$digest" >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
  done
done < "$work/targets"
