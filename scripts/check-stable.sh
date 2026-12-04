#!/usr/bin/env bash
# Evaluate every expected platform report before publishing a stable release.
set -euo pipefail
analysis=${1:?expected analysis directory}
targets=${2:?expected release target list}
test -s "$targets"
blocked=0
while read -r target; do
  [[ "$target" =~ ^[a-z][a-z0-9-]*$ ]]
  for arch in amd64 arm64; do
    name="$target-$arch"
    report="$analysis/$name.json"
    jq -e '(.matches | type) == "array" and (.descriptor.version | length) > 0' "$report" >/dev/null
    findings=$(jq -r '.matches[] | select(.vulnerability.severity == "High" or .vulnerability.severity == "Critical")
      | [.vulnerability.severity, .vulnerability.id, .artifact.name, .artifact.version,
         .vulnerability.fix.state, (.vulnerability.fix.versions | join(","))] | @tsv' "$report")
    if [[ -n "$findings" ]]; then
      printf '%s blocks stable publication\n%s\n' "$name" "$findings" >&2
      blocked=1
    else
      printf '%s passed\n' "$name"
    fi
  done
done < "$targets"
exit "$blocked"
