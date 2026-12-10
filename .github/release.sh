#!/usr/bin/env bash
set -euo pipefail

tag=${1:?specify an annotated release tag}
asset=tcp-boost-linux-amd64
if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]]; then
    echo "Invalid version tag: $tag" >&2
    exit 1
fi
if [[ $(git cat-file -t "refs/tags/$tag") != tag ]]; then
    echo "Use an annotated tag for the release notes" >&2
    exit 1
fi
if [[ $(git rev-parse "refs/tags/$tag^{commit}") != "$(git rev-parse HEAD)" ]]; then
    echo "The checked-out commit does not match the release tag" >&2
    exit 1
fi
test -s "$asset"
notes=$(mktemp "${RUNNER_TEMP:-/tmp}/tcp-boost-notes.XXXXXX")
trap 'rm -f "$notes"' EXIT
git for-each-ref --format='%(contents:subject)%0a%(contents:body)' "refs/tags/$tag" > "$notes"
if ! LC_ALL=C grep -q '[^[:space:]]' "$notes" || LC_ALL=C grep -q '[^[:print:][:space:]]' "$notes"; then
    echo "Use a short English release note in the annotated tag" >&2
    exit 1
fi
release_flags=()
if [[ $tag == *-* ]]; then
    release_flags+=(--prerelease)
fi
gh release create "$tag" "$asset" --verify-tag --title "$tag" --notes-file "$notes" "${release_flags[@]}"
