#!/usr/bin/env bash
set -euo pipefail

release=$(realpath .github/release.sh)
work=$(mktemp -d "${TMPDIR:-/tmp}/tcp-boost-release.XXXXXX")
trap 'rm -r -- "$work"' EXIT
cd "$work"
git init -q
git -c user.name=Test -c user.email=test@example.invalid commit --allow-empty -qm 'Add proxy test'
git -c user.name=Test -c user.email=test@example.invalid tag -a v0.1.0-test.4 -m 'Add proxy test'
git -c user.name=Test -c user.email=test@example.invalid tag -a v0.1.0 -m 'Add proxy test'
git tag v0.2.0
git -c user.name=Test -c user.email=test@example.invalid tag -a v0.2.1 -m ''
git -c user.name=Test -c user.email=test@example.invalid tag -a v0.2.2 -m '测试版'
printf asset > tcp-boost-linux-amd64
cat > gh <<'SH'
#!/bin/sh
set -eu
printf yes > call
test "$1" = release
test "$2" = create
test "$3" = "$EXPECTED_TAG"
test "$4" = tcp-boost-linux-amd64
test "$5" = --verify-tag
test "$6" = --title
test "$7" = "$EXPECTED_TAG"
test "$8" = --notes-file
test "$(cat "$9")" = 'Add proxy test'
shift 9
if [ "$EXPECTED_PRERELEASE" = 1 ]; then
    test "$#" = 1 && test "$1" = --prerelease
else
    test "$#" = 0
fi
SH
chmod +x gh
export PATH="$work:$PATH"
EXPECTED_TAG=v0.1.0-test.4 EXPECTED_PRERELEASE=1 bash "$release" v0.1.0-test.4
test -s call
rm call
EXPECTED_TAG=v0.1.0 EXPECTED_PRERELEASE=0 bash "$release" v0.1.0
test -s call
rm call
reject() {
    # If release mistakenly reaches gh, fail even when gh is already rejecting arguments.
    if EXPECTED_TAG="$1" EXPECTED_PRERELEASE=0 bash "$release" "$1"; then
        echo "Unexpected release for $1" >&2
        exit 1
    fi
    test ! -e call
}
reject v0.2.0
reject v0.2.1
reject v0.2.2
reject vlatest
rm tcp-boost-linux-amd64
reject v0.1.0
printf asset > tcp-boost-linux-amd64
git -c user.name=Test -c user.email=test@example.invalid commit --allow-empty -qm 'Fix rollback'
reject v0.1.0
printf 'Release notes, asset and prerelease flags verified\n'
