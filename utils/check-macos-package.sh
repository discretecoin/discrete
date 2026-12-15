#!/usr/bin/env bash
set -euo pipefail

archive=${1:?Usage: check-macos-package.sh package.zip}
target=${MACOSX_DEPLOYMENT_TARGET:?Set MACOSX_DEPLOYMENT_TARGET}
package=$(basename "$archive" .zip)
work=$(mktemp -d "${TMPDIR:-/tmp}/discrete-macos-package.XXXXXX")
trap 'rm -rf "$work"' EXIT

unzip -q "$archive" -d "$work"
mkdir "$work/home"

for executable in "$work/$package/"*; do
    xcrun lipo -verify_arch arm64 "$executable"
    minimum=$(xcrun otool -l "$executable" | awk '$1 == "minos" { print $2 }')
    if [[ "$minimum" != "$target" ]]; then
        printf '%s: expected macOS target %s, found %s\n' "$executable" "$target" "$minimum" >&2
        exit 1
    fi
    xcrun otool -L "$executable" | awk -v file="$executable" '
        /^[[:space:]]/ && $1 !~ /^\/(usr\/lib|System\/Library)\// {
            print file ": unexpected dynamic dependency " $1 > "/dev/stderr"
            bad = 1
        }
        END { if (bad) exit 1 }
    '
done

printf 'Testing packaged CLI startup on macOS %s\n' "$(sw_vers -productVersion)"
cd "$work"
for name in discreted simplewallet greenwallet walletd admin-tools; do
    env -i HOME="$work/home" PATH=/usr/bin:/bin LC_ALL=C "$work/$package/$name" --help > "$name.log" 2>&1 || {
        cat "$name.log" >&2
        exit 1
    }
    test -s "$name.log"
    printf '%s --help passed\n' "$name"
done
