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
    xcrun lipo "$executable" -verify_arch arm64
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
    # These two CLIs use exit status 1 for their help path.
    expected_status=0
    case "$name" in
        discreted|simplewallet) expected_status=1 ;;
    esac

    status=0
    env -i HOME="$work/home" PATH=/usr/bin:/bin LC_ALL=C "$work/$package/$name" --help > "$name.log" 2>&1 || status=$?
    if [[ "$status" -ne "$expected_status" ]] || ! grep -Fq -- '--help' "$name.log"; then
        printf '%s --help: expected help output and exit status %s, got exit status %s\n' "$name" "$expected_status" "$status" >&2
        cat "$name.log" >&2
        exit 1
    fi
    printf '%s --help passed\n' "$name"
done
