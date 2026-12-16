#!/usr/bin/env bash
set -euo pipefail

prefix=${1:?Usage: build-macos-dependencies.sh /absolute/install/prefix}
target=${MACOSX_DEPLOYMENT_TARGET:?Set MACOSX_DEPLOYMENT_TARGET}
jobs=$(sysctl -n hw.ncpu)
work=$(mktemp -d "${TMPDIR:-/tmp}/discrete-macos-deps.XXXXXX")
trap 'rm -rf "$work"' EXIT

boost_version=1.91.0
boost_archive=boost_1_91_0.tar.bz2
openssl_version=3.5.10
openssl_archive="openssl-$openssl_version.tar.gz"
target_flag="-mmacosx-version-min=$target"
availability_flag=-Werror=unguarded-availability-new

download() {
    local url=$1 archive=$2 digest=$3
    curl --fail --silent --show-error --location --retry 3 --output "$archive" "$url"
    printf '%s  %s\n' "$digest" "$archive" | shasum -a 256 -c -
    tar -xf "$archive"
}

cd "$work"
download "https://archives.boost.io/release/$boost_version/source/$boost_archive" \
    "$boost_archive" de5e6b0e4913395c6bdfa90537febd9028ea4c0735d2cdb0cd9b45d5f51264f5
download "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/$openssl_archive" \
    "$openssl_archive" 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

(
    cd boost_1_91_0
    ./bootstrap.sh --with-toolset=clang \
        --with-libraries=atomic,chrono,context,coroutine,date_time,filesystem,program_options,serialization,thread \
        --prefix="$prefix/boost"
    ./b2 -j"$jobs" toolset=clang architecture=arm address-model=64 target-os=darwin \
        variant=release link=static threading=multi --layout=system \
        "cxxflags=$target_flag $availability_flag" "linkflags=$target_flag" install
)

(
    cd "openssl-$openssl_version"
    # Preserve the default config and CA locations of the previous Homebrew build.
    ./Configure darwin64-arm64-cc no-shared no-tests --libdir=lib \
        --prefix="$prefix/openssl" --openssldir=/opt/homebrew/etc/openssl@3 \
        "$target_flag" "$availability_flag"
    make -j"$jobs"
    make install_dev
)

for archive in "$prefix"/boost/lib/libboost_*.a "$prefix/openssl/lib/libcrypto.a" "$prefix/openssl/lib/libssl.a"; do
    xcrun lipo "$archive" -verify_arch arm64
    xcrun otool -l "$archive" | awk -v limit="$target" -v file="$archive" '
        function version(v, p) { split(v, p, "."); return p[1]*10000 + p[2]*100 + p[3] }
        $1 == "cmd" { legacy = ($2 == "LC_VERSION_MIN_MACOSX") }
        $1 == "minos" || (legacy && $1 == "version") {
            seen++
            if (version($2) > version(limit)) {
                print file ": found deployment target " $2 " above " limit > "/dev/stderr"
                bad = 1
            }
        }
        END {
            if (!seen) print file ": no macOS deployment metadata" > "/dev/stderr"
            if (!seen || bad) exit 1
        }
    '
done
printf 'Validated ARM64 archives for macOS %s or earlier\n' "$target"
