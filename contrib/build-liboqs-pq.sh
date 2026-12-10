#!/usr/bin/env bash
# Build the pinned liboqs ML-DSA-44/65 prototype dependency without network access.
set -euo pipefail
umask 077

if [[ $# -ne 2 ]]; then
    echo "usage: $0 LIBOQS_0.14.0_ZIP WORK_DIR" >&2
    exit 2
fi

archive=$1
work_dir=$2
version=0.14.0
expected_sha256=ba7d635e4cb87875c35a5e0145ec40228843f12b29c9952c334c08a353c44496
expected_commit=94b421ebb82405c843dba4e9aa521a56ee5a333d
# Upstream tests/KATs/sig/kats.json, "single" entry for each algorithm.
expected_kat_44=9a196e7fb32fbc93757dc2d8dc1924460eab66303c0c08aeb8b798fb8d8f8cf3
expected_kat_65=7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072
jobs=${BUILD_JOBS:-4}

if [[ ! -f $archive ]]; then
    echo "liboqs archive not found: $archive" >&2
    exit 1
fi

# Both provenance checks must pass before any archive content is extracted.
actual_sha256=$(sha256sum -- "$archive" | awk '{print $1}')
if [[ $actual_sha256 != "$expected_sha256" ]]; then
    echo "liboqs archive SHA-256 mismatch: expected $expected_sha256, got $actual_sha256" >&2
    exit 1
fi
archive_commit=$(unzip -z "$archive" | tail -n 1)
if [[ $archive_commit != "$expected_commit" ]]; then
    echo "liboqs archive commit mismatch: expected $expected_commit, got $archive_commit" >&2
    exit 1
fi
printf 'liboqs archive verified: version=%s sha256=%s commit=%s\n' \
    "$version" "$actual_sha256" "$archive_commit"

source_dir=$work_dir/liboqs-$version
build_dir=$work_dir/oqs-build
install_dir=$work_dir/oqs-install
marker=$work_dir/.liboqs-$version-verified
if [[ -e $source_dir || -e $build_dir || -e $install_dir ]]; then
    # A bounded build may time out. Permit a retry only in the directory that
    # was created after this same archive passed the provenance checks above.
    if [[ ! -f $marker ]] || [[ $(cat "$marker") != "$expected_sha256 $expected_commit" ]]; then
        echo "refusing to reuse an unverified liboqs work directory" >&2
        exit 1
    fi
fi
mkdir -p "$work_dir"
printf '%s %s\n' "$expected_sha256" "$expected_commit" >"$marker"
unzip -oq "$archive" -d "$work_dir"

cmake -S "$source_dir" -B "$build_dir" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$install_dir" \
    -DBUILD_SHARED_LIBS=OFF \
    -DOQS_MINIMAL_BUILD='SIG_ml_dsa_44;SIG_ml_dsa_65' \
    -DOQS_USE_OPENSSL=OFF \
    -DOQS_DIST_BUILD=OFF \
    -DOQS_OPT_TARGET=generic
cmake --build "$build_dir" --parallel "$jobs" --target kat_sig install

for algorithm in ML-DSA-44 ML-DSA-65; do
    if [[ $algorithm == ML-DSA-44 ]]; then
        expected_kat=$expected_kat_44
    else
        expected_kat=$expected_kat_65
    fi
    output_name=${algorithm,,}
    kat_output=$build_dir/kat_sig_${output_name//-/_}.out
    "$build_dir/tests/kat_sig" "$algorithm" >"$kat_output"
    actual_kat=$(sha256sum "$kat_output" | awk '{print $1}')
    if [[ $actual_kat != "$expected_kat" ]]; then
        echo "$algorithm KAT digest mismatch: expected $expected_kat, got $actual_kat" >&2
        exit 1
    fi
    printf 'liboqs kat_sig %s exit=0; KAT sha256=%s\n' "$algorithm" "$actual_kat"
done
printf 'static liboqs install prefix: %s\n' "$install_dir"
