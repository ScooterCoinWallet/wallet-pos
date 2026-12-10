#!/usr/bin/env bash
# Build PQ test helpers offline; example: ./build-harness.sh --source P_SOURCE --liboqs-prefix OQS_INSTALL --output HARNESS_BUILD
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_dir=
liboqs_prefix=
output_dir=$here/build

usage() {
    echo "usage: $0 --source CONFIGURED_P_SOURCE --liboqs-prefix OQS_INSTALL [--output BUILD_DIR]" >&2
    exit 2
}
while [[ $# -gt 0 ]]; do
    case $1 in
        --source) source_dir=${2:?missing value for --source}; shift 2 ;;
        --liboqs-prefix) liboqs_prefix=${2:?missing value for --liboqs-prefix}; shift 2 ;;
        --output) output_dir=${2:?missing value for --output}; shift 2 ;;
        *) usage ;;
    esac
done
[[ -n $source_dir && -n $liboqs_prefix ]] || usage
source_dir=$(readlink -f -- "$source_dir")
liboqs_prefix=$(readlink -f -- "$liboqs_prefix")
mkdir -p -m 700 -- "$output_dir"
output_dir=$(readlink -f -- "$output_dir")
[[ $(ip -o link show | awk -F': ' '{print $2}') == lo ]] || {
    echo "run this build under unshare -Urn" >&2
    exit 1
}
liboqs=$liboqs_prefix/lib/liboqs.a
[[ -f $liboqs && -f $liboqs_prefix/include/oqs/oqs.h ]] || {
    echo "the verified static liboqs install is incomplete" >&2
    exit 1
}
src=$source_dir/src
[[ -f $src/libbitcoin_consensus.a && -f $src/libbitcoin_util.a ]] || {
    echo "P must be configured and built before the verification probe" >&2
    exit 1
}

# This shared object is used only by Python ctypes. The daemon remains static.
cc -shared -o "$output_dir/oqs-harness.so" \
    -Wl,--whole-archive "$liboqs" -Wl,--no-whole-archive

g++ -std=c++17 -O1 -g0 -DHAVE_CONFIG_H -I"$src" \
    "$here/pq-verify-bench.cpp" -o "$output_dir/pq-verify-bench" \
    -Wl,--start-group "$src/libbitcoin_consensus.a" "$src/libbitcoin_util.a" \
    "$src"/crypto/libbitcoin_crypto_*.a "$src/secp256k1/.libs/libsecp256k1.a" \
    "$liboqs" -Wl,--end-group -pthread
chmod 700 "$output_dir/oqs-harness.so" "$output_dir/pq-verify-bench"
sha256sum "$output_dir/oqs-harness.so" "$output_dir/pq-verify-bench"
echo "PQ harness helpers: build exit 0"
