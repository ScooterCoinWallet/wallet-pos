#!/usr/bin/env bash
# Create a private Ubuntu 20.04 rootfs from signed, hash-locked inputs.
set -euo pipefail
umask 077

usage() {
    echo "usage: $0 ROOTFS_DIR LOCK_FILE DOWNLOAD_DIR" >&2
    exit 2
}

fail() {
    echo "linux-rootfs: $*" >&2
    exit 1
}

[[ $# -eq 3 ]] || usage
[[ $EUID -ne 0 ]] || fail "run as an unprivileged user without sudo"

rootfs_dir=$1
lock_file=$2
download_dir=$3
[[ $rootfs_dir = /* ]] || fail "ROOTFS_DIR must be absolute"
[[ $download_dir = /* ]] || fail "DOWNLOAD_DIR must be absolute"
[[ -f $lock_file ]] || fail "lock file not found: $lock_file"
lock_file=$(realpath "$lock_file")
lock_sha256=$(sha256sum "$lock_file" | awk '{print $1}')

for tool in awk bash chroot cp curl dpkg-deb find gpg realpath sha256sum tar unshare; do
    command -v "$tool" >/dev/null 2>&1 || fail "required host tool is missing: $tool"
done

declare -A setting expected_sha expected_version
package_files=()
while read -r kind value1 value2 value3 value4 extra; do
    [[ -z ${kind:-} || $kind == \#* ]] && continue
    if [[ $kind == package ]]; then
        [[ -n $value1 && -n $value2 && -n $value3 && -n $value4 && -z ${extra:-} ]] ||
            fail "malformed package lock entry"
        [[ $value3 =~ ^[0-9a-f]{64}$ ]] || fail "invalid package SHA-256 for $value1"
        [[ -z ${expected_sha[$value4]+set} ]] || fail "duplicate package filename: $value4"
        expected_sha[$value4]=$value3
        expected_version[$value4]="$value1=$value2"
        package_files+=("$value4")
    else
        [[ -n $value1 && -z ${value2:-} ]] || fail "malformed lock setting: $kind"
        setting[$kind]=$value1
    fi
done <"$lock_file"

((${#package_files[@]} > 0)) || fail "the lock contains no packages"
for key in base_name base_url base_sha256 sums_url sums_sha256 signature_url \
    signature_sha256 cdimage_key_url cdimage_key_sha256 cdimage_key_fingerprint; do
    [[ -n ${setting[$key]+set} ]] || fail "missing lock setting: $key"
done

if [[ -e $rootfs_dir && ! -d $rootfs_dir ]]; then
    fail "ROOTFS_DIR exists and is not a directory"
fi
if [[ -d $rootfs_dir && -n $(find "$rootfs_dir" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    if [[ -f $rootfs_dir/.pq-linux-rootfs-lock && \
        $(cat "$rootfs_dir/.pq-linux-rootfs-lock") == "$lock_sha256" ]]; then
        echo "rootfs already verified: lock_sha256=$lock_sha256"
        exit 0
    fi
    fail "ROOTFS_DIR is nonempty and has no matching verification marker"
fi
install -d -m 700 "$rootfs_dir" "$download_dir" "$download_dir/debs"

# Copying a verified rootfs is much faster than another apt bootstrap. The
# source remains read-only to this script and is never used as the build tree.
if [[ -n ${PQ_LINUX_ROOTFS_SOURCE:-} ]]; then
    source_rootfs=$PQ_LINUX_ROOTFS_SOURCE
    [[ -d $source_rootfs ]] || fail "rootfs copy source not found"
    [[ -f $source_rootfs/.pq-linux-rootfs-lock ]] || fail "rootfs copy source is unverified"
    [[ $(cat "$source_rootfs/.pq-linux-rootfs-lock") == "$lock_sha256" ]] ||
        fail "rootfs copy source uses a different lock file"
    cp -a "$source_rootfs/." "$rootfs_dir/"
    [[ $(cat "$rootfs_dir/.pq-linux-rootfs-lock") == "$lock_sha256" ]] ||
        fail "rootfs copy verification failed"
    echo "rootfs copied from verified source: lock_sha256=$lock_sha256"
    exit 0
fi

fetch_verified() {
    local url=$1 output=$2 expected=$3 actual
    if [[ ! -f $output ]]; then
        curl --fail --location --silent --show-error --output "$output" "$url"
    fi
    actual=$(sha256sum "$output" | awk '{print $1}')
    [[ $actual == "$expected" ]] ||
        fail "SHA-256 mismatch for ${output##*/}: expected $expected, got $actual"
}

fetch_verified "${setting[base_url]}" "$download_dir/${setting[base_name]}" \
    "${setting[base_sha256]}"
fetch_verified "${setting[sums_url]}" "$download_dir/SHA256SUMS" \
    "${setting[sums_sha256]}"
fetch_verified "${setting[signature_url]}" "$download_dir/SHA256SUMS.gpg" \
    "${setting[signature_sha256]}"
fetch_verified "${setting[cdimage_key_url]}" "$download_dir/ubuntu-cdimage.asc" \
    "${setting[cdimage_key_sha256]}"

export GNUPGHOME="$download_dir/gnupg"
install -d -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$download_dir/ubuntu-cdimage.asc"
fingerprint=$(gpg --batch --with-colons --fingerprint \
    "${setting[cdimage_key_fingerprint]}" | awk -F: '$1 == "fpr" {print $10; exit}')
[[ $fingerprint == "${setting[cdimage_key_fingerprint]}" ]] ||
    fail "Ubuntu cdimage key fingerprint mismatch"
gpg --batch --verify "$download_dir/SHA256SUMS.gpg" "$download_dir/SHA256SUMS"
(
    cd "$download_dir"
    awk -v name="*${setting[base_name]}" '$2 == name {print $0}' SHA256SUMS |
        sha256sum -c -
)

# A single-mapped user namespace cannot chown files to arbitrary archive UIDs
# or GIDs. Extract as the ordinary user instead; all private rootfs files are
# then owned by that user and become root-owned only inside the namespace.
tar --no-same-owner -xpf "$download_dir/${setting[base_name]}" -C "$rootfs_dir"
cat >"$rootfs_dir/etc/apt/sources.list" <<'EOF'
deb http://archive.ubuntu.com/ubuntu focal main universe
deb http://archive.ubuntu.com/ubuntu focal-updates main universe
deb http://security.ubuntu.com/ubuntu focal-security main universe
EOF

packages_complete=1
for filename in "${package_files[@]}"; do
    cached="$download_dir/debs/$filename"
    if [[ ! -f $cached ]] || \
        [[ $(sha256sum "$cached" | awk '{print $1}') != "${expected_sha[$filename]}" ]]; then
        packages_complete=0
        break
    fi
done

if ((packages_complete)); then
    for filename in "${package_files[@]}"; do
        cp "$download_dir/debs/$filename" "$rootfs_dir/var/cache/apt/archives/$filename"
    done
    echo "using ${#package_files[@]} cached, hash-verified focal packages"
else
    # Only this input-fetch step has network access. Apt authenticates the
    # repository indexes and downloads exactly the versions named by the lock.
    cp --remove-destination /etc/resolv.conf "$rootfs_dir/etc/resolv.conf"
    apt_script="$rootfs_dir/rootfs-apt-download.sh"
    cat >"$apt_script" <<'EOF'
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive
apt_opts=(-o APT::Sandbox::User=root -o Dpkg::Options::=--force-unsafe-io)
apt-get "${apt_opts[@]}" update
EOF
    printf 'apt-get "${apt_opts[@]}" --download-only --no-install-recommends -y install' \
        >>"$apt_script"
    for filename in "${package_files[@]}"; do
        printf ' %q' "${expected_version[$filename]}" >>"$apt_script"
    done
    printf '\n' >>"$apt_script"
    chmod 755 "$apt_script"
    unshare -Ur chroot "$rootfs_dir" /usr/bin/env -i \
        PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /rootfs-apt-download.sh
fi

# Verify package identity as well as bytes, then preserve the verified inputs.
for filename in "${package_files[@]}"; do
    deb="$rootfs_dir/var/cache/apt/archives/$filename"
    [[ -f $deb ]] || fail "apt did not supply locked package: $filename"
    actual=$(sha256sum "$deb" | awk '{print $1}')
    [[ $actual == "${expected_sha[$filename]}" ]] ||
        fail "SHA-256 mismatch for $filename: expected ${expected_sha[$filename]}, got $actual"
    actual_identity="$(dpkg-deb -f "$deb" Package)=$(dpkg-deb -f "$deb" Version)"
    [[ $actual_identity == "${expected_version[$filename]}" ]] ||
        fail "package identity mismatch for $filename: $actual_identity"
    cp "$deb" "$download_dir/debs/$filename"
done

# Apt's unpack phase cannot set bsd-write's non-root group in a single-mapped
# user namespace. Use dpkg-deb as the ordinary host user, as permitted for an
# unprivileged sysroot. No maintainer script or host package database is run.
for filename in "${package_files[@]}"; do
    dpkg-deb -x "$rootfs_dir/var/cache/apt/archives/$filename" "$rootfs_dir"
done
# Automake normally creates these through update-alternatives in its postinst.
# The unprivileged extraction runs no maintainer scripts, so provide the two
# equivalent relative command links explicitly.
ln -sfn aclocal-1.16 "$rootfs_dir/usr/bin/aclocal"
ln -sfn automake-1.16 "$rootfs_dir/usr/bin/automake"
install -m 644 "$lock_file" "$rootfs_dir/etc/pq-linux-rootfs.lock"
printf '%s\n' "$lock_sha256" >"$rootfs_dir/.pq-linux-rootfs-lock"
unshare -Urn chroot "$rootfs_dir" /usr/bin/env -i \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /sbin/ldconfig
unshare -Urn chroot "$rootfs_dir" /usr/bin/env -i \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /bin/bash -c \
    'set -e; . /etc/os-release; test "$ID:$VERSION_ID" = ubuntu:20.04; gcc --version | head -1; python3 --version; cmake --version | head -1'

echo "rootfs ready: packages=${#package_files[@]} lock_sha256=$lock_sha256"
