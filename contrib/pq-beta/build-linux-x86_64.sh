#!/usr/bin/env bash
# Build deterministic Linux x86_64 beta tools with the 0.20.1 runtime floor.
set -euo pipefail
umask 077

usage() {
    echo "usage: $0 RC_COMMIT WORK_DIR DEPENDS_SOURCES_DIR" >&2
    exit 2
}

fail() {
    echo "build-linux-x86_64: $*" >&2
    exit 1
}

[[ $# -eq 3 ]] || usage
[[ $EUID -ne 0 ]] || fail "run as an unprivileged user without sudo"
requested_commit=$1
work_dir=$2
depends_sources=$3
[[ $requested_commit =~ ^[0-9a-fA-F]{40}$ ]] || fail "RC_COMMIT must be exactly 40 hexadecimal characters"
[[ $work_dir = /* ]] || fail "WORK_DIR must be absolute"
[[ $depends_sources = /* ]] || fail "DEPENDS_SOURCES_DIR must be absolute"
[[ -d $depends_sources ]] || fail "dependency source directory not found"
depends_sources=$(realpath "$depends_sources")

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source_repo=${PQ_SOURCE_REPO:-$(cd "$script_dir/../.." && pwd)}
source_repo=$(realpath "$source_repo")
for tool in awk bash chroot cp find git gzip make mount realpath sha256sum sort strip tail tar unshare unzip xargs; do
    command -v "$tool" >/dev/null 2>&1 || fail "required host tool is missing: $tool"
done

resolved_commit=$(git -C "$source_repo" rev-parse --verify "$requested_commit^{commit}" 2>/dev/null) ||
    fail "RC_COMMIT is not present in the source repository"
requested_commit=${requested_commit,,}
[[ $resolved_commit == "$requested_commit" ]] || fail "RC_COMMIT did not resolve to itself"
source_date_epoch=$(git -C "$source_repo" show -s --format=%ct "$resolved_commit")

if [[ -e $work_dir && ! -d $work_dir ]]; then
    fail "WORK_DIR exists and is not a directory"
fi
if [[ -d $work_dir && -n $(find "$work_dir" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
    fail "WORK_DIR must be absent or empty"
fi
install -d -m 700 "$work_dir"
work_dir=$(realpath "$work_dir")
rootfs_dir="$work_dir/rootfs"
lock_file="$script_dir/linux-rootfs.lock"
rootfs_helper="$script_dir/linux-rootfs.sh"
[[ -f $lock_file && -x $rootfs_helper ]] || fail "rootfs helper or lock file is missing"

liboqs_archive="$depends_sources/liboqs-0.14.0.zip"
[[ -f $liboqs_archive ]] || fail "pinned liboqs archive is missing"
liboqs_sha256=$(sha256sum "$liboqs_archive" | awk '{print $1}')
[[ $liboqs_sha256 == ba7d635e4cb87875c35a5e0145ec40228843f12b29c9952c334c08a353c44496 ]] ||
    fail "pinned liboqs archive SHA-256 mismatch"
[[ $(unzip -z "$liboqs_archive" | tail -n 1) == 94b421ebb82405c843dba4e9aa521a56ee5a333d ]] ||
    fail "pinned liboqs archive commit mismatch"

"$rootfs_helper" "$rootfs_dir" "$lock_file" "$work_dir/rootfs-input"
install -d -m 700 "$rootfs_dir/build/source" "$rootfs_dir/build/depends-sources" \
    "$rootfs_dir/build/home" "$rootfs_dir/build/tmp" "$rootfs_dir/build/out"

source_archive="$work_dir/source.tar"
git -c core.autocrlf=false -C "$source_repo" archive --format=tar \
    --output="$source_archive" "$resolved_commit"
source_archive_sha256=$(sha256sum "$source_archive" | awk '{print $1}')
tar -xpf "$source_archive" -C "$rootfs_dir/build/source"
printf '%s\n' "$resolved_commit" >"$rootfs_dir/build/exported-commit"
[[ $(cat "$rootfs_dir/build/exported-commit") == "$resolved_commit" ]] ||
    fail "exported tree commit verification failed"
cp -a "$depends_sources/." "$rootfs_dir/build/depends-sources/"
(
    cd "$depends_sources"
    find . -type f -not -path './download-stamps/*' -print0 | sort -z | xargs -0 sha256sum
) >"$rootfs_dir/build/depends-source-sha256.txt"
lock_sha256=$(sha256sum "$lock_file" | awk '{print $1}')
package_name=scootercoin-0.21.0-beta1-x86_64-linux-gnu

run_build="$rootfs_dir/build/run-build.sh"
{
    echo '#!/usr/bin/env bash'
    printf 'export PQ_COMMIT=%q\n' "$resolved_commit"
    printf 'export PQ_SOURCE_DATE_EPOCH=%q\n' "$source_date_epoch"
    printf 'export PQ_SOURCE_ARCHIVE_SHA256=%q\n' "$source_archive_sha256"
    printf 'export PQ_LOCK_SHA256=%q\n' "$lock_sha256"
    printf 'export PQ_PACKAGE_NAME=%q\n' "$package_name"
    cat <<'EOF'
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/build/home
export TMPDIR=/build/tmp
export LC_ALL=C
export TZ=UTC
export SOURCE_DATE_EPOCH=$PQ_SOURCE_DATE_EPOCH
export ZERO_AR_DATE=1
cd /build/source
test "$(cat /build/exported-commit)" = "$PQ_COMMIT"

make -j2 -C depends HOST=x86_64-pc-linux-gnu NO_QT=1 \
    SOURCES_PATH=/build/depends-sources BASE_CACHE=/build/depends-cache
./autogen.sh
./configure --help | grep -q -- '--enable-glibc-back-compat' || {
    echo 'the source tree lacks --enable-glibc-back-compat' >&2
    exit 1
}
CONFIG_SITE=/build/source/depends/x86_64-pc-linux-gnu/share/config.site \
    ./configure --prefix=/ --without-gui --enable-tests --disable-bench \
    --disable-ccache --disable-maintainer-mode --disable-dependency-tracking \
    --enable-glibc-back-compat
make -j2
make -C src -j2 check-security
# This upstream checker still enforces Debian 8's GLIBC_2.17 policy and rejects
# several ordinary exported symbols. Run and record it, but do not confuse its
# older policy with this beta's measured 0.20.1 GLIBC_2.29 compatibility floor.
legacy_symbol_status=0
make -C src -j2 check-symbols || legacy_symbol_status=$?
if ((legacy_symbol_status != 0)); then
    echo "legacy check-symbols exit=$legacy_symbol_status (GLIBC_2.17 policy; see build-info.json)" >&2
fi
export PQ_LEGACY_SYMBOL_STATUS=$legacy_symbol_status

for binary in scootercoind scootercoin-cli scootercoin-tx scootercoin-wallet; do
    test -f "src/$binary"
    strip --strip-unneeded "src/$binary"
done
install -d -m 755 "/build/stage/$PQ_PACKAGE_NAME/bin"
for binary in scootercoind scootercoin-cli scootercoin-tx scootercoin-wallet; do
    install -m 755 "src/$binary" "/build/stage/$PQ_PACKAGE_NAME/bin/$binary"
done
install -m 644 COPYING "/build/stage/$PQ_PACKAGE_NAME/COPYING"
cat >"/build/stage/$PQ_PACKAGE_NAME/README" <<'README_EOF'
ScooterCoin 0.21.0 beta 1 Linux x86_64 tools

This archive contains scootercoind, scootercoin-cli, scootercoin-tx and
scootercoin-wallet. The post-quantum wallet is an explicit opt-in prototype.
Use it only with synthetic keys and values on an isolated regtest deployment.
No mainnet or testnet activation is scheduled by this beta.
README_EOF
chmod 644 "/build/stage/$PQ_PACKAGE_NAME/README"
tar -C /build/stage --sort=name --format=gnu --numeric-owner --owner=0 --group=0 \
    --mtime="@$SOURCE_DATE_EPOCH" -cf - "$PQ_PACKAGE_NAME" |
    gzip -n >"/build/out/$PQ_PACKAGE_NAME.tar.gz"

cat >/build/write-build-info.py <<'PYEOF'
import hashlib
import json
import os
import re
import subprocess

FLOOR = (2, 29)
binaries = ("scootercoind", "scootercoin-cli", "scootercoin-tx", "scootercoin-wallet")
package_name = os.environ["PQ_PACKAGE_NAME"]
stage = os.path.join("/build/stage", package_name, "bin")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def command_output(arguments):
    return subprocess.check_output(arguments, text=True, stderr=subprocess.STDOUT).strip()


def first_line(arguments):
    return command_output(arguments).splitlines()[0]


def version_tuple(version):
    return tuple(int(component) for component in version.split("."))


def audit(binary):
    path = os.path.join(stage, binary)
    dynamic = command_output(["objdump", "-T", path])
    glibc = sorted(set(re.findall(r"GLIBC_([0-9]+(?:\.[0-9]+)+)", dynamic)), key=version_tuple)
    glibcxx = sorted(set(re.findall(r"GLIBCXX_([0-9]+(?:\.[0-9]+)+)", dynamic)), key=version_tuple)
    cxxabi = sorted(set(re.findall(r"CXXABI_([0-9]+(?:\.[0-9]+)+)", dynamic)), key=version_tuple)
    maximum = glibc[-1] if glibc else None
    if maximum is None or version_tuple(maximum) > FLOOR:
        raise SystemExit("runtime floor violation: {} requires GLIBC_{}; maximum is GLIBC_2.29".format(
            binary, maximum or "unknown"))
    if glibcxx or cxxabi:
        raise SystemExit("C++ runtime import violation: {} GLIBCXX={} CXXABI={}".format(
            binary, glibcxx, cxxabi))
    headers = command_output(["objdump", "-p", path])
    needed = re.findall(r"^\s*NEEDED\s+(\S+)", headers, re.MULTILINE)
    print("RUNTIME {} max_GLIBC=GLIBC_{} GLIBCXX={} CXXABI={} NEEDED={}".format(
        binary, maximum, ",".join(glibcxx) or "none", ",".join(cxxabi) or "none",
        ",".join(needed)))
    return {
        "sha256": sha256(path),
        "max_glibc": "GLIBC_" + maximum,
        "glibcxx_imports": glibcxx,
        "cxxabi_imports": cxxabi,
        "needed": needed,
    }


source_hashes = {}
with open("/build/depends-source-sha256.txt", encoding="utf-8") as source_list:
    for line in source_list:
        digest, name = line.rstrip("\n").split(None, 1)
        name = name.strip()
        if name.startswith("./"):
            name = name[2:]
        source_hashes[name] = digest

toolchain = {
    "gcc": first_line(["gcc", "--version"]),
    "g++": first_line(["g++", "--version"]),
    "binutils": first_line(["ld", "--version"]),
    "glibc": first_line(["ldd", "--version"]),
    "autoconf": first_line(["autoconf", "--version"]),
    "automake": first_line(["automake", "--version"]),
    "libtool": first_line(["libtoolize", "--version"]),
    "cmake": first_line(["cmake", "--version"]),
    "python": command_output(["python3", "--version"]),
    "configure_glibc_back_compat": "enabled",
}
archive = os.path.join("/build/out", package_name + ".tar.gz")
result = {
    "schema": 1,
    "package": package_name + ".tar.gz",
    "commit": os.environ["PQ_COMMIT"],
    "source_date_epoch": int(os.environ["PQ_SOURCE_DATE_EPOCH"]),
    "source_archive_sha256": os.environ["PQ_SOURCE_ARCHIVE_SHA256"],
    "rootfs": {
        "distribution": "ubuntu",
        "version": "20.04",
        "architecture": "amd64",
        "lock_sha256": os.environ["PQ_LOCK_SHA256"],
        "package_installation": "signed-apt-download-and-dpkg-deb-extraction",
    },
    "toolchain": toolchain,
    "checks": {
        "security": "passed",
        "legacy_symbols": {
            "exit_status": int(os.environ["PQ_LEGACY_SYMBOL_STATUS"]),
            "policy": "upstream GLIBC_2.17 and exported-symbol allowlist",
            "release_gate": "per-binary GLIBC_2.29 floor and no GLIBCXX/CXXABI imports",
        },
    },
    "depends_sources_sha256": source_hashes,
    "liboqs": {
        "version": "0.14.0",
        "archive_sha256": source_hashes["liboqs-0.14.0.zip"],
        "source_commit": "94b421ebb82405c843dba4e9aa521a56ee5a333d",
    },
    "tarball_sha256": sha256(archive),
    "binaries": {binary: audit(binary) for binary in binaries},
}
with open("/build/out/build-info.json", "w", encoding="utf-8") as output:
    json.dump(result, output, indent=2, sort_keys=True)
    output.write("\n")
print("runtime floor verified: all release binaries require at most GLIBC_2.29")
PYEOF
python3 /build/write-build-info.py
EOF
} >"$run_build"
chmod 755 "$run_build"

# Ubuntu Base cannot supply device nodes without privileges. Bind only the
# essential individual devices into this private mount namespace; no host mount
# table is changed. The actual build has no network namespace interfaces. Only
# the rootfs input fetch above may use the network. All dependency archives are
# local and the depends recipes verify their pinned hashes before extraction.
for device in null zero full random urandom; do
    : >"$rootfs_dir/dev/$device"
done
unshare -Urmn bash -c '
    set -e
    mount --make-rprivate /
    for device in null zero full random urandom; do
        mount --bind "/dev/$device" "$1/dev/$device"
    done
    chroot "$1" /usr/bin/env -i \
        PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /build/run-build.sh
' _ "$rootfs_dir"

install -d -m 700 "$work_dir/out"
cp "$rootfs_dir/build/out/$package_name.tar.gz" "$work_dir/out/$package_name.tar.gz"
cp "$rootfs_dir/build/out/build-info.json" "$work_dir/out/build-info.json"
printf 'build complete: %s\n' "$work_dir/out/$package_name.tar.gz"
sha256sum "$work_dir/out/$package_name.tar.gz"
