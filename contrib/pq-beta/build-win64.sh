#!/usr/bin/env bash
# Build the unsigned Windows 64-bit beta from a clean, pinned source checkout.
set -euo pipefail
umask 022

usage() {
    echo "usage: $0 RC_COMMIT WORK_DIR DEPENDS_SOURCES_DIR" >&2
    exit 2
}

fail() {
    echo "build-win64: $*" >&2
    exit 1
}

[[ $# -eq 3 ]] || usage
[[ $EUID -ne 0 || ${PQ_WIN64_OFFLINE:-} == 1 ]] || fail "run as an unprivileged user without sudo"
requested_commit=$1
work_dir=$2
input_sources=$3
[[ $requested_commit =~ ^[0-9a-fA-F]{40}$ ]] || fail "RC_COMMIT must be exactly 40 hexadecimal characters"
requested_commit=${requested_commit,,}
[[ $work_dir = /* ]] || fail "WORK_DIR must be absolute"
[[ $input_sources = /* ]] || fail "DEPENDS_SOURCES_DIR must be absolute"

host=x86_64-w64-mingw32
package_name=scootercoin-0.21.0-beta1
installer_name=$package_name-win64-setup-unsigned.exe
zip_name=$package_name-win64.zip
liboqs_sha256=ba7d635e4cb87875c35a5e0145ec40228843f12b29c9952c334c08a353c44496
liboqs_commit=94b421ebb82405c843dba4e9aa521a56ee5a333d
script_path=$(realpath "${BASH_SOURCE[0]}")
script_sha256=$(sha256sum "$script_path" | awk '{print $1}')

for tool in awk bash cmake date find git grep install ip ln make makensis mount python3 realpath sed sha256sum sort strings tail tar unshare unzip xargs; do
    command -v "$tool" >/dev/null 2>&1 || fail "required host tool is missing: $tool"
done
for tool in gcc g++ ar ranlib nm strip objdump; do
    command -v "/usr/bin/$host-$tool-posix" >/dev/null 2>&1 || {
        [[ $tool == gcc || $tool == g++ ]] || continue
        fail "required POSIX MinGW compiler is missing: /usr/bin/$host-$tool-posix"
    }
done
for tool in ar ranlib nm strip objdump; do
    command -v "$host-$tool" >/dev/null 2>&1 || fail "required MinGW tool is missing: $host-$tool"
done

if [[ ${PQ_WIN64_OFFLINE:-} != 1 ]]; then
    [[ -d $input_sources ]] || fail "dependency source directory not found"
    input_sources=$(realpath "$input_sources")
    script_dir=$(cd "$(dirname "$script_path")" && pwd)
    source_repo=${PQ_SOURCE_REPO:-$(cd "$script_dir/../.." && pwd)}
    source_repo=$(realpath "$source_repo")
    resolved_commit=$(git -C "$source_repo" rev-parse --verify "$requested_commit^{commit}" 2>/dev/null) ||
        fail "RC_COMMIT is not present in the source repository"
    [[ $resolved_commit == "$requested_commit" ]] || fail "RC_COMMIT did not resolve to itself"
    [[ $(git -C "$source_repo" rev-parse HEAD) == "$resolved_commit" ]] ||
        fail "the source checkout HEAD is not RC_COMMIT"
    [[ -z $(git -C "$source_repo" status --porcelain --untracked-files=normal) ]] ||
        fail "the source checkout must be clean, including untracked files"
    source_date_epoch=$(git -C "$source_repo" show -s --format=%ct "$resolved_commit")
    [[ $source_date_epoch =~ ^[0-9]+$ ]] || fail "could not determine the commit timestamp"

    if [[ -e $work_dir && ! -d $work_dir ]]; then
        fail "WORK_DIR exists and is not a directory"
    fi
    if [[ -d $work_dir && -n $(find "$work_dir" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
        fail "WORK_DIR must be absent or empty; a fresh depends cache is mandatory"
    fi
    install -d -m 700 "$work_dir"
    work_dir=$(realpath "$work_dir")
    install -d -m 700 "$work_dir/source" "$work_dir/depends-sources" \
        "$work_dir/home" "$work_dir/tmp" "$work_dir/logs" "$work_dir/out" "$work_dir/wrappers"

    # Only regular files are accepted. Download stamps and caches are deliberately
    # not copied: every run starts with a new source-stamp and depends-cache set.
    (
        cd "$input_sources"
        find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 -r cp --target-directory="$work_dir/depends-sources"
    )
    declare -A expected_sources=(
        [boost_1_70_0.tar.bz2]=430ae8354789de4fd19ee52f3b1f739e1fba576f0aded0897c3c2bc00fb38778
        [db-4.8.30.NC.tar.gz]=12edc0df75bf9abd7f82f821795bcee50f42cb2e5f76a6a281b85732798364ef
        [libevent-2.1.12-stable.tar.gz]=92e6de1be9ec176428fd2367677e61ceffc2ee1cb119035037a27d346b0403bb
        [liboqs-0.14.0.zip]=$liboqs_sha256
        [miniupnpc-2.3.3.tar.gz]=d52a0afa614ad6c088cc9ddff1ae7d29c8c595ac5fdd321170a05f41e634bd1a
        [openssl-3.5.9.tar.gz]=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
        [qrencode-3.4.4.tar.bz2]=efe5188b1ddbcbf98763b819b146be6a90481aac30cfc8d858ab78a19cde1fa5
        [qtbase-everywhere-opensource-src-5.15.19.tar.xz]=51e91c73abacab81e64efd01bf95794e79c0e605ad80947a024769f0dd620a32
        [qttools-everywhere-opensource-src-5.15.19.tar.xz]=2694af886130d63b8a42bcd138f4035fd8108273ebd16781f87300da352f1aa6
        [qttranslations-everywhere-opensource-src-5.15.19.tar.xz]=967e0d259af13f47e853f183cffc9671cc054380188fee28402f6425132a2c7b
        [zeromq-4.3.1.tar.gz]=bcbabe1e2c7d0eec4ed612e10b94b112dd5f06fcefa994a0c79a45d835cd21eb
        [zlib-1.3.2.tar.gz]=bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16
    )
    [[ ${#expected_sources[@]} -eq 12 ]] || fail "internal source manifest error"
    for archive in "${!expected_sources[@]}"; do
        [[ -f "$work_dir/depends-sources/$archive" ]] || fail "required dependency archive is missing: $archive"
        actual=$(sha256sum "$work_dir/depends-sources/$archive" | awk '{print $1}')
        [[ $actual == "${expected_sources[$archive]}" ]] || fail "dependency archive SHA-256 mismatch: $archive"
    done
    archive_count=$(find "$work_dir/depends-sources" -maxdepth 1 -type f | wc -l)
    [[ $archive_count -eq 12 ]] || fail "DEPENDS_SOURCES_DIR must contain exactly the 12 pinned archives"
    [[ $(unzip -z "$work_dir/depends-sources/liboqs-0.14.0.zip" | tail -n 1) == "$liboqs_commit" ]] ||
        fail "pinned liboqs archive commit mismatch"
    (
        cd "$work_dir/depends-sources"
        find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 sha256sum
    ) >"$work_dir/depends-sources.sha256"

    source_archive="$work_dir/source.tar"
    git -c core.autocrlf=false -C "$source_repo" archive --format=tar --output="$source_archive" "$resolved_commit"
    tar -xpf "$source_archive" -C "$work_dir/source"
    [[ -x $work_dir/source/autogen.sh && -x $work_dir/source/contrib/pq-beta/build-linux-x86_64.sh ]] ||
        fail "git archive did not preserve executable source modes"
    sha256sum "$source_archive" | sed "s|  .*/|  |" >"$work_dir/source-archive.sha256"
    printf '%s\n%s\n%s\n' "$resolved_commit" "$source_date_epoch" "$script_sha256" >"$work_dir/.prepared"

    for language in gcc g++; do
        ln -s "/usr/bin/$host-$language-posix" "$work_dir/wrappers/$host-$language"
    done
    cat >"$work_dir/offline-entry.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
canonical=/opt/scootercoin-beta
# /opt is replaced only in this private mount namespace. The bind target makes
# configure-time OpenSSL and Qt prefixes identical across otherwise independent
# builds; all real files remain in the caller's private home-directory workdir.
mount --make-rprivate /
mount -t tmpfs -o mode=755 tmpfs /opt
mkdir -p "$canonical"
mount --bind "$PQ_HOST_WORK_DIR" "$canonical"
exec bash "$PQ_BUILD_SCRIPT" "$PQ_RC" "$canonical" "$canonical/depends-sources"
EOF
    chmod 700 "$work_dir/offline-entry.sh"
    printf 'Prepared commit %s; entering a network-free namespace.\n' "$resolved_commit"
    exec unshare -Urnm env -i \
        PATH="/opt/scootercoin-beta/wrappers:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        HOME=/opt/scootercoin-beta/home TMPDIR=/opt/scootercoin-beta/tmp USER=builder LOGNAME=builder \
        LC_ALL=C LANG=C TZ=UTC SOURCE_DATE_EPOCH="$source_date_epoch" ZERO_AR_DATE=1 \
        QT_RCC_TEST=1 QT_RCC_SOURCE_DATE_OVERRIDE=1 PYTHONDONTWRITEBYTECODE=1 \
        PQ_WIN64_OFFLINE=1 PQ_RESOLVED_COMMIT="$resolved_commit" \
        PQ_HOST_WORK_DIR="$work_dir" PQ_BUILD_SCRIPT="$script_path" PQ_RC="$requested_commit" \
        bash "$work_dir/offline-entry.sh"
fi

[[ -d $work_dir ]] || fail "offline WORK_DIR is missing"
work_dir=$(realpath "$work_dir")
[[ -f $work_dir/.prepared ]] || fail "offline build lacks a verified preparation marker"
mapfile -t prepared <"$work_dir/.prepared"
[[ ${#prepared[@]} -eq 3 ]] || fail "invalid preparation marker"
[[ ${prepared[0]} == "$requested_commit" && ${prepared[0]} == "${PQ_RESOLVED_COMMIT:-}" ]] ||
    fail "offline commit does not match RC_COMMIT"
[[ ${prepared[2]} == "$script_sha256" ]] || fail "build script changed after preparation"
source_date_epoch=${prepared[1]}
[[ $SOURCE_DATE_EPOCH == "$source_date_epoch" ]] || fail "SOURCE_DATE_EPOCH mismatch"
[[ $input_sources == "$work_dir/depends-sources" ]] || fail "offline source directory mismatch"

interfaces=$(ip -o link show | awk -F': ' '{print $2}')
[[ $interfaces == lo ]] || fail "the build namespace must contain loopback only"
ip link set lo up
ip -o link show lo | grep -q '<LOOPBACK,UP' || fail "failed to bring loopback up"
printf 'Offline build interfaces: [%s]; loopback is UP.\n' "$interfaces"
export PATH="$work_dir/wrappers:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export LC_ALL=C LANG=C TZ=UTC ZERO_AR_DATE=1 QT_RCC_TEST=1 QT_RCC_SOURCE_DATE_OVERRIDE=1
export PYTHONDONTWRITEBYTECODE=1
unset FAKETIME MAKEFLAGS MFLAGS GNUMAKEFLAGS LD_PRELOAD CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
cd "$work_dir/source"

log_command() {
    local log=$1
    shift
    {
        printf 'cd %q\n' "$PWD"
        printf '%q ' "$@"
        printf '\n'
    } >>"$work_dir/logs/commands.log"
}

run_step() {
    local name=$1
    shift
    local started ended status=0
    started=$(date +%s)
    log_command "$name" "$@"
    printf 'START %s\n' "$name"
    "$@" >"$work_dir/logs/$name.log" 2>&1 || status=$?
    ended=$(date +%s)
    printf '%s\t%s\t%s\t%s\n' "$name" "$status" "$started" "$ended" >>"$work_dir/logs/steps.tsv"
    printf 'END %s exit=%s seconds=%s\n' "$name" "$status" "$((ended - started))"
    if ((status != 0)); then
        tail -n 30 "$work_dir/logs/$name.log" >&2
        return "$status"
    fi
}

# These maps remove the per-run WORK_DIR from target and host debug data. The
# explicit flags also prevent a caller's environment from enabling either PQ
# schedule. Both release guards are checked again in the generated outputs.
map_flags="-ffile-prefix-map=$work_dir=. -fdebug-prefix-map=$work_dir=. -fmacro-prefix-map=$work_dir=."
run_step depends make -j2 -C depends HOST="$host" \
    SOURCES_PATH="$work_dir/depends-sources" BASE_CACHE="$work_dir/depends-cache" \
    HOST_ID_SALT=scootercoin-0.21.0-beta1 BUILD_ID_SALT=scootercoin-0.21.0-beta1 \
    x86_64_mingw32_CFLAGS="-pipe $map_flags" x86_64_mingw32_CXXFLAGS="-pipe $map_flags" \
    build_CFLAGS="-O2 $map_flags" build_CXXFLAGS="-O2 $map_flags" \
    'qt_windows_stage_env=MAKEFLAGS=-j2 PATH=$(build_prefix)/bin:$(PATH)'
run_step autogen ./autogen.sh
run_step configure env CONFIG_SITE="$work_dir/source/depends/$host/share/config.site" \
    ./configure --prefix=/ --with-gui=qt5 --enable-tests --disable-bench \
    --disable-ccache --disable-maintainer-mode --disable-dependency-tracking \
    --enable-determinism --disable-pq-testnet-schedule --disable-pq-mainparams-schedule

grep -Eq '^[[:space:]]*PQ testnet schedule = no[[:space:]]*$' "$work_dir/logs/configure.log" ||
    fail "release guard: PQ testnet schedule was not disabled"
grep -Eq '^[[:space:]]*PQ mainparams schedule = no[[:space:]]*$' "$work_dir/logs/configure.log" ||
    fail "release guard: PQ mainparams schedule was not disabled"
if grep -Eq '^[[:space:]]*#[[:space:]]*define[[:space:]]+ENABLE_PQ_(TESTNET|MAINPARAMS)_SCHEDULE' src/config/bitcoin-config.h; then
    fail "release guard: a PQ schedule macro is defined"
fi
{
    grep -E 'PQ (testnet|mainparams) schedule =' "$work_dir/logs/configure.log"
    if grep -E 'ENABLE_PQ_(TESTNET|MAINPARAMS)_SCHEDULE' src/config/bitcoin-config.h; then :; else
        echo 'No PQ schedule macro entries in src/config/bitcoin-config.h'
    fi
} >"$work_dir/logs/release-guards.log"

run_step build make -j2
run_step check-security make -C src -j1 check-security
run_step check-symbols make -C src -j1 check-symbols
run_step deploy make -j2 deploy
# install-strip gives the release executables the current time. NSIS stores those
# mtimes in its solid container, so normalize them and regenerate the installer.
run_step normalize-release find release -maxdepth 1 -type f -name '*.exe' \
    -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
run_step nsis-deterministic makensis -V2 share/setup.nsi

upstream_installer=scootercoin-0.21.0-win64-setup-unsigned.exe
[[ -s $upstream_installer ]] || fail "make deploy did not create $upstream_installer"
for executable in scootercoind.exe scootercoin-cli.exe scootercoin-tx.exe scootercoin-wallet.exe; do
    [[ -s release/$executable ]] || fail "release executable is missing: $executable"
done
[[ -s release/scootercoin-qt.exe ]] || fail "release executable is missing: scootercoin-qt.exe"

for executable in release/scootercoind.exe release/scootercoin-cli.exe release/scootercoin-tx.exe release/scootercoin-wallet.exe release/scootercoin-qt.exe; do
    name=${executable##*/}
    "$host-objdump" -p "$executable" >"$work_dir/logs/$name.pe.txt"
    grep -qi 'large address aware' "$work_dir/logs/$name.pe.txt" || fail "PE is not LARGE_ADDRESS_AWARE: $name"
    python3 - "$executable" >"$work_dir/logs/$name.machine.txt" <<'PY'
import struct
import sys

with open(sys.argv[1], "rb") as source:
    data = source.read(4096)
if len(data) < 64:
    raise SystemExit("PE input is truncated")
pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
    raise SystemExit("PE header is missing")
machine, = struct.unpack_from("<H", data, pe_offset + 4)
characteristics, = struct.unpack_from("<H", data, pe_offset + 22)
print("machine=0x{:04x} characteristics=0x{:04x}".format(machine, characteristics))
if machine != 0x8664:
    raise SystemExit("PE machine is not 0x8664")
if not characteristics & 0x0020:
    raise SystemExit("PE is not LARGE_ADDRESS_AWARE")
PY
    if strings -a "$executable" | grep -E 'pqtestnetsched|pqmainsched' >"$work_dir/logs/$name.schedule-markers.txt"; then
        fail "release guard: forbidden version marker in $name"
    fi
    strings -a "$executable" | grep -F 'v0.21.0-beta1' >/dev/null || fail "beta version string missing: $name"
done

install -m 755 "$upstream_installer" "$work_dir/out/$installer_name"
stage="$work_dir/stage/$package_name"
install -d -m 755 "$stage/bin" "$stage/doc"
for executable in scootercoind.exe scootercoin-cli.exe scootercoin-tx.exe scootercoin-wallet.exe scootercoin-qt.exe; do
    install -m 755 "release/$executable" "$stage/bin/$executable"
done
install -m 644 COPYING "$stage/COPYING.txt"
install -m 644 doc/README_windows.txt "$stage/readme.txt"
(
    cd doc
    find . -type f ! -name 'Makefile*' -print0 | sort -z | while IFS= read -r -d '' file; do
        install -D -m 644 "$file" "$stage/doc/$file"
    done
)
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
find "$stage" -type d -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

python3 - "$work_dir/stage" "$work_dir/out/$zip_name" "$package_name" "$SOURCE_DATE_EPOCH" <<'PY'
import datetime
import os
import stat
import sys
import zipfile

root, output, package, epoch = sys.argv[1:]
timestamp = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
date_time = (max(1980, timestamp.year), timestamp.month, timestamp.day,
             timestamp.hour, timestamp.minute, timestamp.second)
base = os.path.join(root, package)
files = sorted(os.path.relpath(os.path.join(directory, name), root)
               for directory, _, names in os.walk(base) for name in names)
with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for relative in files:
        path = os.path.join(root, relative)
        mode = 0o755 if os.access(path, os.X_OK) else 0o644
        info = zipfile.ZipInfo(relative.replace(os.sep, "/"), date_time=date_time)
        info.create_system = 3
        info.external_attr = (stat.S_IFREG | mode) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(path, "rb") as source:
            archive.writestr(info, source.read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
PY

(
    cd "$work_dir/stage/$package_name"
    sha256sum bin/scootercoind.exe bin/scootercoin-cli.exe bin/scootercoin-tx.exe \
        bin/scootercoin-wallet.exe bin/scootercoin-qt.exe
) >"$work_dir/out/executables.sha256"
(
    cd "$work_dir/out"
    sha256sum "$installer_name" "$zip_name"
) >"$work_dir/out/SHA256SUMS"
final_interfaces=$(ip -o link show | awk -F': ' '{print $2}')
[[ $final_interfaces == lo ]] || fail "network interfaces changed during the build"
printf 'Unsigned build complete. Artefacts:\n'
cat "$work_dir/out/SHA256SUMS"
