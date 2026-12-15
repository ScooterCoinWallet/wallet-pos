# Reproducing the 0.21.0 beta 1 packages

This beta provides **unsigned** Windows 64-bit and Linux x86_64 packages. Windows
32-bit and macOS are not supported in this beta. The packages are not an official
release: do not tag, upload, or publish them from the build job.

The release candidate is pinned to:

```text
f7a6e889433690a239e04d7dda969320273e674c
```

PQ wallet functions remain explicit per-wallet opt-in and are limited to isolated
regtest with synthetic keys and values. A package built by either route must not
schedule PQ on mainnet or testnet. Both Windows configure flags
`--disable-pq-testnet-schedule` and `--disable-pq-mainparams-schedule` are explicit;
the wrapper fails if either generated schedule macro is defined or either version
marker (`pqtestnetsched` or `pqmainsched`) occurs in a shipped executable.

## Prerequisites

Use an unprivileged Linux account, either directly or in WSL. Build below the
Linux home filesystem, never below `/mnt`. The Windows route was tested and
independently reproduced with an **Ubuntu 22.04.5 LTS userland** (in a WSL
distribution named `Ubuntu-20.04`) and these exact host tool versions:

| Tool | Version |
|---|---|
| Autoconf | 2.71 |
| Automake | 1.16.5 |
| Binutils (`ld`) | 2.38 |
| CMake | 3.22.1 |
| Libtool (`libtoolize`) | 2.4.6 |
| MinGW-w64 GCC/G++ POSIX | 10-posix 20220113 |
| NSIS (`makensis`) | 3.08-2 |
| Python | 3.10.12 |

The Windows wrapper checks tool presence with `command -v`, not tool versions.
A reproducer must match the versions above to obtain identical hashes. Install
the general build tools, POSIX MinGW cross-compiler, NSIS, CMake, Python 3,
archive tools, and namespace utilities. On that Ubuntu 22.04 host the package
set is:

```bash
sudo apt install build-essential libtool autotools-dev automake pkg-config \
    bsdmainutils git cmake nsis g++-mingw-w64-x86-64 python3 unzip patch \
    util-linux iproute2
```

The Windows route specifically requires
`/usr/bin/x86_64-w64-mingw32-gcc-posix` and
`/usr/bin/x86_64-w64-mingw32-g++-posix`. It creates private wrappers for those
compilers rather than changing system alternatives. `make -j2` is the supported
parallelism on a shared build host.

## Release builds

Never set `PQ_WIN64_OFFLINE=1` or `PQ_LINUX_ROOTFS_SOURCE` when producing or
verifying release artefacts. `PQ_WIN64_OFFLINE=1` is the Windows wrapper's
internal re-entry after verification; setting it from the caller skips input
verification. `PQ_LINUX_ROOTFS_SOURCE` is a convenience rootfs-copy path that
trusts a marker file instead of rebuilding the rootfs from the lock file. The
published hashes were reproduced without either variable.

## Verified local source inputs

Create a private input directory and copy the dependency archives into it before
starting an offline build. The normal upstream locations and versions are recorded
in `depends/packages/*.mk`; the archive names and expected SHA-256 values are:

| Archive | SHA-256 |
|---|---|
| `boost_1_70_0.tar.bz2` | `430ae8354789de4fd19ee52f3b1f739e1fba576f0aded0897c3c2bc00fb38778` |
| `db-4.8.30.NC.tar.gz` | `12edc0df75bf9abd7f82f821795bcee50f42cb2e5f76a6a281b85732798364ef` |
| `libevent-2.1.12-stable.tar.gz` | `92e6de1be9ec176428fd2367677e61ceffc2ee1cb119035037a27d346b0403bb` |
| `liboqs-0.14.0.zip` | `ba7d635e4cb87875c35a5e0145ec40228843f12b29c9952c334c08a353c44496` |
| `miniupnpc-2.3.3.tar.gz` | `d52a0afa614ad6c088cc9ddff1ae7d29c8c595ac5fdd321170a05f41e634bd1a` |
| `openssl-3.5.9.tar.gz` | `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a` |
| `qrencode-3.4.4.tar.bz2` | `efe5188b1ddbcbf98763b819b146be6a90481aac30cfc8d858ab78a19cde1fa5` |
| `qtbase-everywhere-opensource-src-5.15.19.tar.xz` | `51e91c73abacab81e64efd01bf95794e79c0e605ad80947a024769f0dd620a32` |
| `qttools-everywhere-opensource-src-5.15.19.tar.xz` | `2694af886130d63b8a42bcd138f4035fd8108273ebd16781f87300da352f1aa6` |
| `qttranslations-everywhere-opensource-src-5.15.19.tar.xz` | `967e0d259af13f47e853f183cffc9671cc054380188fee28402f6425132a2c7b` |
| `zeromq-4.3.1.tar.gz` | `bcbabe1e2c7d0eec4ed612e10b94b112dd5f06fcefa994a0c79a45d835cd21eb` |
| `zlib-1.3.2.tar.gz` | `bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16` |

The liboqs archive is the GitHub tag archive
`https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.14.0.zip`. Its
archive comment must be source commit
`94b421ebb82405c843dba4e9aa521a56ee5a333d`. The Windows wrapper checks every hash
before extraction, checks that comment, copies only the twelve regular archives,
and refuses extra or missing files. The depends recipes repeat the relevant hash
checks before extraction. No dependency download is permitted during the build.

## Windows 64-bit: two clean builds

The wrapper lives on the integration branch after the pinned RC. Keep a clean
checkout of that wrapper separately from each source clone. The source clone itself
is checked out at exactly `RC_COMMIT`; the wrapper exports that commit with
`git archive`, preserving executable bits and disabling CRLF conversion.

Network access is needed only for each fresh public clone. The wrapper re-executes
all compilation and packaging under `unshare -Urnm` with loopback as the only
interface. A private mount namespace binds each real home-directory workdir to the
same canonical path, so configure-time OpenSSL and Qt prefixes do not vary between
A and B; no host mount table is changed. `WORK_DIR` must be new or empty, which
prevents reuse of any existing depends cache. `PQ_SOURCE_REPO` must name a clean
checkout whose `HEAD` is exactly the requested commit.

```bash
export RC_COMMIT=f7a6e889433690a239e04d7dda969320273e674c
export PQ_ROOT="$HOME/pq-beta-build"       # use a new private directory
export SOURCES="$PQ_ROOT/depends-sources" # the twelve verified archives above
export BUILDER=/absolute/path/to/clean/wrapper/checkout
install -d -m 700 "$PQ_ROOT" "$SOURCES"

for run in a b; do
    GIT_TERMINAL_PROMPT=0 git clone https://github.com/ScooterCoinWallet/wallet-pos \
        "$PQ_ROOT/clone-$run"
    git -C "$PQ_ROOT/clone-$run" checkout --detach "$RC_COMMIT"
    test "$(git -C "$PQ_ROOT/clone-$run" rev-parse HEAD)" = "$RC_COMMIT"
    PQ_SOURCE_REPO="$PQ_ROOT/clone-$run" \
        bash "$BUILDER/contrib/pq-beta/build-win64.sh" \
        "$RC_COMMIT" "$PQ_ROOT/build-$run" "$SOURCES"
done
```

Run build A and build B separately; do not point both at one clone, source tree, or
work directory. Each build runs `autogen.sh`, the depends `CONFIG_SITE` configure
with Qt 5 and tests enabled, a full `make`, `check-security`, `check-symbols`, and
`make deploy`. `SOURCE_DATE_EPOCH` is the RC commit time, `TZ=UTC`, `LC_ALL=C`, and
`ZERO_AR_DATE=1`; path-prefix maps remove the per-run work directory. The linker
uses `--no-insert-timestamp` through `--enable-determinism`. Because install-strip
otherwise gives the release executables their packaging-time mtimes, the wrapper
normalizes those files to `SOURCE_DATE_EPOCH` and reruns `makensis` once. The ZIP
writer uses sorted names, fixed modes, fixed commit-time entry timestamps, and no
host paths.

`make deploy` uses the numeric Automake package version and therefore emits
`scootercoin-0.21.0-win64-setup-unsigned.exe`. The wrapper renames that output,
without rebuilding or editing its payload, to the beta package name. The portable
ZIP contains the same five stripped executables as the NSIS release staging tree.
Expected outputs in each `WORK_DIR/out` are:

```text
scootercoin-0.21.0-beta1-win64-setup-unsigned.exe
scootercoin-0.21.0-beta1-win64.zip
SHA256SUMS
executables.sha256
```

Compare both the packages and every executable, not just the outer archives:

```bash
diff -u "$PQ_ROOT/build-a/out/SHA256SUMS" "$PQ_ROOT/build-b/out/SHA256SUMS"
diff -u "$PQ_ROOT/build-a/out/executables.sha256" \
    "$PQ_ROOT/build-b/out/executables.sha256"
```

Identical hashes are the expected result. Any difference must be diagnosed (for
example a PE timestamp, NSIS header timestamp, or ZIP entry metadata) before the
candidate is accepted. Each executable must be PE machine `0x8664` and
`LARGE_ADDRESS_AWARE`. Its DLL import set must not exceed the 0.20.1 runtime
baseline. The daemon and CLI may be smoke-tested on Windows with `-version` only;
do not start the GUI on a user's host. The GUI beta label can instead be verified
by searching its bytes for `v0.21.0-beta1`.

## Linux x86_64: locked rootfs route

`contrib/pq-beta/build-linux-x86_64.sh` has the same three-argument interface:

```text
build-linux-x86_64.sh RC_COMMIT WORK_DIR DEPENDS_SOURCES_DIR
```

It exports exactly `RC_COMMIT`, verifies the same local dependency archives, and
uses `contrib/pq-beta/linux-rootfs.sh` with `linux-rootfs.lock`. The lock file pins
the Ubuntu 20.04 base image and every build-package archive by SHA-256; apt's signed
repository metadata authenticates the initial input retrieval. The compiler,
libc, and build tools used for the Linux binaries come from this pinned Ubuntu
20.04 rootfs regardless of the host distribution or userland. Compilation then
runs in a private root/chroot and network namespace with no network interfaces.
The output is independent of the host's newer compiler and glibc.

Use a separate clean clone and empty work directory for each run:

```bash
for run in a b; do
    GIT_TERMINAL_PROMPT=0 git clone https://github.com/ScooterCoinWallet/wallet-pos \
        "$PQ_ROOT/linux-clone-$run"
    git -C "$PQ_ROOT/linux-clone-$run" checkout --detach "$RC_COMMIT"
    test "$(git -C "$PQ_ROOT/linux-clone-$run" rev-parse HEAD)" = "$RC_COMMIT"
    PQ_SOURCE_REPO="$PQ_ROOT/linux-clone-$run" \
        bash "$PQ_ROOT/linux-clone-$run/contrib/pq-beta/build-linux-x86_64.sh" \
        "$RC_COMMIT" "$PQ_ROOT/linux-build-$run" "$SOURCES"
done
```

The expected file is
`WORK_DIR/out/scootercoin-0.21.0-beta1-x86_64-linux-gnu.tar.gz`, accompanied by
`build-info.json`. The tarball contains stripped `scootercoind`, `scootercoin-cli`,
`scootercoin-tx`, and `scootercoin-wallet` binaries, with sorted entries, numeric
root ownership, commit-time timestamps, and deterministic gzip metadata.

`check-security` must pass. The upstream `check-symbols` target is also run, but its
legacy GLIBC 2.17/export allowlist policy returns status 2 on this route; that is a
recorded exception, not a claim that the target passed. The actual release gate is
per-binary inspection: no required symbol may exceed **GLIBC 2.29**, matching the
0.20.1 compatibility floor, and no GLIBCXX or CXXABI runtime import is permitted.
These results and the legacy exit status are recorded in `build-info.json`.

## Verification and publication boundary

For each platform, retain the configure log, per-step exit statuses, source archive
manifest, package hashes, and A/B comparison. The conductor combines the Windows
installer/ZIP entries and Linux tarball entry into the release `SHA256SUMS` and
receipt. Verify a downloaded or copied file with `sha256sum -c SHA256SUMS` from the
directory containing those exact filenames.

All binaries are **UNSIGNED**. Reproducible hashes establish equivalence between
builds, not authenticity or safety for real funds. No build step here creates a
Git tag, GitHub release, upload, mainnet/testnet connection, or installer execution.
