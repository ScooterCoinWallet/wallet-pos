# Reproducible PQ regtest prototype build

This branch contains an **isolated regtest prototype**. It does not activate a
deployment on mainnet and is not production wallet or consensus code. Use only
synthetic keys and values on nodes running in a private network namespace.

## Pinned inputs

The build never downloads liboqs. Supply an already downloaded copy of
`https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.14.0.zip` as a
local file. The helper verifies both values below **before extraction** and
stops on any mismatch:

- ZIP SHA-256: `ba7d635e4cb87875c35a5e0145ec40228843f12b29c9952c334c08a353c44496`
- ZIP archive comment / source commit: `94b421ebb82405c843dba4e9aa521a56ee5a333d`

The helper restricts `OQS_MINIMAL_BUILD` to `SIG_ml_dsa_44;SIG_ml_dsa_65`,
disables OpenSSL and distribution/CPU-specific builds, uses the generic
optimization target, and builds a static library containing both ML-DSA-44 and
ML-DSA-65. It runs `kat_sig` for each algorithm and checks the output SHA-256
against the corresponding `single` entry in the pinned source's
`tests/KATs/sig/kats.json`:

- ML-DSA-44: `9a196e7fb32fbc93757dc2d8dc1924460eab66303c0c08aeb8b798fb8d8f8cf3`
- ML-DSA-65: `7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072`

`test/pq/check-pq-kat.py` additionally checks both KATs against that pinned JSON
and runs the upstream ACVP FIPS 204 sigVer selection for both algorithms.

For the wallet-enabled Linux prototype, unpack the Berkeley DB 5.3 development
packages into a private directory without installing them system-wide. The
known package inputs are:

- `libdb5.3++-dev_5.3.28+dfsg1-0.8ubuntu3_amd64.deb`, SHA-256
  `e7d9c954e6a127aa466238f1a0903038422a81ed473a48ccfe50431af8ec3813`
- `libdb5.3-dev_5.3.28+dfsg1-0.8ubuntu3_amd64.deb`, SHA-256
  `9eb734b0b44288e489937e91382f8bd094f5e488ff6969875698a208ac5f31d7`

Required build tools include Autoconf, Automake, libtool, CMake, a C/C++
compiler, Boost, libevent, `unzip`, and `sha256sum`.

## Commands

Choose a new private workspace and export the intended branch commit into it.
The example assumes the two verified Berkeley DB packages have been copied to
`$PQ_WORK/bdb-packages` and the pinned ZIP to `$PQ_WORK/liboqs-0.14.0.zip`.
Copying local inputs is done before entering the network-free namespace.

```bash
export PQ_WORK="$HOME/pq-wallet-dev/JOB_ID"
export PQ_SOURCE="$PQ_WORK/source"
install -d -m 700 "$PQ_WORK" "$PQ_SOURCE"
git archive HEAD | tar -x -C "$PQ_SOURCE"
cd "$PQ_SOURCE"

# Verify and build liboqs, with no network namespace interfaces except lo.
timeout 540 unshare -Urn bash contrib/build-liboqs-pq.sh \
    "$PQ_WORK/liboqs-0.14.0.zip" "$PQ_WORK/oqs"

# Verify and unpack the local Berkeley DB packages without root privileges.
export BDB_ROOT="$PQ_WORK/bdb"
install -d -m 700 "$BDB_ROOT"
cd "$BDB_ROOT"
printf '%s  %s\n' \
    'e7d9c954e6a127aa466238f1a0903038422a81ed473a48ccfe50431af8ec3813' \
    '../bdb-packages/libdb5.3++-dev_5.3.28+dfsg1-0.8ubuntu3_amd64.deb' \
    '9eb734b0b44288e489937e91382f8bd094f5e488ff6969875698a208ac5f31d7' \
    '../bdb-packages/libdb5.3-dev_5.3.28+dfsg1-0.8ubuntu3_amd64.deb' | sha256sum -c
unshare -Urn dpkg -x \
    "$PQ_WORK/bdb-packages/libdb5.3++-dev_5.3.28+dfsg1-0.8ubuntu3_amd64.deb" \
    "$BDB_ROOT"
unshare -Urn dpkg -x \
    "$PQ_WORK/bdb-packages/libdb5.3-dev_5.3.28+dfsg1-0.8ubuntu3_amd64.deb" \
    "$BDB_ROOT"

cd "$PQ_SOURCE"
timeout 540 unshare -Urn ./autogen.sh
timeout 540 unshare -Urn ./configure \
    --enable-wallet --with-incompatible-bdb --without-gui \
    --without-miniupnpc --without-bip70 --disable-tests --disable-bench \
    --disable-zmq --with-liboqs="$PQ_WORK/oqs/oqs-install" \
    BDB_CFLAGS="-I$BDB_ROOT/usr/include" \
    BDB_LIBS="$BDB_ROOT/usr/lib/x86_64-linux-gnu/libdb_cxx.a"
timeout 540 unshare -Urn make -C src -j4 scootercoind scootercoin-cli
sha256sum src/scootercoind src/scootercoin-cli
```

If a bounded command exits with status 124, rerun that same command. The daemon
configure option supplies both the header include path and the static library;
do not set `LIBS` or `CXXFLAGS` manually. `--with-liboqs` requires an absolute
install prefix produced by the helper. Linking fails if the required static
library is absent.

## Native and P2SH-wrapped witness programs

The regtest prototype applies the ML-DSA-44 rule to both native and
P2SH-wrapped `OP_1 <32-byte program>` witness programs. In both forms the
BIP143 spent script is the effective witness program itself: for a wrapped
spend, that is the redeem script rather than the outer P2SH scriptPubKey. The
normal P2SH hash and exact single-push scriptSig checks remain in force.
Without `SCRIPT_VERIFY_PQ_MLDSA`, higher-version witness programs retain their
old anyone-can-spend consensus semantics.

The C++ `pq_mldsa_tests` suite covers native and wrapped positive and negative
cases. Build it with the same pinned liboqs prefix and wallet options, replacing
`--disable-tests` with `--enable-tests`, then run
`src/test/test_bitcoin --run_test=pq_mldsa_tests`.

Run regtest nodes only with loopback binding, DNS seeding and discovery
disabled, and explicit loopback-only peers inside `unshare -Urn`. Stop them via
RPC and confirm that no daemon process remains.
