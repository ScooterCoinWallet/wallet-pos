# Reproducible PQ regtest prototype build

This branch contains an **isolated regtest prototype**. It does not activate a
deployment on mainnet and is not production wallet or consensus code. Use only
synthetic keys and values on nodes running in a private network namespace.

For the separate PQ mempool and relay lane, per-peer budgets, class-aware block
assembly, independent fee estimators, RPC fields and policy reject strings, see
[PQ mempool, relay and fee-market lanes](pq-lanes.md). That document also links
to the `--suite lanes` regression matrix for both profiles and cap modes. For
encrypted PQ keys, backup/restore, multi-input spending, activation safety and
guided migration, see [PQ wallet on isolated regtest](pq-wallet.md) and the
`--suite pqwallet` matrix below.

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
timeout 540 unshare -Urn make -j2
sha256sum src/scootercoind src/scootercoin-cli
```

If a bounded command exits with status 124, rerun that same command. The daemon
configure option supplies both the header include path and the static library;
do not set `LIBS` or `CXXFLAGS` manually. `--with-liboqs` requires an absolute
install prefix produced by the helper. Linking fails if the required static
library is absent. A plain `make` builds all default targets, including the
consensus library and, when enabled, the test binaries.

### Offline depends route

The depends system builds the same pinned liboqs source with the same static,
minimal ML-DSA-44/65 and generic-optimization options as the helper. Before
entering the network-free namespace, copy the verified archive into the chosen
`SOURCES_PATH` as `liboqs-0.14.0.zip`. The recipe also checks the archive comment
against the pinned source commit. No build step downloads it.

For the Windows 64-bit cross-build, select the POSIX MinGW compiler wrappers as
described in `doc/build-windows.md`, then run:

```bash
make -j2 -C depends HOST=x86_64-w64-mingw32 \
    SOURCES_PATH="$PQ_WORK/depends-sources" BASE_CACHE="$PQ_WORK/depends-cache"
./autogen.sh
CONFIG_SITE="$PQ_SOURCE/depends/x86_64-w64-mingw32/share/config.site" \
    ./configure --prefix=/ --with-gui=qt5 --enable-tests --disable-bench \
    --disable-ccache --disable-maintainer-mode --disable-dependency-tracking
make -j2
```

For Linux x86_64 daemon and CLI binaries, use `NO_QT=1` and the corresponding
host prefix:

```bash
make -j2 -C depends HOST=x86_64-pc-linux-gnu NO_QT=1 \
    SOURCES_PATH="$PQ_WORK/depends-sources" BASE_CACHE="$PQ_WORK/depends-cache-linux"
./autogen.sh
CONFIG_SITE="$PQ_SOURCE/depends/x86_64-pc-linux-gnu/share/config.site" \
    ./configure --without-gui --disable-bench --disable-ccache \
    --disable-maintainer-mode --disable-dependency-tracking
make -j2
```

The depends `config.site` supplies `with_liboqs` automatically, so these two
configure commands need no explicit `--with-liboqs`. Outside depends, omitting
that option still fails with the mandatory-prefix error shown above.

The Linux `NO_QT=1` package set contains no Qt packages and generates a
`config.site` that disables the GUI. It still builds OpenSSL because the daemon
and CLI link libcrypto even without the GUI or BIP70. The Linux recipe uses the
same verified OpenSSL 3.5.9 archive and SHA-256 as the Windows recipe, as a
static, feature-minimized build. Linux also uses the verified libevent
2.1.12 archive from the same local source directory. Its Boost 1.70 recipe
defines `PTHREAD_STACK_MIN=16384` because glibc 2.34 and later no longer expose
that value as a preprocessor constant.

To build the Linux daemon, CLI, transaction and wallet tools plus
`test_bitcoin`, use the following configure command after the depends build:

```bash
./autogen.sh
CONFIG_SITE="$PQ_SOURCE/depends/x86_64-pc-linux-gnu/share/config.site" \
    ./configure --prefix=/ --without-gui --enable-tests --disable-bench \
    --disable-ccache --disable-maintainer-mode --disable-dependency-tracking
make -j2
```

### Configure-time liboqs validation

`--with-liboqs=PREFIX` prepends `PREFIX/include` to the compiler include path so
an earlier system or caller-supplied `oqs/` directory cannot override the
explicit pinned installation.

Configure compiles a check against `oqs/oqsconfig.h` and fails unless the
version macros identify exactly liboqs 0.14.0, no pre-release marker is defined,
and both `OQS_ENABLE_SIG_ml_dsa_44` and `OQS_ENABLE_SIG_ml_dsa_65` are enabled.
The failure is:

    --with-liboqs requires exactly liboqs 0.14.0 with ML-DSA-44 and ML-DSA-65 enabled

The static library is still linked by its absolute path under the same prefix.
For a native build, configure also runs a linked-library check that requires
`OQS_version()` to return exactly `0.14.0`; a mismatch fails with `the linked
liboqs library must report exactly version 0.14.0`. A cross-build cannot execute
the target probe, so configure instead links it against the static library and
requires the target `strings` tool to find an exact `0.14.0` version string in
that linked probe. A missing inspection tool, link failure or wrong embedded
version remains fatal. These configure checks complement, but do not replace,
the pinned ZIP SHA-256, archive-commit, minimal-build, KAT and ACVP provenance
checks.

## Witness profiles

A PQ spend of an `OP_1 <32-byte program>` output carries exactly three witness
items, `[profile, pubkey, signature]`. `profile` is a single byte naming an
entry of the profile table in `src/script/interpreter.cpp` (`PqProfiles()`),
the only place that defines profile ids, liboqs algorithms and exact lengths:

| Byte   | Name      | Algorithm | Public key | Signature |
|--------|-----------|-----------|------------|-----------|
| `0x01` | `mldsa44` | ML-DSA-44 | 1312 B     | 2420 B    |
| `0x02` | `mldsa65` | ML-DSA-65 | 1952 B     | 3309 B    |

The program is `SHA256(profile || pubkey)`. The signed message is
`SHA256d("ScooterCoin/PQWitness/v1" || profile || BIP143 SIGHASH_ALL hash)`.
For profile `0x01` both are byte-identical to the earlier ML-DSA-44-only
prototype; only the witness gained the explicit profile item.

With `SCRIPT_VERIFY_PQ_MLDSA` the checks run in this order, each with its own
script error: three stack items (`SCRIPT_ERR_PQ_WITNESS_STACK_SIZE`), a
one-byte profile element (`SCRIPT_ERR_PQ_PROFILE_SIZE`), a known profile
(`SCRIPT_ERR_PQ_PROFILE_UNKNOWN`), a profile enabled on this chain
(`SCRIPT_ERR_PQ_PROFILE_DISABLED`), the profile's exact key and signature
lengths (`SCRIPT_ERR_PQ_ELEMENT_SIZE`), the program commitment
(`SCRIPT_ERR_PQ_PUBKEY_COMMITMENT`) and the ML-DSA signature
(`SCRIPT_ERR_PQ_SIGNATURE`).

### Enabled profiles

`Consensus::Params::pqEnabledProfiles` holds the enabled set as a bitmask (bit
n enables profile byte n). The interpreter receives it only as the script flags
`SCRIPT_VERIFY_PQ_PROFILE_MLDSA44` and `SCRIPT_VERIFY_PQ_PROFILE_MLDSA65`,
which validation derives from the consensus parameters in one place
(`PqScriptFlagsAfter` in `src/validation.cpp`) whenever it sets
`SCRIPT_VERIFY_PQ_MLDSA`. A caller that sets `SCRIPT_VERIFY_PQ_MLDSA` without
profile flags enables no profile: every PQ spend then fails with
`SCRIPT_ERR_PQ_PROFILE_DISABLED`, so a missing set can never default to all
profiles. Because the profile flags are part of the script flags, the script
execution cache also keys on the enabled set. The generic raw-transaction/PSBT
signing and completeness paths in `src/script/sign.cpp` add the chain's enabled
profile flags to the standard flags and forward PQ signature checks. They accept
a valid three-item PQ witness only for an enabled profile; the wallet's own PQ
path creates these witnesses.

On regtest the set is chosen per run with `-pqprofile=mldsa65|mldsa44`
(default `mldsa65`); exactly one profile is enabled. An unknown value, a
repeated option or any use on another chain is a startup error. Other chains
keep the deployment unscheduled with `{ML-DSA-65}` as the set.
`getblockchaininfo` reports the enabled profiles as
`softforks.pqmldsa.pq_profiles`. The option is listed under `-help-debug`.

The first start writes the selected profile set and every PQ cap and deployment
consensus parameter to the network-specific marker `regtest/pq_profile`. The
marker contains `pq_enabled_profiles`, `pq_cap_mode`, `pq_cap_weight`,
`pq_cap_count`, `pq_cap_window`, `pq_cap_window_max`,
`pq_mldsa_confirmation_window`, and `pq_mldsa_activation_threshold`.

A later ordinary start must select exactly the same profile set, cap parameters,
and deployment window/threshold. A profile change fails with:

```text
Regtest PQ profile mismatch: this datadir uses <stored>, but -pqprofile selects <requested>. Use a fresh datadir or restart with -reindex to rebuild the chain with the requested profile.
```

A cap change fails with an error of this form:

```text
Regtest PQ cap mismatch: this datadir uses <stored-cap>, but the requested cap is <requested-cap>. Use a fresh datadir or restart with -reindex to rebuild the chain with the requested cap.
```

A deployment window or threshold change fails with an error of this form:

```text
Regtest PQ deployment mismatch: this datadir uses <stored-deployment>, but the requested deployment is <requested-deployment>. Use a fresh datadir or restart with -reindex to rebuild the chain with the requested deployment.
```

To change the profile, cap, or deployment parameters, use a fresh datadir or
restart with `-reindex`. Reindexing rewrites the marker and revalidates the chain
under the requested consensus parameters. A block valid under the old cap but
invalid under the new cap is rejected during this rebuild; operators must not
assume that a cap change preserves the previous active chain.

An invalid or incomplete marker fails closed. In particular, a one-line marker
written by an older build lacks the cap and deployment fields, and a six-line
marker lacks the deployment fields; either requires `-reindex`. The new build
does not silently adopt the currently requested cap or deployment values.

### PQ transaction caps

Once `pqmldsa` is ACTIVE, transactions spending at least one native or revealed
P2SH-wrapped v1/32 input are PQ-classed. Coinbase and coinstake are excluded. A
transaction that only creates a PQ output is not counted; a mixed transaction
counts with its whole weight. The cap is selected per regtest run:

| Option | Default | Meaning |
|---|---:|---|
| `-pqcap=weight|count` | `weight` | Select weight-only or count-plus-window mode. |
| `-pqcapweight=<WU>` | `400000` | Weight-mode limit, range 1..4000000. Exactly the limit is valid. |
| `-pqcapcount=<N>` | `4` | Count-mode per-block limit, range 2..4. |
| `-pqcapwindow=<Y>` | `24` | Count-mode window in blocks, including the candidate; range 1..256. |
| `-pqcapwindowmax=<X>` | `48` | Count-mode window limit, range 1..1000000 and at least N. |

Invalid values, out-of-range values, repeated options, X below N, or any of
these options on another chain are startup errors. `-prune` together with
`-pqcap=count` is also a startup error: pruning can remove the block and undo
data needed to reconstruct the window after restart. The exact error is
`-prune is incompatible with -pqcap=count because count-mode window history requires block and undo data after restart.`
Weight mode has no window-history requirement and retains the normal pruning
behaviour.

Consensus rejections are `bad-pqcap-weight`, `bad-pqcap-count`, and
`bad-pqcap-window`; unavailable bounded history fails closed as
`bad-pqcap-window-history`. After activation, native `OP_1 <32>` outputs in
coinbase or coinstake are rejected as `bad-pqmldsa-coinbase-output` or
`bad-pqmldsa-coinstake-output`. The legacy PoS empty-coinbase check runs first,
so a PoS coinbase carrying such an output is already rejected as
`bad-cb-missing`; the specific coinbase-output rule covers PoW blocks after an
early regtest activation and provides defence in depth for other callers. A
P2SH-wrapped PQ output cannot be recognised when created because only the
script hash is visible; the existing spend-side coinstake ban covers its later
spend.

Count-mode window totals are branch-local. A node reconstructs an unknown count
from that block and its undo data after restart, reading no more than the Y-block
window; pre-activation blocks contribute zero. Genesis is always a zero-count
terminator, including with an always-active deployment, because it has no
spendable inputs or undo data. Block assembly skips an entire package that would
exceed the active cap, without changing fee ordering. If count-mode window
history is unreadable, assembly returns no template: consensus requires that
history even for a classical-only block, and a PoS staker must not sign and
broadcast a template that patched nodes will reject. This specific failure is
reported separately to the staker, which waits its normal polling interval and
retries; other null-template failures retain their existing fatal handling. An
RAII guard restores the staker's low thread priority on every exit from the
signing/template-fill scope, including retry and early-return paths. While the
window is unreadable, `getblocktemplate` and the internal `generateBlocks` helper
return JSON-RPC `RPC_MISC_ERROR` (code `-1`) with the exact message `PQ cap window
history unavailable`; other null-template failures retain their old RPC errors.

`getblockchaininfo` reports these values in `softforks.pqmldsa.pq_cap` as `mode`,
`weight_limit`, `count_limit`, `window`, and `window_max`.

### Native and P2SH-wrapped witness programs

The same rule applies to native and P2SH-wrapped `OP_1 <32-byte program>`
witness programs through the single `GetEffectiveWitnessProgram` path. In both
forms the BIP143 spent script is the effective witness program itself: for a
wrapped spend, that is the redeem script rather than the outer P2SH
scriptPubKey. The normal P2SH hash and exact single-push scriptSig checks remain
in force. Without `SCRIPT_VERIFY_PQ_MLDSA`, higher-version witness programs
retain their old anyone-can-spend consensus semantics, so the rule only
tightens.

The coinstake and stake-prevout ban, the pre-ACTIVE mempool guard and the
reorg cleanup classify a spend by its effective v1/32 program, not by the
witness, so they cover every profile byte in native and wrapped form alike.

### Standardness

Policy does not limit v1 witness items: the per-item (80 B), item-count and
script-size limits in `IsWitnessStandard` apply only to P2WSH (witness v0,
32-byte program), and `MAX_SCRIPT_ELEMENT_SIZE` applies only to executed v0
witness scripts. A native one-input, one-output ML-DSA-65 spend weighs about 5,650 weight
units (376 for the base transaction plus 5,272 witness bytes),
far below `MAX_STANDARD_TX_WEIGHT` (400,000). The wrapped scriptSig is a
35-byte push, below the 1,650-byte scriptSig limit.

The C++ `pq_mldsa_tests` suite covers both profiles, native and wrapped,
positive and negative cases, unknown and cross-profile witnesses, and the
`-pqprofile` parsing. The `pq_cap_tests` suite covers cap option parsing, exact
weight/count/window boundaries, native/wrapped and same-block classification,
activation, reorg branches, output bans, block assembly, staker retry after a
transient window-read failure, and genesis termination after a simulated restart.
Build them with the
same pinned liboqs prefix and wallet options, replacing `--disable-tests` with
`--enable-tests`. Build `src/test/test_bitcoin` with `make -C src -j4
test/test_bitcoin`, then run the relevant suites explicitly:

```bash
src/test/test_bitcoin --run_test=pq_mldsa_tests
src/test/test_bitcoin --run_test=pq_cap_tests
src/test/test_bitcoin --run_test=pq_mempool_tests
src/test/test_bitcoin --run_test=pq_fees_tests
src/test/test_bitcoin --run_test=pq_preactive_tests
src/test/test_bitcoin --run_test=pq_wallet_crypto_tests
src/test/test_bitcoin --run_test=pq_wallet_spend_tests
src/test/test_bitcoin --run_test=pq_migration_tests
```

The wallet node-level group uses the ordinary P/U binaries and harness built
above. Run each profile in a fresh workdir:

```bash
test/pq/run.sh --u U/scootercoind --p P/scootercoind \
    --suite pqwallet --profile mldsa65 --build-dir HARNESS --workdir FRESH-65
test/pq/run.sh --u U/scootercoind --p P/scootercoind \
    --suite pqwallet --profile mldsa44 --build-dir HARNESS --workdir FRESH-44
```

`--suite all` includes `pqwallet` after the existing consensus, cap, lane,
wallet and phase-0 groups. See `test/pq/README.md` for counts and logs.

### Known prototype limitations

- PQ signature verifications are deliberately not cached. The measured
  single-input `VerifyScript` costs are in `test/pq/MEASURE.md`; those
  microbenchmarks cover only one x86_64 CPU architecture, not full-block, IBD or
  sync performance.
- With `-assumevalid`, skipped P2SH/witness checks let a wrapped PQ coinstake
  input with a non-revealing scriptSig evade the coinstake ban. Do not use
  `-assumevalid` when validating this prototype's wrapped-stake restrictions.
- The marker is written in text mode and the temporary file is not fsynced
  before rename. A marker created by a Windows build may be rejected as invalid
  by a Linux build because of its CRLF line ending; use `-reindex` to rewrite it.
- A datadir created before any marker existed adopts the selected profile, cap,
  and deployment parameters on its first start with the new binary, without
  revalidating already-connected blocks. Use a fresh datadir when changing such
  a datadir's consensus selection. A legacy one-line or six-line profile marker
  is instead incomplete and fails closed until `-reindex` rewrites it.

Run regtest nodes only with loopback binding, DNS seeding and discovery
disabled, and explicit loopback-only peers inside `unshare -Urn`. Stop them via
RPC and confirm that no daemon process remains.
