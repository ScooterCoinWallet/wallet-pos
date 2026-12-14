# Isolated PQ regtest harness

This directory contains the branch's native and P2SH-wrapped ML-DSA-44 and
ML-DSA-65 regtest matrix. Exactly one profile is enabled per run. It uses only
synthetic regtest keys and values. It is not a mainnet or testnet runner.
The dedicated `test/pq` directory keeps this prototype separate from the stock
functional runner while reusing `test/functional/test_framework` unchanged.
For encrypted PQ keys, backup/restore, multi-input spending, activation guards
and guided migration, see [PQ wallet on isolated regtest](../../doc/pq-wallet.md).

## Prerequisites

- Linux with Python 3, `unshare`, `ip`, `pgrep`, a C/C++ compiler, CMake and the
  node build prerequisites listed in `doc/pq-regtest-build.md`.
- The pinned liboqs 0.14.0 ZIP and the two pinned Berkeley DB 5.3 development
  packages, already available locally. Their hashes and the offline build are
  documented in `doc/pq-regtest-build.md`; nothing is downloaded by this harness.
  The static liboqs build contains both ML-DSA-44 and ML-DSA-65, with a pinned
  KAT digest check for each algorithm.
- Two wallet-enabled daemon/CLI builds on an isolated regtest branch:
  - **U** is exactly commit `72f66387b9282aa4ef6c2e86eeeadcd1b2776445`
    (`Add isolated regtest PoS adaptation`), without the later PQ patches.
  - **P** is current `pq-wallet-dev` HEAD, with liboqs configured as described in
    `doc/pq-regtest-build.md`.

All builds and test runs must be private (mode 700), outside `/mnt`, and inside
`unshare -Urn`. Use a fresh workspace such as `$HOME/pq-wallet-dev/JOB_ID`.
Copy the verified archives into that workspace before entering the namespace.

## Offline build outline

Set `REPO` to the source checkout and `PQ_WORK` to the private workspace. Export
the two source trees without copying local build output:

```bash
export U_SOURCE="$PQ_WORK/u-source"
export P_SOURCE="$PQ_WORK/p-source"
install -d -m 700 "$U_SOURCE" "$P_SOURCE"
git -C "$REPO" archive 72f66387b9282aa4ef6c2e86eeeadcd1b2776445 | tar -x -C "$U_SOURCE"
git -C "$REPO" archive HEAD | tar -x -C "$P_SOURCE"

timeout 540 unshare -Urn bash "$P_SOURCE/contrib/build-liboqs-pq.sh" \
    "$PQ_WORK/liboqs-0.14.0.zip" "$PQ_WORK/oqs"
```

Verify and unpack both Berkeley DB packages into `$PQ_WORK/bdb` exactly as in
`doc/pq-regtest-build.md`, then configure and build both nodes. U deliberately
has no `--with-liboqs` argument; P uses the verified prefix:

```bash
export BDB_ROOT="$PQ_WORK/bdb"
configure_node() {
    local tree=$1
    shift
    cd "$tree"
    timeout 540 unshare -Urn ./autogen.sh
    timeout 540 unshare -Urn ./configure \
        --enable-wallet --with-incompatible-bdb --without-gui \
        --without-miniupnpc --without-bip70 --disable-tests --disable-bench \
        --disable-zmq "$@" \
        BDB_CFLAGS="-I$BDB_ROOT/usr/include" \
        BDB_LIBS="$BDB_ROOT/usr/lib/x86_64-linux-gnu/libdb_cxx.a"
    timeout 540 unshare -Urn make -C src -j4 scootercoind scootercoin-cli
}
configure_node "$U_SOURCE"
configure_node "$P_SOURCE" --with-liboqs="$PQ_WORK/oqs/oqs-install"

install -D -m 700 "$U_SOURCE/src/scootercoind" "$PQ_WORK/bin/U/scootercoind"
install -D -m 700 "$U_SOURCE/src/scootercoin-cli" "$PQ_WORK/bin/U/scootercoin-cli"
install -D -m 700 "$P_SOURCE/src/scootercoind" "$PQ_WORK/bin/P/scootercoind"
install -D -m 700 "$P_SOURCE/src/scootercoin-cli" "$PQ_WORK/bin/P/scootercoin-cli"
```

Build the ctypes binding and the standalone verification probe from P's already
built libraries and the same pinned static liboqs. No new dependency is fetched:

```bash
timeout 540 unshare -Urn bash "$P_SOURCE/test/pq/build-harness.sh" \
    --source "$P_SOURCE" --liboqs-prefix "$PQ_WORK/oqs/oqs-install" \
    --output "$PQ_WORK/harness"
```

`check-pq-kat.py` is an optional provenance utility for a liboqs build that also
has `vectors_sig`; pass its source and build directories explicitly with
`--source-dir` and `--build-dir`. It verifies the pinned KAT digest and runs the
upstream ACVP FIPS 204 sigVer selection separately for ML-DSA-44 and ML-DSA-65,
reporting each digest match and ACVP vector count.

## One command

```bash
timeout 5400 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite all --profile mldsa65 --build-dir "$PQ_WORK/harness" --workdir "$PQ_WORK/run-65-01"
timeout 5400 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite all --profile mldsa44 --build-dir "$PQ_WORK/harness" --workdir "$PQ_WORK/run-44-01"
```

The profile defaults to `mldsa65`. `--profile mldsa65|mldsa44` is forwarded to
every Python suite. The consensus suite starts every P node with the matching
`-pqprofile`; U never receives that option. The daemon locks this selection to
each regtest datadir, so keep the fresh, separate workdirs shown above when
changing profiles. Reusing an existing datadir with another profile requires
`-reindex`; see `doc/pq-regtest-build.md` for the lock error and limitations.
`--suite all` runs consensus, the cap suite, all four lane files, wallet, all
six phase-0 suites, all four PQ-wallet suites, the five beta opt-in/identity
checks and the three readiness suites sequentially for the selected profile and
cap mode. The cap mode is `weight` unless `--cap count` is supplied; count mode
additionally runs the staker-retry test after the cap suite. Use `--suite
consensus`, `--suite cap`, `--suite lanes`, `--suite wallet`, `--suite fas0`,
`--suite pqwallet`, `--suite beta` or `--suite readiness` for one group. The
end-to-end and spam readiness suites require weight mode, so use the default
weight mode for `--suite readiness` and `--suite all`; run the cap and lane
groups separately for count mode.
`--workdir` must not already exist. CLI paths
default to `scootercoin-cli` beside each daemon;
`--u-cli` and `--p-cli` override them. `--build-dir` defaults to `test/pq/build`.
The explicit `--oqs-harness` and `--verify-bench` options, and the equivalent
`PQ_*` environment variables shown in `run.sh`, support other build layouts.
`PQ_FUNCTIONAL_FRAMEWORK` overrides the default in-repo functional framework.

## Released old-binary and mixed-node suites

The optional R role runs the verified released Windows v0.20.1 daemon in a
private, headless user-space Wine prefix. See [oldbinary/README.md](oldbinary/README.md)
for asset verification, Wine setup, receipts and the stock-regtest PoS cutoff.
Use `--old test/pq/oldbinary/scootercoind` with `--suite mixed-pre`,
`--suite mixed-post` or `--suite mixed`; the latter also runs the R smoke test.
These suites require `PQ_P_SOURCE_COMMIT` and are deliberately not part of
`all`. Their receipts record exact binary and source identities.

Expected successful output includes the 873-check consensus summary for the
selected profile, a successful wallet summary from the profile-aware wallet
suite, and zero leftover daemons after each suite and at exit. This example uses
`mldsa65` and weight mode:

```text
SUMMARY 873/873 checks passed; exit=0
pgrep: 0 daemons after consensus
SUMMARY 265/265 checks passed; exit=0
pgrep: 0 daemons after cap
pgrep: 0 daemons after wallet
SUMMARY 47/47 checks passed; exit=0
SUMMARY 124/124 checks passed; exit=0
SUMMARY 52/52 checks passed; exit=0
SUMMARY 45/45 checks passed; exit=0
SUMMARY 56/56 checks passed; exit=0
SUMMARY 524/524 checks passed; exit=0
SUMMARY 114/114 checks passed; exit=0
SUMMARY 176/176 checks passed; exit=0
SUMMARY 507/507 checks passed; exit=0
SUMMARY 364/364 checks passed; exit=0
pgrep: 0 daemons at run.sh exit
run.sh suite=all profile=mldsa65 exit=0
```

The six phase-0 summaries are, in order, `fas0_policy_test.py`,
`fas0_exposure_test.py`, `fas0_signing_test.py`, `fas0_cache_test.py`,
`fas0_deep_chain_test.py` and `fas0_integration_test.py`. The integration count
includes 220 raw-transaction signing checks used by its large-wallet
history-cache fixture. All phase-0 files also accept direct `run-01` arguments
with `--profile mldsa65|mldsa44`.

Logs and node excerpts are below `WORKDIR/SUITE/run/run-01`. Exit 0 requires all
checks, RPC shutdown and daemon cleanup to pass. Test, isolation or cleanup
failures return nonzero; usage errors return 2. An external `timeout` returns
124, in which case rerun with another fresh workdir.

## PQ lane coverage

See [PQ mempool, relay and fee-market lanes](../../doc/pq-lanes.md) for the
operator interface, defaults, bounds, RPC fields and reject strings. Run the
complete lane matrix with a fresh workdir:

```bash
timeout 900 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite lanes --profile mldsa65 --cap weight --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/lanes-65-weight"
```

Select `--profile mldsa44` for the other profile or `--cap count` for
count-plus-window mode. `--suite lanes` runs all four lane files in the selected
mode, and `--suite all` includes those same four runs: weight by default, or
count with `--cap count`. The relay test starts both P and Q with the selected
mode, asserts both nodes' reported `softforks.pqmldsa.pq_cap.mode`, and reaches
the parent/child/over-cap pre-signature ordering branch in count mode. The lane
files cover, respectively: `pq_lane_mempool_test.py` for classification,
RPC accounting, packages, RBF, eviction and reorgs; `pq_lane_relay_test.py` for
pre-signature ordering, peer byte/in-flight limits, orphan charging and
class-aware announcements; `pq_lane_miner_test.py` for PoW/PoS fee-market
selection and atomic CPFP. Its native-staker cases keep the synthetic wallet
locked until every candidate is in P's mempool, then unlock it for staking only,
so an early PoS block cannot race transaction submission. Finally,
`pq_lane_fees_test.py` covers independent estimates,
queue statistics, insufficient history and fee-file compatibility.

## Node-level cap coverage

Run the cap suite with either variant and either profile (use a fresh workdir for
every run):

```bash
timeout 900 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite cap --cap weight --profile mldsa65 --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/cap-weight-65"
timeout 900 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite cap --cap count --profile mldsa44 --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/cap-count-44"
```

`--cap` defaults to `weight`. The optional `--cap-weight`, `--cap-count`,
`--cap-window` and `--cap-window-max` arguments correspond to J1's daemon options
and select the initial P configuration. The suite restarts P with small limits
for fast cases, the default 400,000 WU for the default-boundary cases, N=2 and
N=4 for count cases, and Y=3/X=4 for the window cases. `--suite all` uses the
selected mode in the same way: weight by default, or count with `--cap count`.

Both modes construct and sign native and P2SH-wrapped PQ transactions, submit
hand-built PoS blocks over loopback, and check the exact J1 reject reason. They
cover exact and one-over weight limits (including 400,000/400,001 WU), N+1 count
rejections, mixed transactions with their whole weight/one count, funding-only
exclusion, coinstake output and native/wrapped input bans, activation-boundary
reorgs, U acceptance and later convergence to P's valid repair branch, and fresh
P/U sync from genesis. Count mode also covers exact/window-overflow decisions,
sliding, a P restart with lazy block+undo reconstruction, a reorg that
disconnects PQ-heavy blocks, and an explicit startup refusal for `-prune=1`
with `-pqcap=count`. A fresh node and the original P reject the same new invalid
block extending their common tip. Both modes finish with an early-active PoW
case proving `bad-pqmldsa-coinbase-output`: P rejects the native PQ coinbase,
U accepts it under legacy semantics, and U then follows P's heavier valid
PoW branch.

The assembler cases fill the real P wallet staker's mempool beyond the cap. Its
accepted block must be at/under the limit and all remaining transactions must
confirm later. Synthetic mock-time advancement handles an initial empty native
block without changing node rules. The C++ cap suite separately proves that a
window-history read failure is retryable by the staker and that a restored undo
position permits a later template, and that an unknown genesis count terminates
as zero on a short always-active chain after a simulated restart. The C++ suite
also covers the RAII guard's low-priority restoration on normal and early scope
exits.

For `--suite cap --cap count`, `run.sh` next runs `pq_staker_retry_test.py` (also
as part of `--suite all --cap count`). This node-level test moves the synthetic
chain's `rev*.dat` files aside, restarts the real wallet staker with
`-checklevel=0` so startup `VerifyDB` does not reject the fixture first, and
requires `getblocktemplate` to return code `-1` with `PQ cap window history
unavailable`. It observes at least two retry log lines without the fatal staker
exit or a new block, restores the undo files, and requires both a staked block
and a successful template. Weight-mode runs omit this count-window-only test.

Expected cap summaries are:

| Mode | ML-DSA-65 | ML-DSA-44 |
|---|---:|---:|
| `weight` | 265/265 | 258/258 |
| `count` | 316/316 | 316/316 |

These rows are for `pq_cap_test.py`; the separate count-only staker-retry run
has 51/51 checks. The ML-DSA-44 weight run has fewer later confirmation checks
because its native assembler block holds two smaller spends; ML-DSA-65 holds
one under the test cap.

PoS ordering is intentional and unchanged: a native PQ output in a PoS coinbase
is rejected by the older `CheckFirstCoinstakeOutput` rule as `bad-cb-missing` on
both P and U before the new cap helper runs. The suite pins that legacy PoS
behaviour without weakening or reordering it. The more specific
`bad-pqmldsa-coinbase-output` rule is reachable in PoW-era blocks after an early
regtest activation; the dedicated PoW case proves that reason, U's acceptance,
and subsequent convergence to P's valid branch.

## Consensus coverage

The consensus suite retains the native 1B negative matrix and requires each
invalid spend to fail with the mandatory script-verify reason. It then funds
P2SH-wrapped v1/32 programs after ACTIVE and checks:

- valid native and wrapped spends are accepted in blocks by both P and U for
  the enabled profile, and `getblockchaininfo` reports exactly that profile;
- all eleven native negative variants are also exercised in wrapped form, plus
  a signature over the outer P2SH script instead of the effective redeem script;
- unknown profile bytes `0x00`, `0x03` and `0xff` are tested in native and
  wrapped form with programs and signature messages committed to that byte;
- empty and two-byte profile elements, the old two-item witness, a valid spend
  of the known-but-not-enabled profile, and the other profile's key/signature
  lengths labelled with the enabled profile byte are all tested in both forms;
- each negative case checks P's exact mempool reject reason and block error;
  U accepts the invalid block under its old anyone-can-spend consensus and then
  reorgs to P's two-block valid repair branch;
- P rejects every invalid wrapped block, U accepts it under the old
  anyone-can-spend semantics, and upgraded stake reorgs it away;
- after every reorg the wrapped input is unspent again on both nodes;
- mixed classical+wrapped transactions require a valid PQ signature;
- wrapped PQ outputs are rejected both as `prevoutStake` and as an extra
  coinstake input. Both P and U reject the synthetic wrapped `prevoutStake`
  fixture earlier during legacy block-signature recovery. For the extra-input
  fixture, P reports the PQ coinstake ban while U accepts and then reorgs;
- the original nodes, branch builders, and fresh U/P nodes synced from genesis
  finish on the same tip with identical height and chainwork.

### Reject reasons

The checks occur in consensus order. Mempool responses wrap the PQ reason in
`mandatory-script-verify-flag-failed`; block logs show the same script error.

| Rule | Required P reject reason |
|---|---|
| Exactly three witness items | `PQ witness requires exactly three items` |
| One-byte profile element | `PQ witness requires a profile element of exactly one byte` |
| Known profile byte | `PQ witness profile is unknown` |
| Profile enabled on this chain | `PQ witness profile is not enabled on this chain` |
| Exact key/signature lengths | `PQ witness requires the exact public key and signature lengths` |
| SHA256(profile \|\| pubkey) commitment | `PQ profile/public key does not match the witness program` |
| Valid profile-bound signature | `PQ signature verification failed` |

`pos_softfork_test.py` remains importable as the shared synthetic staker. The
old standalone 1A marker scenario is not a suite because its fixed-height `poc`
rule no longer exists on this branch.

## Phase-0 wallet coverage

The `fas0` group contains:

1. `fas0_policy_test.py` (47 checks): new-wallet defaults, opt-outs, partial-spend
   grouping, fresh/reused change, P2PK and bare-multisig output policy, wrapped
   multisig compatibility and staking with `avoid_reuse`.
2. `fas0_exposure_test.py` (124 checks): all exposure classes, read-only
   inventory, every same-key sweep form, lock/maturity/PQ guards and receive
   warnings.
3. `fas0_signing_test.py` (52 checks): funded/unfunded message signing, opt-in,
   persistent markers, export warnings and staking-only authorization.
4. `fas0_cache_test.py` (45 checks): import-driven cache invalidation,
   child-before-parent insertion, unfunded message-signed sweep destinations,
   partial/watch-only bare-multisig reveals and receive warnings.
5. `fas0_deep_chain_test.py` (56 checks): bounded child-first import of a
   30-link chain, with incremental exposure matching a full rebuild.
6. `fas0_integration_test.py` (524 checks): two stakes on one reused key,
   cross-form funded-key signing, `message_signed` inventory and receive
   warnings, sibling reveals from unspent public-key scripts, used-output sweep
   with keypool-invariant dry runs, and 220 incremental inserts followed by
   `listtransactions 500`, a rescan and exactly one deliberate lazy rebuild.

See `doc/pq-phase0-wallet.md` for the plan-to-rule-to-test map. These suites are
wallet-only and do not change the consensus matrix.

## PQ wallet coverage

The `pqwallet` group contains, in order:

1. `pq_wallet_keystore_test.py` (114 checks): encrypted `cpqkey` conversion and
   storage, full/staking-only unlock, passphrase changes, mandatory backup
   warnings, database and dump restore on separate nodes, and spends after
   restore.
2. `pq_preactive_test.py` (176 checks): every wallet/raw/PSBT/mining refusal,
   mempool rejection, unprotected output marking and FAILED/undefined
   deployments.
3. `pq_wallet_spend_test.py` (507 checks): `pq_inputs`, exact multi-input
   sizing, mixed-input classification, PQ change, lane fees and fallback, PSBT
   signing, fee bumping and backup metadata.
4. `pq_migration_test.py` (364 checks): priority order, key-complete groups and
   batches, shared multisig deferral, stake opt-in, dry runs, partial commit
   reporting and backup/restore after migration.

Run it with the same P/U and harness arguments as the other groups:

```bash
timeout 900 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite pqwallet --profile mldsa65 --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/pqwallet-65"
```

Select `mldsa44` and another fresh workdir for the second profile. `--suite all`
includes these four runs after the phase-0 group. The full operator interface,
error strings, GUI limitation and unit-test commands are in
[PQ wallet on isolated regtest](../../doc/pq-wallet.md).

## Readiness coverage

The `readiness` group runs, in order:

1. `pq_e2e_test.py`: DEFINED-to-ACTIVE deployment, pre-ACTIVE refusals, guided
   migration, multi-input and mixed-input wallet spends, an exact 400,000-PQ-WU
   block from the real staker, reorg and reactivation across the activation
   boundary, fresh U/P synchronization including side-branch history,
   `-reindex-chainstate`, and encrypted backup/restore on a fresh node.
2. `pq_spam_test.py`: thirty blocks of faster-than-cap PQ injection with the
   default 8 MiB lane and 400,000 WU cap, classical confirmation probes,
   class-specific eviction and rolling fees, relay backpressure, and RSS data.
   It uses a 16 MiB outer mempool to make the class limit the binding constraint.
3. `pq_staker_mix_test.py`: an unpatched staker directly offered valid and
   over-cap PQ spends, exact/one-over cap branches, patched empty and filled PoS
   templates, and convergence among two patched stakers and U.

Run the group with the common P/U and harness arguments:

```bash
timeout 3600 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite readiness --profile mldsa65 --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/readiness-65"
```

Select `mldsa44` and another fresh workdir for the second profile. The first two
suites are weight-mode only; the staker-mix suite also supports `--cap count`.
`PQ_SPAM_ROUNDS` can reduce the spam run for diagnosis, but acceptance requires
its default of 30 rounds. The full acceptance-item-to-test map is in
[ACCEPTANCE.md](ACCEPTANCE.md).

## Beta opt-in and identity coverage

PQ wallet functions are an explicit per-wallet opt-in. Existing suites that
create PQ keys call the shared `pq_softfork_test.enable_pq_wallet` helper when a
patched wallet node starts. The helper uses the exact `enablepqwallet`
confirmation and is idempotent across restarts and enabled backup restores. It
adds no assertions, so the pre-opt-in suite check counts remain unchanged. The
dedicated opt-in suites retain their own harness and prove that a fresh wallet
is still disabled by default.

`--suite beta` runs `pq_optin_wallet.py`, `pq_optin_send.py`,
`pq_optin_balances.py`, `pq_optin_gui.py` and `version_identity_test.py`, and is
included in `--suite all`. The first four cover disabled-by-default refusals,
explicit enabling with no fund movement, three-figure balances, PQ-only input
selection, pre-ACTIVE destination refusal and Swedish GUI text. The identity
check pins the beta CLI/RPC version, verifies positional CLI conversion of
`createwallet ... pq_enabled=true` and type-sensitive `null` conversion, and
exercises the real loopback P2P handshake.

The GUI suite always performs its static source and translation checks. Without
a GUI test binary it prints a clear `SKIP` line for the Qt behaviour checks. To
include those checks, build `src/qt/test/test_bitcoin-qt` with `--with-gui=qt5`
and `--enable-tests`, then set its absolute path before invoking `run.sh`:

```bash
export PQ_QT_TEST="$P_SOURCE/src/qt/test/test_bitcoin-qt"
timeout 900 "$P_SOURCE/test/pq/run.sh" \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite beta --profile mldsa65 --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/beta-65-gui"
```

The Qt test runs with `QT_QPA_PLATFORM=offscreen`; no window is opened. The
version/identity framework datadir and log are retained under
`WORKDIR/beta_version_identity` for inspection.

## Isolation

`run.sh` re-executes itself under `unshare -Urnpf --mount-proc` unless the
namespace already contains only `lo`, then raises loopback before starting any
node. The private PID namespace prevents a concurrent job's daemon from
triggering this run's cleanup guard. Every node
uses regtest, loopback-only bind/RPC settings, `-dnsseed=0`, `-discover=0`,
`-listenonion=0` and `-onlynet=ipv4`. Peers are added explicitly on `127.0.0.1`.
The suites check interfaces and `getpeerinfo` at start and end, stop nodes via
RPC, and the wrapper checks `pgrep` for zero daemons. Proxies are unset. Never
supply an installed system daemon or an existing wallet to this harness.
