# Released-binary private testnet-mode rig

`releasenet` is designed to grow an isolated chain from the **testnet genesis**
with two roles. The executed attempt is stopped at height 0 by the released
testnet-genesis defect described below; see [MATRIX.md](MATRIX.md) for the full
outcome matrix, independent controls and precise proof limits.

The two roles are:

- **R** is the unmodified released Windows v0.20.1 `scootercoind.exe`, run under
  headless user-space Wine. The ZIP, daemon EXE and CLI EXE hashes are checked
  before startup, in every receipt and after shutdown. A mismatch fails closed.
- **P** is a caller-supplied Linux build of `pq-wallet-dev`. Its daemon and CLI
  SHA-256 values, full source commit and whether the WP1 build option was enabled
  are recorded. A stock build uses `--p-wp1 off` and must report `pqmldsa` as
  `defined` throughout this pre-signalling scenario.

Only ML-DSA-65 is enabled by the stock testnet parameters. The `-pqprofile`
option is regtest-only and is never passed here. The testnet deployment is
unscheduled in a stock build (`{3, 0, 0}`); this rig deliberately stops before
signalling. It does not schedule or approve activation on any public network.

## Isolation and inputs

`run.sh` re-executes under `unshare -Urnpf --mount-proc`, raises loopback and
starts no node until the driver has proved that:

1. `lo` is the only interface and is up;
2. the routing table is empty;
3. a TCP connection to the documentation-only external address `192.0.2.1:9`
   fails; and
4. each node's `getpeerinfo` contains only the intended loopback endpoint(s).

The external-connect and interface/route checks run at start, end and after
cleanup. Both nodes use fresh synthetic wallets, `-testnet`, loopback bind/RPC,
`-connect` only to each other, and `-dnsseed=0 -discover=0 -upnp=0`. The PID
namespace makes the final `pgrep` daemon/Wine checks specific to this run. Nodes
are stopped over RPC and the run's own Wine server is then stopped. Never supply
an installed system daemon, an existing datadir or a real wallet.

The release wrapper and path translation are imported from
`test/pq/oldbinary/wine_release.py`; that rig and the regtest suites are not
modified. Copy a template Wine prefix into each new workdir. A prefix is never
shared live. Build P separately with the pinned liboqs/BDB inputs documented in
`doc/pq-regtest-build.md`.

## Run

Use new, private (mode 700) paths outside `/mnt` for the workdir and snapshots:

```bash
test/pq/releasenet/run.sh \
  --p-daemon "$PQ_WORK/bin/P/scootercoind" \
  --p-cli "$PQ_WORK/bin/P/scootercoin-cli" \
  --p-source-commit <full-40-hex-commit> --p-wp1 off \
  --release-root "$RELEASE/scootercoin-0.20.1/bin" \
  --release-zip "$RELEASE/scootercoin-0.20.1-win64.zip" \
  --wine-root "$WINE_ROOT" --wine-prefix-template "$WINE_PREFIX_TEMPLATE" \
  --workdir "$PQ_WORK/releasenet-run" \
  --snapshot-out "$PQ_WORK/releasenet-post-pos"
```

The default grow scenario performs these steps, writing a receipt for each:

1. Verify R's pinned release identity and P's source/binary identity.
2. Connect R and P only to each other and check genesis agreement.
3. R mines PoW through height 150, makes five confirmed 1,000-address synthetic
   fan-out transactions, and mines through height 250. P then mines the remainder
   through height 501, with the same fan-out after its coins are mature. Every
   batch must reach the other node with identical best hash and chainwork.
4. After `nLastPOWBlock = 501`, only R's wallet staking is enabled until R stakes
   a PoS block accepted by P. The process is then repeated with only P staking.
5. Compare height, best hash, chainwork, serialized UTXO hash, amount and UTXO
   counts. Stock P must still report `DEPLOYMENT_PQ_MLDSA` as `defined`.

The fan-out outputs are synthetic staking candidates. They reduce wall-clock
time by giving each real wallet more kernels per timestamp; they do not relax
any validation rule. Coinbase/coinstake maturity is 100 blocks. Stake timestamps
use 16-second granularity and must not precede the source block. Testnet MPoS
starts at `nFirstMPoSBlock = 611` (`501 + 10 + 100`), so the first PoS blocks do
not exercise MPoS recipient payout behavior. The rig records any additional
observed behavior in its receipts rather than assuming regtest behavior.

PoW uses the node's normal `generatetoaddress` path and Scrypt-1024/1/1. Timings,
difficulty and reported network hash rate are in `pow-timings.jsonl` and
`pow-total.json`. No `-assumevalid`, checkpoint, minimum-work, version-bits or
other consensus-affecting startup override is accepted or used. Moreover, the
configured `defaultAssumeValid`/checkpoint hash is not the actual serialized
genesis hash, as detailed below; it therefore does not designate any block on
this fresh chain and cannot skip non-genesis script checks.

## Time control

Testnet nodes do not support moving their clock with `setmocktime`. This driver
uses the first approved approach: it stops both nodes over RPC and restarts both
with the same, 16-second-aligned startup `-mocktime`. Only one wallet has
staking enabled in each PoS phase. If no kernel is found in the bounded staking
window, both nodes are stopped and the clock advances by 16 seconds. R's actual
EXE bytes are rehashed after the final PoS block; neither the release assets nor
node parameters are modified. No libfaketime library is needed.

## Snapshots and later activation work

A snapshot is copied only after clean RPC shutdown and contains independent R/P
datadirs plus `snapshot.json` identities and final chain state. Never point two
runs at one live datadir. To verify/resume a copy with another P build:

```bash
test/pq/releasenet/run.sh --mode verify \
  --snapshot-from "$PQ_WORK/releasenet-post-pos" \
  --snapshot-out "$PQ_WORK/releasenet-wp3-base" \
  --p-daemon "$WP3_BUILD/scootercoind" --p-cli "$WP3_BUILD/scootercoin-cli" \
  --p-source-commit <full-40-hex-WP3-commit> --p-wp1 on \
  --release-root "$RELEASE/scootercoin-0.20.1/bin" \
  --release-zip "$RELEASE/scootercoin-0.20.1-win64.zip" \
  --wine-root "$WINE_ROOT" --wine-prefix-template "$WINE_PREFIX_TEMPLATE" \
  --workdir "$PQ_WORK/releasenet-wp3-verify"
```

`verify` starts the copied nodes, connects them, compares their chain/UTXO state
and stops them cleanly. WP3/WP4 can import `ReleaseNet` from
`releasenet_common.py` for their own signalling and post-activation steps. The
constructor and `load_snapshot`, `start_all`, `restart_all`, `stake_one`,
`snapshot_state`, `stop_all` and `save_snapshot` methods are the reuse boundary.
A later activation driver must not use `grow` to imply that signalling occurred.

## Evidence and mutation self-tests

`WORKDIR/evidence/` contains sanitized `harness.log`, `receipts.jsonl`, isolation
and peer records, PoW/PoS timings, final state and cleanup evidence. Full exact
argv is retained separately in the private `WORKDIR/private-receipts.jsonl`;
receipts under `evidence/` replace local paths with `<WORK>`, `<RELEASE>`,
`<WINE>` and `<HOME>`. Node rejection excerpts are written only on failure and
are sanitized before logging. Evidence is not committed to the public repo.

Two checks have explicit fail-closed mutation exercises:

```bash
# Green release control.
test/pq/releasenet/run.sh --self-test verify-release \
  --release-root "$RELEASE/scootercoin-0.20.1/bin" --release-zip "$RELEASE_ZIP"

# Expected-red control after replacing scootercoind.exe in a private COPY with P.
test/pq/releasenet/run.sh --self-test release-hash \
  --release-root "$MUTATED_RELEASE_COPY" --release-zip "$RELEASE_ZIP"

# Expected-red control: add a dummy interface/default route inside the namespace.
test/pq/releasenet/run.sh --self-test isolation
```

The mutation self-tests return success only when the intended red failure is
observed; `MUTATION_ESCAPED` returns failure. No source mutation is committed.

## Current released-genesis stop

The first execution of this rig stopped before any chain growth. WP2b confirmed
the same rejection with a native release-source build and stock P as well as R,
so it is not a Wine-only or harness artifact. The verified released R writes
testnet genesis `dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad`
with nonce 398386 and `nBits = 0x1e0fffff`, then rejects its own block read at
height 0: `ReadBlockFromDisk: Errors in block header at FlatFilePos(nFile=0,
nPos=8)`, followed by `Failed to read block`. RPC never becomes ready, so
`getchaintips` is unavailable.

Independently hashing the exact 80-byte header written by R with
Scrypt-1024/1/1 gives digest
`cd2794777161a1b3e55a1114b93ab086b96198dce42732cca0d93bf0fa5d029f` (display
byte order), which exceeds the `0x1e0fffff` target. Separately, the source's
configured `defaultAssumeValid` and genesis checkpoint contain
`000002a62d284b34a40e18f27fc770bf26f7a61560ae6a072a2c95aabc60a129`, not the
actual hash above. The release source archive has the same nonce, bits and
configured hash as this branch. Consequently the released binary cannot
initialise a fresh testnet datadir; this is not a PQ
activation rejection and must not be bypassed with a changed genesis, binary or
consensus override. The driver reports `STOP / RELEASED BINARY REJECTS OR CHAIN
DIVERGES`, exits 3, performs cleanup and writes `rejections.jsonl`. No PoW/PoS
timing or post-501 snapshot exists until that independent genesis issue is
resolved. The run commands above describe the reusable interface, not a passing
current-chain result.

## What this rig does not prove

A successful future grow run would prove private-chain interoperability through
PoW height 501 and initial PoS with the specified R/P binaries. No such chain
was grown in the recorded attempt. This rig does **not** prove PQ signalling,
LOCKED_IN, ACTIVE, a PQ spend, invalid-block handling after activation, public
testnet compatibility, mainnet safety, or production readiness. The matrix
records which rows were stopped or never run and which results remain limited
to the separate regtest evidence.
