# Private main-parameter released-binary miner and measurement rig

This package grows a **fresh, isolated chain with released main-chain
parameters** and submits every block to the checksum-verified released Windows
v0.20.1 daemon (**R**) under headless user-space Wine. It is a feasibility and
measurement rig, not a public-network runner and not an activation approval.
The source audit is in [PARAMETER_AUDIT.md](PARAMETER_AUDIT.md).

The external miner uses deterministic 150-second block times, a synthetic
coinbase key held by R's fresh wallet, Scrypt-1024/1/1, and one to four worker
threads. Every nonce is independently verified in Python before submission.
`--difficulty-mode=retarget` preserves WP1's intended retarget schedule.
`--difficulty-mode=powlimit` instead sets every PoW header to `1f0fffff`, the
compact encoding of main `powLimit`. The latter is an explicit measurement
shortcut, not the intended schedule: release commit 82ff8754 has the contextual
retarget-equality checks commented out at `src/validation.cpp:3865-3866` and
`4012-4013`, while `CheckProofOfWork` still requires a valid target no greater
than `powLimit` (`src/pow.cpp:159-175`). The same checks are commented out in
pq-wallet-dev at `src/validation.cpp:4292-4293` and `4439-4440`; its PoW range
check is also `src/pow.cpp:159-175`. Every block row, receipt and snapshot names
the selected mode and this deviation.
The driver reuses `verify_release` and `isolation_snapshot` from
`test/pq/releasenet/releasenet_common.py`; it does not modify that rig or the
old-binary wrappers.

## Safety contract

`run.sh` enters a new user, network, mount and PID namespace, raises loopback,
and refuses to build or start a node unless:

- `lo` is the only interface and is up;
- the routing table is empty;
- a connection to the documentation-only external address `192.0.2.1:9` fails;
- every P2P/RPC bind is loopback-only on fixed ports 39010/39011 and
  39020/39021; and
- `getpeerinfo` is empty in peerless mode or contains only the intended R/R-src
  loopback endpoints during synchronization.

Isolation is checked at start, before and after every node start/restart, at the
end, and after cleanup. Nodes use `-dnsseed=0 -discover=0 -upnp=0
-listenonion=0 -onlynet=ipv4` and explicit `-connect=0` or the other private
node. Nodes run at nice level 10 with one script-validation thread. The miner
runs at nice level 10 and defaults to four cores. Bound every foreground tool
call with `timeout 540`. A long run may be detached inside its own persistent
private namespace with output appended to a log, then polled by bounded calls.
After a clean RPC stop, `--resume-workdir` explicitly reopens that same private
workdir and continues from R's datadir tip; alternatively copy a snapshot and
use `--resume-from`. Never share a live datadir.

Use fresh private paths outside `/mnt`. Never pass an installed system daemon,
an existing wallet, public chain data, or a public-network datadir. The release
ZIP, daemon EXE and CLI EXE hashes are checked before every R start and receipt,
and after shutdown. R-src is pinned to the release-source ELF SHA-256 in the
driver and is diagnostic only.

## Inputs

The command arguments are:

- `--release-root`: extracted `scootercoin-0.20.1/bin` directory;
- `--release-zip`: original `scootercoin-0.20.1-win64.zip`;
- `--wine-root`: user-space Wine root;
- `--wine-prefix-template`: initialized template prefix, copied for each run;
- `--r-src`: native release-commit daemon used for the fresh-sync control; and
- `--workdir`: a new or empty private run directory.

The pinned identities are release ZIP
`266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`, daemon
`7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`, CLI
`e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344`, and R-src
`3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935`.
All are release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`.

## Self-tests

```bash
timeout 540 test/pq/mainparams/run.sh --self-test unit
timeout 540 test/pq/mainparams/run.sh --self-test isolation
timeout 540 test/pq/mainparams/run.sh --self-test release \
  --release-root RELEASE_BIN --release-zip RELEASE_ZIP
```

`unit` reconstructs the released main genesis, its SHA256d identifier and
Scrypt proof, checks the first two exact retargets, and exercises synthetic-key
derivation. `scrypt` additionally compiles the C searcher and performs a green
search plus independent verification; supply the normal path arguments and a
fresh `--workdir`.

The `isolation` self-test adds a dummy interface/default route after its green
control and succeeds only if the isolation check goes red. `release-hash` is the
expected-red companion for a private, byte-mutated release copy. Neither test
modifies repository source or the verified release assets.

## Option experiment

Run each case in a separate fresh workdir:

```bash
timeout 540 test/pq/mainparams/run.sh --mode options --option-case default \
  --release-root RELEASE_BIN --release-zip RELEASE_ZIP --wine-root WINE_ROOT \
  --wine-prefix-template PREFIX_TEMPLATE --r-src R_SRC --workdir WORK_DEFAULT
timeout 540 test/pq/mainparams/run.sh --mode options --option-case checkpoints \
  [same input arguments] --workdir WORK_CHECKPOINTS
timeout 540 test/pq/mainparams/run.sh --mode options --option-case minimum \
  [same input arguments] --workdir WORK_MINIMUM
timeout 540 test/pq/mainparams/run.sh --mode options --option-case both \
  [same input arguments] --workdir WORK_BOTH
```

The cases respectively use no consensus-relevant override, only
`-checkpoints=0`, only `-minimumchainwork=0`, and both. All cases always use
`-assumevalid=0`. The default and minimum-only cases must accept block 1 and
record R's exact height-2 rejection. The checkpoint-only case must accept
blocks 1-3 but remain in IBD. The both case must accept the same blocks and,
with its recent deterministic tip, leave IBD. Thus acceptance and working-node
state are measured separately rather than assuming that minimum work changes
block validity.

## Mine and snapshot

```bash
timeout 540 test/pq/mainparams/run.sh --mode mine --difficulty-mode powlimit \
  --target-height 2500 --workers 4 \
  --release-root RELEASE_BIN --release-zip RELEASE_ZIP --wine-root WINE_ROOT \
  --wine-prefix-template PREFIX_TEMPLATE --r-src R_SRC --workdir WORK_MINE \
  --snapshot-out SNAPSHOT_2500
```

The final option set is `-assumevalid=0 -checkpoints=0 -minimumchainwork=0`.
Their reasons are:

- `-assumevalid=0`: every script is checked; the historical assume-valid hash
  must not designate this private history;
- `-checkpoints=0`: the private block at hard-coded checkpoint height 2 differs
  from the public historical hash; and
- `-minimumchainwork=0`: a short private chain cannot reach the public
  historical work threshold, and otherwise remains in IBD even with a recent
  tip.

No `-maxtipage`, version-bits, block-version, emergency-staking, or other
consensus override is used. Startup `-mocktime = 1477265354 + target * 150 +
16` keeps every block behind node time and makes the final tip recent. RPC
`setmocktime` is not used because it is regtest-only.

The optional `--seed` is exactly 32 bytes in hex. `--seed-file` reads the same
32-byte value from a private file without placing it in the command line. If
neither is supplied, the driver creates a random synthetic seed and stores it as
mode-600 `private-seed` in the private workdir. The seed and derived private key never enter evidence or committed
files. Reusing the seed reproduces the coinbase key, block assembly and block
times. For an ordinary measurement run, omitting it is safer than placing key
material in shell history. A resume requires the original seed and datadir;
`--resume-workdir` finds both in the existing private run directory.

For repeated option controls, `--proof-cache` may name a prior `blocks.jsonl`
from the same seed. A cached nonce is accepted only after independent Scrypt
verification and exact reproduction of the cached height, time, bits and block
hash. R still validates every submission. Reused rows contain zero fresh mining
hashes/time and cannot be used for a throughput projection.

The miner includes BIP34 height encoding from block 1 and uses the release
subsidy, including the special height-2 subsidy. Its C worker threads search
consecutive nonce chunks in lockstep; the first solution-bearing round selects
the lowest nonce in that round independent of thread scheduling. In `retarget`
mode the release calculation is applied at every 2016-block boundary. In
`powlimit` mode those boundaries deliberately do not change `1f0fffff`.

`evidence/blocks.jsonl` records each block's nonce, bits, hashes, total/per-core
hash rate, mining time, `submitblock` time and tip. R's `debug=bench`
`Connect block` interval is recorded separately as `r_validation_seconds`; it is
a subset of the `submitblock` RPC interval and is not added a second time in the
combined mining-plus-submission total. Milestone receipts add full
sanitized argv and a reason for every option, R/R-src binary identities, chain
height/hash/work, IBD and deployment state where exposed, memory and datadir
size. Exact local argv is retained separately as private receipts. The driver
prints only milestone summaries; full diagnostics stay in log files.

After clean RPC shutdown, the snapshot contains the R datadir, synthetic seed,
final height/hash/work, option set and binary/miner identities. Treat it as
private and copy-on-use. Never start two nodes on the same live datadir. The
summary prices both the untouched retarget schedule from genesis and a complete
powLimit chain. The cheapest result produces an exact `DECISION: CONTINUE ...`
or `DECISION: STOP / INFEASIBLE PROJECTION ...` line. A projection above seven
days returns exit 4; this is a campaign decision result, not a validation
failure.

## Resume and native fresh-sync control

A later PoW phase resumes a **copy** of the 2500-block snapshot without
re-mining earlier blocks. Copy `SNAPSHOT_2500` to a private staging path, then
run each bounded segment in a fresh workdir:

```bash
timeout 540 test/pq/mainparams/run.sh --mode mine --difficulty-mode powlimit \
  --resume-from SNAPSHOT_2500 --target-height 10000 --workers 4 \
  [same input arguments] --workdir WORK_10000 --snapshot-out SNAPSHOT_10000
```

Repeat with the previous snapshot as `--resume-from`, increasing the target and
using a new workdir/snapshot pair. For each target, startup mock time is exactly
`1477265354 + target * 150 + 16`; do not carry an earlier target's mock time into
a later segment. A clean stop followed by `--resume-workdir` can instead extend
the same private workdir, and its summary includes earlier `blocks.jsonl` rows.
When the persisted tip already equals the target, `--snapshot-out` permits a
snapshot-only clean start/stop without mining a duplicate block; otherwise an
already-complete target is refused.

## Long run (WP3)

`longrun.py` extends the measurement rig with a detached, resumable R/P run to
the last PoW height 385021. R is still the only authority for released-binary
claims. P must be built from a recorded source commit with
`--enable-pq-mainparams-schedule`; its ELF hash and the `pqmainsched` version and
user-agent markers are checked. P uses `-pqprivatemainparams` and connects only
to R. After every mined block the supervisor waits for P to accept the same tip.
It never stakes.

The first checkpoint is 5000. Later checkpoints are every 25000 blocks and the
final height 385021, so 100000 (BIP34) is included. A checkpoint waits for P,
compares height, best hash, chainwork, serialized UTXO hash, amount, transaction
count and UTXO count, writes a receipt, stops both nodes over RPC, re-verifies
both binary identities, and only then copies the R/P datadirs and synthetic seed
into a clean snapshot. By default, mining continues through each checkpoint interval without an
intermediate restart. Every start or resume uses
`mocktime = 1477265354 + persisted_tip_height * 150 + 16`, so R can serve a
fresh P and both nodes leave IBD before mining. Their successful IBD exit is
latched: release commit 82ff8754 implements the early return and store at
`src/validation.cpp:1349-1368`; pq-wallet-dev does so at
`src/validation.cpp:1500-1519`. The driver checks after every block that both
nodes remain out of IBD. Block times may therefore advance beyond the fixed
startup mock time only in this checkpoint-only PoW mode. The future-drift
rejections are PoS-only in both source trees (release
`src/validation.cpp:3891-3897` and `4190-4194`; pq-wallet-dev
`src/validation.cpp:4318-4324` and `4617-4621`). The ordinary mining modes keep
their stricter client-side startup-mocktime guard.

Receipts and status record the startup mock time and maximum observed block-time
lead over that node time. The optional `--segment-blocks=64` retains WP3a's
bounded clean-stop segments for diagnosis; the default `--segment-blocks=0`
restarts only at checkpoints and on resume or error. All checkpoint, isolation,
identity, agreement, rejection, snapshot and retention checks are unchanged.

Milestone snapshots 100000 and 385021 plus the latest two periodic snapshots are
retained. With the FIX-A marginal disk projection, two live datadirs approach
2.98 GiB at the final tip. Live data plus the retained snapshots and the 100000
milestone are expected to remain around 13 GiB; the private build and Wine prefix
are additional. Snapshots and `unclean-*` preservation directories are private,
copy-on-use chain data and are never committed.

Start the detached supervisor with a fresh copy of the FIX-A snapshot:

```bash
test/pq/mainparams/run.sh --mode longrun --action start \
  --workdir "$PQ_WORK/longrun" \
  --release-root "$RELEASE_BIN" --release-zip "$RELEASE_ZIP" \
  --wine-root "$WINE_ROOT" --wine-prefix-template "$WINE_PREFIX_TEMPLATE" \
  --p-daemon "$PQ_WORK/build-F/src/scootercoind" \
  --p-source-commit FULL_40_HEX_COMMIT --p-sha256 FULL_64_HEX_SHA256 \
  --snapshot-source "$FIX_A_SNAPSHOT_2500" \
  --evidence-copy "$PUBLIC_EVIDENCE_DIRECTORY" --workers 4
```

The controller starts one persistent `unshare -Urnpf --mount-proc` namespace and
returns after the initial R/P agreement. It refuses to start any node unless the
namespace has only loopback, no routes and no external connectivity. The same
isolation check runs around every node restart and after cleanup; peer checks
allow only the two fixed loopback endpoints 39010/39011. RPC uses 39020/39021.
The miner and both nodes run at nice 10, with at most four miner workers.

The machine-readable `status.json` contains height, best hash, measured hash
rate, ETA, namespace PIDs, checkpoint agreement, clean-shutdown state and the
last error. `evidence/receipts.jsonl` records every non-default option and its
reason, all R/P identities, chain state and the powLimit deviation. Sanitized
receipts, progress and status are copied to the requested evidence directory.

RPC transport recovery is deliberately bounded. Every RPC attempt uses a fresh
HTTP connection; after `RemoteDisconnected`, `ConnectionResetError`,
`ConnectionRefusedError`, `socket.timeout` or `BrokenPipeError`, the driver makes
at most five total attempts with 0.25, 0.5, 1 and 2 second backoff intervals.
Each scheduled retry is logged once with its attempt number, appended to
`evidence/rpc-retries.jsonl`, and included in the next receipt's `rpc_retries`
field. A JSON-RPC error response, a `submitblock` rejection, a chain/UTXO
disagreement, and checksum or isolation failures are never retried or swallowed.
Because a disconnected `submitblock` may already have been accepted, the driver
checks R's tip before resubmitting. It treats `duplicate` as success only when
R's best hash is exactly the submitted block hash; every other rejection keeps
the existing fail-closed path. Exhausted retries or an exited node still cause
the existing clean stop with `state=error`, allowing the documented resume.
Control commands need only the run directory:

```bash
test/pq/mainparams/run.sh --mode longrun --action status --workdir "$PQ_WORK/longrun"
test/pq/mainparams/run.sh --mode longrun --action stop   --workdir "$PQ_WORK/longrun"
test/pq/mainparams/run.sh --mode longrun --action resume --workdir "$PQ_WORK/longrun"
```

`start` and `resume` wait up to 180 seconds for a terminal startup status.
They return 0 for `running` or `completed`, 1 for a supervisor-reported `error`,
and 2 for a control failure, including a supervisor process that exits during
startup. If the process is still alive when the deadline expires, they instead
print `{"result": "still-starting", ...}` and return the distinct non-failure
code 5. This means that startup is slow, not that the supervisor failed; inspect
`status.json` with `--action status` and do not start a second supervisor.

An `flock`-held lock prevents two supervisors. Repeating `start` or `resume`
while running is a no-op. `stop` creates a request file and waits for clean RPC
shutdown. A clean `resume` reopens the datadirs and re-verifies R/P agreement at
the resume tip before mining. After an unclean interruption it preserves any
old nodes directory as `unclean-*`, restores the newest valid clean snapshot
(or the original 2500 snapshot before the first checkpoint), and then performs
the same resume agreement check. A terminal R rejection writes
`STOP / RELEASED BINARY REJECTS` to the log/status, preserves the datadirs and
refuses automatic resume. R/P disagreement similarly stops with
`STOP / R-P STATE DISAGREEMENT`.

WSL can stop a distro when its last client session exits. Keep the distro alive
without a service, scheduled task, administrator rights or a visible window by
starting a hidden Windows process and recording its PID in the private evidence:

```powershell
$p = Start-Process -FilePath wsl.exe -WindowStyle Hidden -PassThru `
  -ArgumentList @('-d','Ubuntu-20.04','--exec','sleep','infinity')
$p.Id
# Stop only after the long-run supervisor itself has stopped:
Stop-Process -Id $p.Id
```

Measure survival by ending every other WSL client session, waiting at least
three minutes, and checking from a new session that the height advanced. Do not
stop this keep-alive while the detached run is active.

Run the supervisor unit tests with:

```bash
test/pq/mainparams/run.sh --self-test longrun-unit
```

They cover checkpoint and legacy-segment selection, the checkpoint-only future
PoW guard, green agreement, best-hash and UTXO-hash negative comparisons, lock
exclusion and snapshot retention. Resume tests verify that unclean recovery hands
the supervisor the restored snapshot height and derived startup mock time without
the stale pre-crash hash, while clean reuse preserves the previous status. Fake
supervisor processes cover a live startup reaching its deadline (exit 5), an
early process death naming its exit code, and an immediate `running` status
(exit 0). Fake loopback RPC servers cover successful
transport retry, bounded exhaustion, an exited process, non-retried JSON-RPC
errors and block rejections, tip-checked disconnected/duplicate submissions, and
receipt propagation. The suite itself enters a fresh loopback-only namespace.
The WP3b release run additionally performs a mutation in a private copy of
`longrun.py`: restoring an intermediate 64-block stop as the default must make
the segment-selection test red; restoring the copy must make it green again.
WP3d's mutation instead adds `RPCError` to the private copy's transport-error
filter, which must make the non-retried JSON-RPC test red. Restoring the copy
must make it green again. No mutation is committed.

The quick native sanity check starts a fresh R-src with `-assumevalid=0` and
connects it only to the snapshot's R:

```bash
timeout 540 test/pq/mainparams/run.sh --mode sync --difficulty-mode powlimit \
  --snapshot-from SNAPSHOT_2500 [same input arguments] --workdir WORK_SYNC
```

It requires identical height, best hash, chainwork, serialized UTXO hash,
amount and UTXO counts. `sync-summary.json` records native fresh-sync wall time
and seconds per block. R remains the authority for released-binary claims;
R-src is only a comparison/control.

## PoS and activation (WP3c/WP4)

`activation.py` drives the completed PoW snapshot through R/P staking, PQ
signalling, LOCKED_IN and ACTIVE. `pos.py` contains the reusable R/P/Q rig and
`POS_ACTIVATION.md` records the source analysis, exact heights, time-control
measurements and proof limits. R is still the checksum-verified released binary;
P and Q use the same caller-pinned WP2 build. The ring R->P->Q->R gives every
node exactly two intended loopback connections and needs no emergency-staking
override.

Build the private user-space clock and run the unit suite before any node run:

```bash
install -d -m 700 "$PQ_WORK/bin"
timeout 540 unshare -Urn gcc -O2 -shared -fPIC -Wall -Wextra -Werror \
  test/pq/mainparams/fakeclock.c -o "$PQ_WORK/bin/libfakeclock.so" -ldl
timeout 540 unshare -Urn python3 -B test/pq/mainparams/test_activation.py
```

The driver accepts only ports 39200-39299. Use a fresh workdir for every initial
start and never point it at the live PoW run. The common arguments below are
abbreviated as shell variables only to keep the commands readable; every value
must be a private absolute path outside `/mnt`, except the evidence copy:

```bash
RIG=/path/to/read-only/rig
RELEASE_BIN="$RIG/release/win64/scootercoin-0.20.1/bin"
RELEASE_ZIP="$RIG/release/scootercoin-0.20.1-win64.zip"
WINE_ROOT="$RIG/wine/root"
WINE_TEMPLATE="$RIG/wine/prefix-template"
P_BUILD=/path/to/read-only/flagged/build/src
P_COMMIT=FULL_40_HEX_SOURCE_COMMIT
P_SHA256=FULL_64_HEX_DAEMON_SHA256
EVIDENCE=/path/to/preserved/evidence
```

Run WP3c from the clean last-PoW R/P snapshot. It creates 64 synthetic P funding
outputs, requires their confirmation in the first R PoS block, waits 100 blocks,
proves the first P PoS block, and crosses the first MPoS candidate at 385132 with
R while P/Q validate:

```bash
timeout 540 python3 -B test/pq/mainparams/activation.py \
  --mode wp3c --action start --workdir "$PQ_WORK/wp3c" \
  --release-root "$RELEASE_BIN" --release-zip "$RELEASE_ZIP" \
  --wine-root "$WINE_ROOT" --wine-prefix-template "$WINE_TEMPLATE" \
  --p-daemon "$P_BUILD/scootercoind" --p-cli "$P_BUILD/scootercoin-cli" \
  --p-source-commit "$P_COMMIT" --p-sha256 "$P_SHA256" \
  --snapshot-source "$LONG_RUN/snapshot-385021" \
  --evidence-copy "$EVIDENCE/wp3c" \
  --time-control fake --fake-library "$PQ_WORK/bin/libfakeclock.so" \
  --fake-scale 2 --port-base 39200
```

`start` creates a persistent private namespace and returns after initial
agreement. The detached log is `WORKDIR/detached.log`; sanitized receipts are
below `WORKDIR/runtime/evidence` and the evidence copy. Control and clean resume
use only the mode and workdir:

```bash
python3 -B test/pq/mainparams/activation.py --mode wp3c --action status --workdir "$PQ_WORK/wp3c"
python3 -B test/pq/mainparams/activation.py --mode wp3c --action stop --workdir "$PQ_WORK/wp3c"
python3 -B test/pq/mainparams/activation.py --mode wp3c --action resume --workdir "$PQ_WORK/wp3c"
```

After WP3c completes, run WP4 from its snapshot. P stakes alone through the full
576-block period. The driver audits all current-period PoW versions, requires at
least 432 signals, checks the exact state-since heights and produces the first
ACTIVE block at 386496. R validates every block; full R/P/Q chainwork and UTXO
agreement receipts are written at LOCKED_IN and ACTIVE:

```bash
timeout 540 python3 -B test/pq/mainparams/activation.py \
  --mode wp4 --action start --workdir "$PQ_WORK/wp4" \
  --release-root "$RELEASE_BIN" --release-zip "$RELEASE_ZIP" \
  --wine-root "$WINE_ROOT" --wine-prefix-template "$WINE_TEMPLATE" \
  --p-daemon "$P_BUILD/scootercoind" --p-cli "$P_BUILD/scootercoin-cli" \
  --p-source-commit "$P_COMMIT" --p-sha256 "$P_SHA256" \
  --snapshot-source "$PQ_WORK/wp3c/snapshot-385132-wp3c" \
  --evidence-copy "$EVIDENCE/wp4" \
  --time-control fake --fake-library "$PQ_WORK/bin/libfakeclock.so" \
  --fake-scale 2 --port-base 39200
```

Use `--action status`, `stop` and `resume` in the same way. A stop creates a
clean snapshot. Resume intentionally requires a clean stopped/error state; after
an unclean interruption start a fresh workdir from the newest clean snapshot.
Use `--time-control mock` only for diagnosis: it restarts all nodes on aligned
16-second steps and was measured at about 20.26 seconds per restart. No RPC
`setmocktime` is used on main parameters.

### P-only regtest rehearsal

The release binary cannot join this rehearsal because its regtest PoW cutoff is
`0x7fffffff`. The following first command uses P in all roles, builds 110 PoW
blocks with mature synthetic kernels and records the first R-role and P PoS
blocks at 111/112. It deliberately stops at 112 and saves a clean snapshot:

```bash
timeout 540 python3 -B test/pq/mainparams/activation.py \
  --mode rehearsal --action start --workdir "$PQ_WORK/rehearsal-mock" \
  --p-daemon "$P_BUILD/scootercoind" --p-cli "$P_BUILD/scootercoin-cli" \
  --p-source-commit "$P_COMMIT" --p-sha256 "$P_SHA256" \
  --evidence-copy "$EVIDENCE/rehearsal-mock" \
  --time-control mock --port-base 39200 --rehearsal-stop-after 112
```

Resume a fresh copy of that snapshot under the accelerated clock. This runs the
same WP4 state checks through regtest LOCKED_IN since 116 and ACTIVE since 120,
including the first ACTIVE block at 120:

```bash
timeout 540 python3 -B test/pq/mainparams/activation.py \
  --mode rehearsal-wp4 --action start --workdir "$PQ_WORK/rehearsal-fake" \
  --p-daemon "$P_BUILD/scootercoind" --p-cli "$P_BUILD/scootercoin-cli" \
  --p-source-commit "$P_COMMIT" --p-sha256 "$P_SHA256" \
  --snapshot-source "$PQ_WORK/rehearsal-mock/snapshot-112-rehearsal" \
  --evidence-copy "$EVIDENCE/rehearsal-fake" \
  --time-control fake --fake-library "$PQ_WORK/bin/libfakeclock.so" \
  --fake-scale 2 --port-base 39200
```

Regtest differs from main in its PoW cutoff, four-block PQ window, 30-second
wallet polling and MPoS height 5000 (not reached). The rehearsal proves driver
and P behavior only, never released-R PoS or activation behavior.

### Time-control probe

To reproduce the R/Wine clock proof from a clean PoW snapshot, use
`--mode time-probe --action run` with the normal release/P arguments, the chosen
`--time-control fake`, library and scale, plus `--snapshot-source` and
`--evidence-copy`. The probe compares R/P/Q `getblocktemplate.curtime`, uptime
and debug timestamps, and checks release identities and isolation before and
after every start and after cleanup. With `--time-control mock`, `--probe-cycles
2` instead measures two complete R/P/Q stop/start cycles. Use a fresh workdir for
each probe.

## Post-activation rows (WP5)

`postactivation.py` is the one-shot WP5 driver for a clean snapshot whose tip is
already ACTIVE. Main mode uses the pinned released R plus flagged P/Q;
`rehearsal` uses P in every role and is not released-binary evidence. Only ports
39300-39399, fake time, synthetic keys and fresh private workdirs are accepted.
The driver checks namespace isolation around every start and after cleanup,
checks release identities at every R start/stop, and writes full chain/UTXO and
identity/argv receipts after every row. Any main-mode R rejection or R/P
divergence stops with `STOP / RELEASED BINARY REJECTS`.

### Source analysis for main parameters

References to current P are at this package's source commit; R references are to
release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`.

- Main enables exactly **ML-DSA-65** (`pqEnabledProfiles` mask 4), in both the
  default and WP2 schedule builds (`src/chainparams.cpp:94-104`; pinned by
  `src/test/pq_mainparams_schedule_tests.cpp:123-125`). `-pqprofile` is parsed as
  regtest-only and any other chain rejects it (`src/chainparams.cpp:463-476`).
  Thus main WP5 has no ML-DSA-44 row. The P-only rehearsal runs both profiles.
- P's PQ wallet key/payment RPCs themselves require regtest
  (`src/wallet/rpcwallet.cpp:1043-1063` and `1133-1138`). WP5 therefore does not
  call `getnewpqaddress` or PQ-input wallet sends on main. It constructs native
  and P2SH-wrapped outputs and their three-item ML-DSA witnesses with the same
  imported synthetic signer used by the regtest matrix.
- R classifies non-zero witness versions as `TX_WITNESS_UNKNOWN`
  (`src/script/standard.cpp:91-120` at the release commit), accepts them in
  `IsStandard` (`src/policy/policy.cpp:53-73`) and applies the P2WSH-only witness
  size/item limits only to v0 (`src/policy/policy.cpp:186-242`). Its witness
  interpreter returns true for higher versions when the PQ rule is absent
  (`src/script/interpreter.cpp:1504-1540`). Consequently native v1/32 and
  revealed wrapped spends are standard, relayable and mineable by R, but remain
  anyone-can-spend to R. R can send to native PQ, P2SH-wrapped PQ and classical
  addresses; it cannot create a valid PQ signature. Wallet interoperability row
  2 therefore uses classical receive addresses on R.
- Main uses the fixed weight cap, 400000 WU (`src/consensus/params.h:19` and
  `src/chainparams.cpp:70-104`). The `-pqcap*` overrides are regtest-only
  (`src/chainparams.cpp:498-536`). P checks native/revealed-wrapped input weight
  and rejects strictly over-cap blocks as `bad-pqcap-weight`
  (`src/validation.cpp:2235-2305`). WP5 funds enough equal-shape standard spends
  to cross that exact default; no cap option is passed on main.
- The invalid-signature and native coinstake-output cases retain the regtest
  matrix construction. The stake-input case adds a **validly signed** extra PQ
  input so `bad-pqmldsa-coinstake-input`, rather than a later script error, is
  the only expected failure (`src/validation.cpp:2526-2555`). Coinstake output
  and cap rejections are at `src/validation.cpp:2258-2260` and `2288-2291`.
- Hand-built PoS blocks use next-block `bits` from P's `getblocktemplate`, not a
  new fixed-target shortcut. Their kernels are at least 100 blocks old, use the
  parent modifier/source-block time and 16-second timestamps above parent time
  and median time, and are ECDSA-signed with the kernel key (release
  `src/pos.cpp:57-127`; current `src/validation.cpp:3999-4040` and `4092-4103`).
  Main MPoS is active at WP5 heights: the builder preserves total fees/subsidy,
  pays the current staker the remainder and adds the nine historical P2PKH
  recipients from parent heights minus 100 through 108 (current
  `src/pos.cpp:428-459`; `src/validation.cpp:2463-2490`; release equivalents
  `src/pos.cpp:428-459` and `src/validation.cpp:2063-2100`). Regtest does not
  reach MPoS height 5000.
- P rejects each invalid block first. On main, R must temporarily accept the
  legacy-valid block, after which two valid P repair blocks must reorg R to the
  upgraded chain. P retains `invalid`; R retains `valid-fork`. The P-only
  rehearsal proves rejection and repair propagation, not old-R acceptance.

### Run

Start from a copy of the clean ACTIVE snapshot. Main requires all release/Wine
arguments from WP3c/WP4; rehearsal omits them. `OQS_HARNESS` is the pinned
`oqs-harness.so`, and `FAKE_CLOCK` is built from the unchanged `fakeclock.c`.
The workdir must be new, private and outside `/mnt`.

```bash
timeout 540 unshare -Urnpf --mount-proc python3 -B \
  test/pq/mainparams/postactivation.py --mode main --rows all \
  --workdir NEW_PRIVATE_WORK --snapshot-source COPY_OF_ACTIVE_SNAPSHOT \
  --release-root RELEASE_BIN --release-zip RELEASE_ZIP \
  --wine-root WINE_ROOT --wine-prefix-template WINE_TEMPLATE \
  --p-daemon P_BUILD/scootercoind --p-cli P_BUILD/scootercoin-cli \
  --p-source-commit FULL_40_HEX_COMMIT --p-sha256 FULL_64_HEX_SHA256 \
  --oqs-harness OQS_HARNESS --fake-library FAKE_CLOCK --fake-scale 2 \
  --port-base 39300 --profile mldsa65 --evidence-copy EVIDENCE_DIR
```

The detached wrapper must raise loopback with `ip link set lo up` inside its new
namespace. The driver creates a new workdir before taking its supervisor lock.
After restoring the snapshot it requires all three nodes to agree on their actual
best tip, records any metadata difference and re-anchors the shared clock to that
best header's time before continuing. Main P/Q do not receive the regtest-only
`-pqprofile` option, and released R is not required to expose a `pqmldsa` RPC
deployment. A main restart waits for the private Wine server to terminate after
RPC shutdown; a bind error is a rig defect and is not hidden by start retries.
Before every start, all TCP socket states (not only listeners) must have released
the allocated fixed ports, including any transient TIME_WAIT entries.

Released R can reject an unknown-witness PQ spend at mempool policy with
`non-mandatory-script-verify-flag (Witness version reserved for soft-fork
upgrades)`. The valid-PQ row records that policy observation, submits the spend
to P instead, and still requires R to accept and follow its confirmed block with
full chain/UTXO agreement. The policy result is not treated as a consensus
rejection.

Use `--mode rehearsal --profile mldsa44 --expand-rehearsal` for the second P-only
run (and the same option for ML-DSA-65). A profile change of the ML-DSA-65 ACTIVE
rehearsal snapshot is made with the documented `-reindex` on every copied P
datadir before any PQ history is added. The expansion starts from that copy,
invalidates its local branch after height 1, creates 109 PoW P2PK coinbases with
independent in-memory synthetic keys, and rebuilds the unchanged regtest
activation schedule through height 120. This avoids the original activation
fixture's two remaining same-key kernels and `avoidpartialspends` grouping; it
changes no consensus rule. The rehearsal uses `-checkpoints=0` for its rebuilt
private history, while synchronized-checkpoint behavior remains enabled.
`--rows` accepts a comma-separated subset or the `invalid` group. Row order is valid PQ
spends, classical wallets, R staking, restart/reindex/fresh sync, then the four
invalid/reorg cases. The lifecycle row restores the original R/P/Q ring before
the invalid rows. The fresh role starts at genesis and has P as its only
outbound peer; full best-hash, chainwork, serialized-UTXO, amount and count
agreement is mandatory.

### Wall-time plan and rehearsal limits

FIX-A measured R `ConnectBlock` at 0.001841200 seconds/block and the wider R
`submitblock` interval at 0.008966970311 seconds/block. The latter is the fresh-R
planning rate: 386500 blocks project to 3465.7 seconds (**57.8 minutes**), with
711.6 seconds as a validation-only lower bound. WP3a's native R-src control
synced 2500 blocks in 13.379229 seconds including startup; it is deliberately
not substituted for a Wine rate. Reindex plus fresh sync therefore has a
**roughly two-hour planning allowance**, plus startup and any additional PQ
signature work. Rows 1-2 use signed synthetic PoS confirmation blocks; the
fixture and row 3 use the real wallet staker. Main's five-second poll and
measured role-switch restarts put them in the minutes range. Each main invalid
row builds two repair blocks (one is sufficient for P-only rejection/repair
propagation); the over-cap row additionally signs about 71 ML-DSA-65 spends.
These are planning estimates, not activated-chain results.

The rehearsal covers both profiles, native and wrapped valid spends, classical
payments between P-built roles, P-built R-role staking, restart/reindex/fresh P
sync and all four P rejection/repair constructions. It cannot prove released-R
relay/validation, R wallet behavior, R staking, R reindex or fresh R sync, R's
temporary acceptance/reorg, main MPoS at height 386496, or real long-chain
performance. Those remain real-chain WP5 rows. The rehearsal reindexes its fresh
P-built datadir after fresh sync, rather than reindexing the deliberately
invalidated old fixture branch.

The completed ML-DSA-65 expanded rehearsal passed all eight rows. Row seconds
were: valid PQ 0.950; two-way P/Q wallet payments 19.490; P staking (explicit
R-role substitution) 19.174; restart/fresh-sync/reindex 32.213; invalid signature
9.805; coinstake output 9.951; signed extra stake input 9.638; over-cap 9.442.
Final height was 129 and best hash
`56e820a13c981a47d9626c18b8cf61b3f33723e3e78270e80a35ace720df844f`, with full
R/P/Q chain and UTXO agreement and clean RPC shutdown. These times exclude the
shared fixture expansion and are not main-chain performance measurements.

The ML-DSA-44 expanded rehearsal also passed all eight rows and exited 0. Its
row seconds were 0.822, 10.173, 19.346, 31.744, 10.924, 10.096, 10.126 and
9.747 in the same order. Final height was 129 with best hash
`104fbcc43bf32c91d484a552f41ceb2fbc5ab74a44bca22601e37c308e31f4e6`.
Its 110-output native fixture covers the roughly 98 smaller-signature spends
needed above 400000 WU; the 65 fixture retains 90 outputs. Both runs used the
same P daemon identity and fake-clock factor 2, and neither is an R result.

Run the pure unit tests without starting a node:

```bash
timeout 540 unshare -Urn python3 -B test/pq/mainparams/test_postactivation.py
```

## Measured results

The FIX-A 2500-block powLimit measurement and both full-chain projections,
followed by the retained WP1 retarget measurement, are recorded in
[MEASUREMENTS.md](MEASUREMENTS.md). The final wave/state receipt matrix is in
[MATRIX.md](MATRIX.md), and the final canonical WP5 rows are in
[WP5_RESULTS.md](WP5_RESULTS.md). Evidence and chain data are intentionally
not committed to this public repository.
