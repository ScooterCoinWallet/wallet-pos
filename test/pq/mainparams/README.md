# Private main-parameter released-binary miner and measurement rig

This package grows a **fresh, isolated chain with released main-chain
parameters** and submits every block to the checksum-verified released Windows
v0.20.1 daemon (**R**) under headless user-space Wine. It is a feasibility and
measurement rig, not a public-network runner and not an activation approval.
The source audit is in [PARAMETER_AUDIT.md](PARAMETER_AUDIT.md).

The external miner uses deterministic 150-second block times, a synthetic
coinbase key held by R's fresh wallet, Scrypt-1024/1/1, and one to four worker
threads. Every nonce is independently verified in Python before submission.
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
runs at nice level 10 and defaults to four cores. Every normal command should
be bounded externally with `timeout 540`; a longer mining run can be continued
from its snapshot rather than sharing a live datadir.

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
timeout 540 test/pq/mainparams/run.sh --mode mine --target-height 2500 --workers 4 \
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
material in shell history.

For repeated option controls, `--proof-cache` may name a prior `blocks.jsonl`
from the same seed. A cached nonce is accepted only after independent Scrypt
verification and exact reproduction of the cached height, time, bits and block
hash. R still validates every submission. Reused rows contain zero fresh mining
hashes/time and cannot be used for a throughput projection.

The miner includes BIP34 height encoding from block 1 and uses the release
subsidy, including the special height-2 subsidy. Its C worker threads search
consecutive nonce chunks in lockstep; the first solution-bearing round selects
the lowest nonce in that round independent of thread scheduling. The release
retarget calculation is applied at every 2016-block boundary.

`evidence/blocks.jsonl` records each block's nonce, bits, hashes, total/per-core
hash rate, mining time, `submitblock` time and tip. Milestone receipts add full
sanitized argv and a reason for every option, R/R-src binary identities, chain
height/hash/work, IBD and deployment state where exposed, memory and datadir
size. Exact local argv is retained separately as private receipts. The driver
prints only milestone summaries; full diagnostics stay in log files.

After clean RPC shutdown, the snapshot contains the R datadir, synthetic seed,
final height/hash/work, option set and binary/miner identities. Treat it as
private and copy-on-use. Never start two nodes on the same live datadir. A fresh
mining run whose projection exceeds seven days writes `STOP / INFEASIBLE
PROJECTION`, preserves its summary and requested snapshot, and returns exit 4;
this is a campaign decision result, not a node-validation failure.

## Resume and native fresh-sync control

A later PoW phase can resume a snapshot copy without re-mining earlier blocks:

```bash
timeout 540 test/pq/mainparams/run.sh --mode mine --resume-from SNAPSHOT_2500 \
  --target-height 385021 --workers 4 [same input arguments] \
  --workdir WORK_RESUMED --snapshot-out SNAPSHOT_385021
```

The quick native sanity check starts a fresh R-src with `-assumevalid=0` and
connects it only to the snapshot's R:

```bash
timeout 540 test/pq/mainparams/run.sh --mode sync --snapshot-from SNAPSHOT_2500 \
  [same input arguments] --workdir WORK_SYNC
```

It requires identical height, best hash, chainwork, serialized UTXO hash,
amount and UTXO counts. `sync-summary.json` records native fresh-sync wall time
and seconds per block. R remains the authority for released-binary claims;
R-src is only a comparison/control.

## Measured WP1 result

The executed measurements and projection are recorded in
[MEASUREMENTS.md](MEASUREMENTS.md). Evidence and chain data are intentionally
not committed to this public repository.
