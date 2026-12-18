# Released main-chain parameter audit

This audit is pinned to release commit
`82ff8754c25d549ad866a3bcbe9116f93919ea76`. It describes source behavior, not
public-network activation approval. All runtime use of these parameters by this
rig is on a fresh private chain in a loopback-only namespace.

## Main parameters

| Field | Release value | Source |
|---|---|---|
| `BIP34Height` | 100000 | `src/chainparams.cpp:61` |
| `BIP34Hash` | `50b182ccfd32f5797bfb4189dd478deddad7c5c2a90e85905749253bdd489212` | `src/chainparams.cpp:62` |
| `BIP65Height`, `BIP66Height` | 100000 | `src/chainparams.cpp:63-64` |
| `CSVHeight`, `SegwitHeight` | 1 | `src/chainparams.cpp:65-66` |
| `powLimit` | `000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | `src/chainparams.cpp:68` |
| `posLimit` | `000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | `src/chainparams.cpp:69` |
| `nPowTargetTimespan` | 302400 seconds | `src/chainparams.cpp:70` |
| `nPowTargetSpacing` | 150 seconds | `src/chainparams.cpp:71` |
| `fPowAllowMinDifficultyBlocks` | `false` | `src/chainparams.cpp:72` |
| `fPowNoRetargeting` | `false` | `src/chainparams.cpp:73` |
| `nRuleChangeActivationThreshold` | 432 | `src/chainparams.cpp:75` |
| `nMinerConfirmationWindow` | 576 | `src/chainparams.cpp:76` |
| `nLastPOWBlock` | 385021 | `src/chainparams.cpp:78` |
| `nMinimumChainWork` | `0000000000000000000000000000000000000000000000000696b212c0ae1f46` | `src/chainparams.cpp:95` |
| `defaultAssumeValid` | `50b182ccfd32f5797bfb4189dd478deddad7c5c2a90e85905749253bdd489212` | `src/chainparams.cpp:97` |
| genesis | time 1477265354, nonce 595800, bits `1e0ffff0`, hash `d9bf94a4fa2d53855b3eb082446cda22c6f69f85895491b95dff7140ad3e621f` | `src/chainparams.cpp:114-117` |

The hard-coded checkpoint map begins at height 2 and continues through heights
10000, 16150, 22000, 44000, 80000, 100000, 150000, 200000, 250000, 300000,
320000, 330000, 340000, 360000, 380000 and 385000
(`src/chainparams.cpp:149-169`). The exact hashes are source inputs to the rig;
the private chain deliberately differs from them.

## Header hash and proof of work

`CBlockHeaderPoW::GetHash()` is the normal double-SHA256 block identifier
(`src/primitives/block.cpp:20-24`). `CBlockHeaderPoW::GetPoWHash()` applies
`scrypt_1024_1_1_256` to the in-memory 80-byte header beginning at `nVersion`
(`src/primitives/block.cpp:31-35`). `CheckHeaderPoW` passes that digest and
`nBits` to `CheckProofOfWork` (`src/validation.cpp:1123-1127`), which checks the
compact target's sign, overflow, range and digest (`src/pow.cpp:159-175`). The
miner independently checks every returned nonce with Python's
`hashlib.scrypt(N=1024, r=1, p=1)` before calling `submitblock`.

The RPC decoder is intentionally matched: released `DecodeHexBlk` deserializes
`CBlockPoW`, then copies the 80-byte header fields and transactions into a
`CBlock` (`src/core_read.cpp:169-193`). Thus PoW `submitblock` data has no PoS
prevout or block-signature fields between the header and transaction count.

## Retarget schedule

`DifficultyAdjustmentInterval()` is `302400 / 150 = 2016`
(`src/consensus/params.h:87-90`). For a PoW candidate at a non-multiple of 2016,
main parameters return the previous block's bits
(`src/pow.cpp:52-75`). At a multiple, the code walks back 2015 blocks for the
first interval and 2016 blocks thereafter (`src/pow.cpp:77-87`).

`CalculateNextWorkRequired`:

1. preserves bits only when the relevant no-retarget flag is set;
2. replaces a negative actual spacing with 150 seconds and clamps actual
   spacing to at most `20 * 150 = 3000` seconds;
3. calls the integer `mul_exp` adjustment with
   `2 * (actual - 150) / 16` and `(2016 + 1) * 150 / 16`; and
4. clamps the result to `powLimit` (`src/pow.cpp:127-157`; `mul_exp` is at
   `src/pow.cpp:14-32`).

Consequently the deterministic 150-second schedule does **not** stay exactly at
`1e0fffff`. Its first two retargets are `1e104dc8` and `1e109d1a`. The initial
`1e0ffff0` target requires about 1,048,592 expected hashes per block. The
configured `powLimit` itself compacts to `1f0fffff` (about 4,096 hashes).

The release has the contextual `nBits == GetNextWorkRequired(...)` checks
commented out at `src/validation.cpp:3865-3866` and `4012-4013`.
`AcceptBlockHeader` calls this contextual check and then `CheckBlockHeader`
(`src/validation.cpp:3679-3702` and `4065-4183`); neither adds a retarget
comparison. `UpdateHashProof` separately permits PoW through `nLastPOWBlock`,
computes its proof hash and does not compare against the retarget schedule
(`src/validation.cpp:3998-4054`). `CheckProofOfWork` accepts any nonzero,
nonnegative, non-overflowing target at most `powLimit` whose Scrypt digest meets
that target (`src/pow.cpp:159-175`). Chainwork merely accumulates the work
represented by each header's bits; it selects the most-work chain rather than
requiring a particular retarget value. IBD's minimum-work threshold is a
separate node-state gate, measured by the option experiment rather than a block
validity rule. The unconditional synchronized-checkpoint call selects an
ancestor of the active private tip and permits extension above it.

pq-wallet-dev has the same commented comparisons at
`src/validation.cpp:4292-4293` and `4439-4440`, and the same PoW range check at
`src/pow.cpp:159-175`. Its WP2 schedule option changes only PQ deployment times,
not these PoW rules.

The driver now exposes both modes. `retarget` retains WP1's intended schedule
and exact-boundary self-tests. `powlimit` deliberately emits `1f0fffff` for
every PoW block, deviating from `GetNextWorkRequired`; every receipt and block
row records that deviation. This runtime acceptance is not represented as proof
that either binary enforces retarget equality. The retarget projection still
sums `2^256 / target(nBits)` from genesis, while the powLimit projection uses
4,096 expected hashes per block.

## Time rules and IBD

The generic `MAX_FUTURE_BLOCK_TIME` constant is 7200 seconds
(`src/chain.h:18-30`). The active coin-specific block checks use
`FutureDrift(nTime) = nTime + 15` (`src/validation.h:198`) for PoS at
`src/validation.cpp:3704-3705`, `3891-3897` and `4319-4325`. Those paths do not
apply an equivalent future-time rejection to PoW. This rig uses the stricter
test-setup invariant that every deterministic PoW timestamp is behind the
node's startup mock time, so it is also comfortably inside both windows.

Median time past is the median of up to eleven block times ending at the given
index (`src/chain.h:316-329`). PoS must be strictly newer than the previous
median (`src/validation.cpp:3891-3893`). From `CSVHeight = 1`, transaction
finality uses the previous block's median time past
(`src/validation.cpp:3920-3945`). The miner's 150-second monotone schedule is
strictly above the previous median.

`IsInitialBlockDownload` remains true while importing/reindexing, without a
tip, below `nMinimumChainWork`, or with a tip older than `GetTime() -
nMaxTipAge`; successful exit is latched (`src/validation.cpp:1349-1368`). On main
parameters the default `nMaxTipAge` is
`min(0.8 * 150 * 100, 24 * 60 * 60) = 12000` seconds, with `-maxtipage`
available as an override (`src/init.cpp:1175-1179`). `-minimumchainwork` is
registered at `src/init.cpp:407` and applied at `src/init.cpp:1062-1074`.

The driver sets startup `-mocktime` to the deterministic final tip time plus 16
seconds. It does not use RPC `setmocktime`, which is regtest-only
(`src/rpc/misc.cpp:342-361`). This lets the final private tip satisfy the age
condition without a `-maxtipage` override.

## Hardened and synchronized checkpoints

`-checkpoints=0` clears `fCheckpointsEnabled` (`src/init.cpp:1054`). That skips
the hardened/fork checks in `ContextualCheckBlockHeader`
(`src/validation.cpp:3868-3889`) and the hardened check in `ConnectBlock`
(`src/validation.cpp:2128-2132`). Height 2 otherwise requires the historical
hard-coded hash and returns `bad-fork-hardened-checkpoint`.

Synchronized checkpoints are different. `AutoSelectSyncCheckpoint` walks back
from the active tip to approximately one 100-block checkpoint span, and
`CheckSync(height)` rejects a candidate at or below that selected active-chain
height (`src/checkpoints.cpp:41-62`). There is no master-key signature or
separate synchronized hash in this implementation. `AcceptBlock` calls
`CheckSync` outside `fCheckpointsEnabled` (`src/validation.cpp:4315-4317`), so
`-checkpoints=0` does not disable that call. Extending the active tip satisfies
it because the new height is greater than the selected ancestor. The option
experiment verifies this on the actual released binary.

## BIP34 at height 100000

From height 100000, the coinbase must begin with `CScript() << nHeight`; failure
is `bad-cb-height` in contextual validation and `block-height-mismatch` in
`AcceptBlock` (`src/validation.cpp:3938-3945` and `4327-4334`). Block versions
below 2 are also rejected from that height (`src/validation.cpp:3899-3905`).
The miner includes the minimally encoded height from block 1 onward, so the
same assembler crosses height 100000 without a format change. The special BIP30
condition at the configured BIP34 ancestor is at `src/validation.cpp:2284-2300`.

## Requirements for the later PoS phase

- Coinbase/coinstake maturity is 100 blocks
  (`src/consensus/consensus.h:19`; `src/consensus/tx_verify.cpp:174-176`). PoS
  kernel selection independently enforces that maturity
  (`src/pos.cpp:110-117` and `225-250`).
- There is no separate time-based minimum stake age or coin-age multiplier in
  this release. Wallet stake weight is the sum of mature output amounts
  (`src/wallet/wallet.cpp:3336-3364`), and the kernel target is multiplied by
  the previous output amount (`src/pos.cpp:57-90`). Coin age is therefore not a
  substitute for the 100-block maturity requirement.
- A kernel timestamp cannot precede its source block (`src/pos.cpp:57-60`) and
  must be 16-second aligned (`src/pos.h:27`; `src/pos.cpp:132-136`).
- Main-mode wallet staking waits for at least two connections, no IBD, and a
  sufficiently recent downloaded tip (`src/miner.cpp:557-579`). A later R/P run
  needs the intended private peer pair and `-minimumchainwork=0`; it must keep
  the tip recent relative to the common mock time.
- The wallet searches only `MAX_STAKE_LOOKAHEAD = 48` seconds from the current
  adjusted time (`src/miner.h:36`; `src/miner.cpp:612-623`). With fixed startup
  mock time, a later driver must stop both nodes and restart them with the same
  advanced 16-second-aligned mock time when no kernel is found. Real clock
  progression or an identical user-space fake clock is the alternative.
- `nFirstMPoSBlock = 385021 + 10 + 100 = 385131`
  (`src/chainparams.cpp:79-82`). Initial PoS blocks beginning at 385022 precede
  MPoS recipient payout behavior; later activation testing must also cross
  385131 without assuming the first-PoS path covers it.
