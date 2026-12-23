# PoS and PQ activation analysis (WP3c/WP4)

This package prepares an isolated private-chain experiment. It does not schedule
or approve activation on any public network. R remains the byte-verified released
v0.20.1 Windows daemon under Wine. P and Q are flagged pq-wallet-dev builds. The
regtest controls use P builds in every role and make no released-binary claim.

## Source rules

References below are to release commit
`82ff8754c25d549ad866a3bcbe9116f93919ea76` and the pq-wallet-dev source at the
driver's recorded commit.

- Main `posLimit` is `000fffff...fffff`, the last PoW block is 385021, the PQ
  window/threshold are 576/432, and `nFirstMPoSBlock` is 385131
  (release `src/chainparams.cpp:68-87`; pq-wallet-dev `src/chainparams.cpp:71-99`).
  P's private-test schedule sets bit 3, genesis start time and no timeout. R has
  no such deployment.
- The wallet computes PoS bits using `GetNextWorkRequired`
  (release `src/miner.cpp:200`; pq-wallet-dev `src/miner.cpp:263`). As with the
  PoW shortcut, the contextual target-equality comparison is commented out
  (release `src/validation.cpp:4012-4013`; pq-wallet-dev
  `src/validation.cpp:4439-4440`). The driver does not change or weaken either
  behavior.
- A PoS candidate must be above the parent's median time past and no later than
  `FutureDrift(adjusted_time) = adjusted_time + 15` (release
  `src/validation.cpp:3891-3897`; pq-wallet-dev `src/validation.cpp:4318-4324`).
  Its timestamp is 16-second aligned and cannot precede the stake source block
  (release `src/pos.cpp:57-60,132-136`; pq-wallet-dev has the same lines).
- The kernel target is multiplied by the previous output amount. The source must
  be 100 blocks mature and the coinstake signature and block signature are
  checked (release `src/pos.cpp:57-127`, `src/validation.cpp:3693-3761`;
  pq-wallet-dev `src/pos.cpp:57-127`, `src/validation.cpp:4150-4188`). There is no
  separate time-based minimum stake age.
- Main-mode wallet staking requires at least two connections, no IBD and a
  recent, fully downloaded and valid tip (release `src/miner.cpp:557-579`;
  pq-wallet-dev `src/miner.cpp:734-755`). The wallet searches only 48 seconds
  ahead (`src/miner.h:36` in release and current). Main polls every five seconds;
  regtest overrides that polling period to 30 seconds (`src/miner.h:40-42`;
  release `src/miner.cpp:543-545`; current `src/miner.cpp:720-722`).
- Only P2PK/P2PKH kernels are supported by the wallet. It converts a P2PKH kernel
  to a P2PK stake output (release `src/wallet/wallet.cpp:3418-3486`;
  pq-wallet-dev `src/wallet/wallet.cpp:3836-3907`). No PQ opt-in or PQ output is
  used for staking.
- MPoS uses the **parent** height in both wallet and consensus checks. Thus the
  first candidate requiring MPoS outputs is 385132, not 385131 (release
  `src/wallet/wallet.cpp:3527-3559` and `src/validation.cpp:2071-2098`;
  pq-wallet-dev `src/wallet/wallet.cpp:3945-3978` and
  `src/validation.cpp:2464-2489`). The nine historical recipients are the PoS
  stakers at 385023 through 385031 (`src/pos.cpp:428-439` in both). The wallet
  needs no keys for those recipients; their scripts come from block-stake index.
  WP3c deliberately crosses 385132 with R while P and Q validate.

## Versions and exact window arithmetic

`ComputeBlockVersion` sets bits for deployments in STARTED or LOCKED_IN
(release `src/validation.cpp:1869-1882`; current `src/validation.cpp:2022-2034`).
Consequently P stakes with `0x20000008` in those states and returns to
`0x20000000` when ACTIVE. R produces `0x20000000`; the external PoW miner also
uses that fixed value (`mainparams.py`, block-header assembly). P counts bit 3
only on PoS blocks (`src/versionbits.cpp:173-185`).

Periods start at multiples of the window. `GetStateFor` normalizes the parent at
`src/versionbits.cpp:20-23`; `GetStateSinceHeightFor` returns the first height in
the new state at `src/versionbits.cpp:126-158`. The resulting main schedule is:

| Event | Height/range |
|---|---:|
| Last PoW | 385021 |
| Partial-period PoS | 385022-385343 (322 blocks) |
| First full PoS signalling period | 385344-385919 |
| LOCKED_IN since | 385920 |
| ACTIVE since / first ACTIVE-rules block | 386496 |

The partial period cannot lock in: at most 322 PoS signals remain below 432. P
must stake at least 432 of 576 blocks in the full period (75%). The driver uses
P alone in that period, so R can remain a validating non-signalling wallet. It
observes LOCKED_IN at tip 385919 and ACTIVE at tip 386495, then produces and
validates block 386496. From the first PoS block this takes 898 blocks to observe
LOCKED_IN, 1474 to observe ACTIVE and 1475 including the first ACTIVE block.
After WP3c ends at 385132, WP4 produces 1364 blocks.

R treats unknown versionbits as warnings, not block validity failures
(release `src/validation.cpp:2670-2715`; current warning path
`src/validation.cpp:3097-3142`). WP4 records R's warning text but requires R to
accept every block and agree on best hash, chainwork and serialized UTXO state.

## Time-control experiment

Two methods were exercised on a copy of the clean 2500-block main-parameter
snapshot with R/P/Q, fixed ports in the allocated range and full release and
namespace checks:

1. **Stepped startup `-mocktime`:** two complete stop/start cycles took
   20.587090789 and 19.936979291 seconds (mean 20.262035040 seconds). This is
   approximately 37.48 minutes of restarts for WP3c's 111 blocks and 7.68 hours
   for WP4's 1364 blocks, excluding snapshot copies and initial synchronization.
2. **Shared accelerated realtime:** the private `fakeclock.c` is preloaded
   identically into R's Wine process tree, P and Q. It uses common absolute real
   and fake anchors, changes only realtime and leaves monotonic sleeps intact.
   At factor 32, a 3.051866745-second sample advanced 96.37846448 fake seconds.
   R and P reported `getblocktemplate.curtime=1477641068`, Q reported 1477641069,
   within the five-second assertion. Debug timestamps and scaled `uptime` also
   followed the fake clock. All nodes agreed at height 2500 and stopped cleanly.

Factor 32 was rejected for production of the PoS proof: its 60-fake-second
version-handshake budget is only 1.875 real seconds, and repeated handshakes
timed out under shared-machine load. Factor 2 leaves 30 real seconds and was
stable through the complete regtest activation.

**Historical P-only regtest rehearsal (not a main-chain timing result).** A
factor-2 rehearsal produced eight driver-accounted PoS blocks in
201.383233467 seconds, including LOCKED_IN/ACTIVE stops, snapshots and restarts
(25.1729 seconds/block overall). Individual post-start intervals were
25.630923, 29.898237, 25.845021, 29.837179 and 29.922450 seconds; blocks that
included an explicit restart took about 8.8-9.1 seconds. Regtest's 30-second
polling dominates these values.

**Measured main WP3c at factor 2, 2026-12-23.** From the copied height-385021
snapshot, R's large default-wallet load took 11483 fake milliseconds (5741.5
wall milliseconds) on the initial start and 11221 fake milliseconds (5610.5 wall
milliseconds) on the staking restart. P and Q wallet loads were only 5-7 fake
milliseconds. These are wallet-load measurements, not the much larger preceding
block-index loads (about 316 fake seconds per node), which dominate startup.

R's first PoS block was 385022,
`6ca0ee6d0b1e57c08a475e3760c41163eac6f4fc840687437524317108555f88`.
It was accepted by R, P and Q with chainwork `...5e0fe010` and UTXO hash
`27c8dfd3243d27d204ed10b3c2723d92f229a5417bcd0f196933691f35b43266`.
Driver start to the accepted first block took 1130.679767775 wall seconds
(2261.359535550 fake seconds); the staking call alone took 576.379014674 wall
seconds (1152.758029348 fake seconds), including the role-switch restart. For
the 91 subsequent measured R blocks at heights 385024-385114, mean driver time
was 72.042516358 wall seconds (144.085032717 fake seconds), with a wall range of
71.169798322-73.883697534 seconds.

WP3c completed with 111 driver-accounted PoS blocks in 9471.573382138 wall
seconds (18943.146764276 fake seconds), including final validation, clean
shutdown and snapshot creation. P's first PoS block was 385122,
`5f92381eb5287675fde9c8a919a4937f77b2472e9afefc28f0dde7f1135b1602`,
with version `0x20000008`. Driver start to this block was approximately 8754.7
wall seconds (17509.4 fake seconds); the role-switch-inclusive staking call
took 501.940704404 wall seconds (1003.881408808 fake seconds). The nine
subsequent P blocks took 58.589675876 wall seconds (117.179351752 fake
seconds) in total, mean 6.509963986 wall seconds (13.019927972 fake seconds),
with a wall range of 3.541547682-8.083052893 seconds. The driver-start value
is reconstructed from the 385121 status and first-P staking call and excludes
unrecorded subsecond RPC work between those measurements.

The driver's propagation check required R, P and Q to accept each P block at
the same height and best hash. However, an off-by-one receipt trigger checked
for P at 385121 while the receipt routine expected 385122, so the run has no
dedicated first-P agreement receipt and therefore no separate historical
chainwork/UTXO-hash record at that height. This is a bookkeeping defect, not a
block rejection; no rerun was needed to finish WP3c. The final status also
retains the last driver-accounted height 385132 while naming the later best
hash, as described below; snapshot metadata records the actual final height.

P's last block was 385131,
`d520122765865660f0fcae731c342469da456aabf31cd2349c0287e89d4a8018`.
R then produced the first MPoS candidate 385132,
`7e503295c59690383ea6e99ca5269f4e2c40c7f340c5a22c62adf1317c7ff793`,
with eleven coinstake outputs. R, P and Q agreed at that height on chainwork
`...5e16c0a7` and UTXO hash
`0a12ccbc01f445a54f3eb871b88f6ea88d0af6f838d730fca28955b076aef880`.
R remained staking during final validation and produced one additional block,
385133, `2d9c988b9b1e3d7e7bcf11e07c5ce786b1b7aecdf11ffae01fd2080ab120b808`.
The final R/P/Q agreement was at 385133 with chainwork `...5e16d0ae` and UTXO
hash `19a57303fcacb3e4cb8b342ba1218ca51b0239aa49ce891182c1fba6a9358849`.
All nodes exited cleanly before the snapshot.

The configured snapshot directory `snapshot-385132-wp3c-final` therefore
contains height 385133 and best hash `2d9c988b...20b808`; consumers must use
`snapshot.json`, not the directory name, for the height. The same extra-block
bookkeeping leaves `snapshot.json.tip_time` at 385132's 1535036000, whereas
385133's actual header time is 1535036160. W3 must re-anchor its fake clock from
the actual best header before staking. Its external manifest
`snapshot-385132-wp3c-final.manifest.tsv` covers 331 regular files totaling
4717397759 bytes, with no symlinks, and has SHA-256
`7110b56db243bfcd71fdcebaf9cdb325697c71ecf871e34b50ce658c7ae9bc1a`.
W3 must start from a copy of this snapshot.

The run exposed a startup race in which the selected wallet could confirm the
funding transaction before the driver's post-start mempool assertion. The driver
now accepts a replayed transaction that is either mempool-visible or confirmed,
with regression coverage. Its default fake scale is also tested as factor 2.
Every receipt names the method, scale and all non-default options. Stepped
mocktime remains available for diagnosis.

## Topology and proof limits

R connects to P, P to Q and Q to R. Each node has one outbound and one inbound
loopback connection, so every wallet satisfies the two-connection main rule
without `-emergencystaking`. Q is a second P instance rather than R-src: R-src is
diagnostic only and cannot add independent PQ validation. When the input
snapshot has no Q, the driver copies its clean, synthetic P datadir to Q rather
than performing an unnecessary full initial sync; Q never shares a live datadir
and never stakes. The driver checks all
peer addresses, interface/route isolation and an expected-failure external
connection at every start/restart and after cleanup. Only fixed non-default ports
39200-39299 are accepted by this package's driver.

Released R cannot rehearse on regtest: its regtest `nLastPOWBlock` is
`0x7fffffff` (release `src/chainparams.cpp:307`), while P uses 110
(current `src/chainparams.cpp:340`). The P-only regtest uses PQ window 4 and
threshold 3, not the general 144/108 settings (current
`src/chainparams.cpp:337-347`). It observes LOCKED_IN since 116 and ACTIVE since
120, with the first ACTIVE block at 120. A separate control stop at 119 wrote a
clean snapshot and resume then produced block 120 with the expected version. The
rehearsal does not cross regtest MPoS height 5000 and does not prove R's
main-parameter PoS acceptance. Those two points must come from the real WP3c/WP4
run.
