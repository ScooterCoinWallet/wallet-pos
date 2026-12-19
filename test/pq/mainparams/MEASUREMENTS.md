# WP3b checkpoint-only restart probe

## Source analysis

The WP3a 64-block segments were a test-setup workaround, not a node requirement
once a node had successfully left IBD. Both source trees latch that successful
exit and return false before re-evaluating tip age:

- release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`:
  `src/validation.cpp:1349-1368`;
- pq-wallet-dev: `src/validation.cpp:1500-1519`.

The future-time checks do not reject PoW headers or blocks. In R,
`ContextualCheckBlockHeader` guards both time checks with `IsProofOfStake()` at
`src/validation.cpp:3891-3897`; `CheckBlock` does the same at `3704-3705`, and
the multi-header check at `4190-4194` also applies only to PoS.
`AcceptBlockHeader` supplies adjusted time at `4113-4114`. In pq-wallet-dev the
corresponding lines are `src/validation.cpp:4318-4324`, `4131-4132`,
`4617-4621`, and `4540-4541`. Although `src/chain.h:22` defines
`MAX_FUTURE_BLOCK_TIME`, these PoW paths do not use it. R ignores `getheaders`
only while in IBD (`src/net_processing.cpp:2604-2607`; pq-wallet-dev
`2765-2768`), and a future tip satisfies rather than fails `CanDirectFetch`
(R `725-727`; pq-wallet-dev `830-832`).

## Copy-only 2,000-block experiment

The experiment restored a copy of the clean height-5000 R/P snapshot into a new
private workdir, used ports 39100/39101 for P2P and 39120/39121 for RPC, and ran
exactly two miner workers at nice 10. It used the same pinned binaries as WP3a:
R ZIP `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`,
daemon `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`,
CLI `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344`,
and P ELF `a05bdb71b8d2c633ce610015b38f2c7b297fc15bd920ef113212771065c884ba`
from `3f0c058ac7c53a03fbc7ccfa56ea755ac55439b0` with the WP2 option on.
No node option was added or removed. Both nodes started once with
`-mocktime=1478015370`, exactly the height-5000 tip time plus 16 seconds, then
mined 2,000 consecutive blocks without a restart. Every submission activated on
R, P fetched every tip from R, and the driver required both nodes to report IBD
false after every block.

| Measurement | Result |
|---|---:|
| Blocks / fresh proofs / node starts | 2000 / 2000 / 1 |
| Final height | 7000 |
| Maximum block-time lead over startup mock time | 299984 s |
| Overall wall time, including startup, agreement, shutdown and snapshot | 2423.425912 s |
| Overall wall seconds/block | 1.211712956 |
| Mining + `submitblock` seconds/block | 1.129075592 |
| Isolation records / milestone receipts | 6 / 11 |
| Released-binary or P rejection rows | 0 |

At height 7000, R and P both remained out of IBD and agreed on:

- best hash `c23ecd868976f51988defe964721e5b31b579a7232421a4082e34732caff2796`;
- chainwork `0000000000000000000000000000000000000000000000000000000001c58010`;
- serialized UTXO hash `539ea73195a24d6be6c1d2274a69d87c807425718cd954e7d80792ce2e645408`;
- total amount 5050000.0, 7000 transactions and 7000 UTXOs.

P reported DEPLOYMENT_PQ_MLDSA `started`; R does not report that deployment.
Both nodes stopped cleanly, all binary identities verified again, and the
checkpoint snapshot recorded the same agreement. Every isolation row had only
`lo`, no routes and a failed external connection; peer rows contained only the
intended loopback pair. The experiment therefore supports checkpoint-only
restarts while retaining the deliberate powLimit deviation and every prior
validation and agreement check.

## Driver rule and mutation proof

The default `--segment-blocks=0` now selects the checkpoint itself. Startup mock
time always follows the persisted tip, the checkpoint-only miner alone permits
future PoW times, and receipts/status/snapshots carry startup mock time and the
maximum observed lead. `--segment-blocks=64` retains the WP3a alternative.
Eleven long-run unit tests passed, including default/legacy segment selection
and the scoped future-PoW guard. The main-parameter unit and isolation
self-tests also passed.

| Green control | Private-copy mutation | Expected red | Restored |
|---|---|---|---|
| Unit suite exit 0 | Make the default segment target an intermediate 64-block stop | Exit 1 in `test_segment_selection` | Exit 0 |

No mutation was committed.

## Live four-worker switch and rate

Live WP3a wall time had been measured at 1.449 seconds/block (height 5576 to
5872 in 429 seconds), projecting about 6.4 more days. The old supervisor stopped
cleanly at height 8392. Its driver was preserved alongside the new committed
driver before resume. The new driver re-verified the complete R/P chain and UTXO
comparison at that tip and resumed with startup mock time 1478524170,
`segment_blocks=0` and target 25000.

The subsequent measurement covered 1826 blocks, from height 8403 to 10229, in
1245.948976 seconds (more than twenty minutes). R and P retained the same
process IDs throughout, proving that no intermediate restart occurred. There
was exactly one new start receipt and nine checkpoint-only receipts by the end;
all reported both nodes out of IBD. The final five startup isolation rows and
the latest intended-peer row passed independent validation. The supervisor was
left running.

| Live measurement | WP3a | WP3b checkpoint-only |
|---|---:|---:|
| Wall seconds/block | 1.449 | **0.682337884** |
| Projected remaining time | about 6.4 days | **2.959893 days** |
| Measured height interval | 5576-5872 | 8403-10229 |
| Worker count | 4 | 4 |

The WP3b ETA uses `(385021 - 10229) * 1245.948976 / 1826`, or 255734.780093
seconds. At the measurement end the best hash was
`5c489c25a0ed9576d4e181e79c7f4b52045bedacee87f22f9b3b015f1b7ae387`, the
maximum block-time lead was 275534 seconds, and no error or rejection was
present. This is a throughput and setup result only; it does not schedule or
approve activation on any public network.

# WP3a live long-run start

The WP3a P daemon was built from `3f0c058ac7c53a03fbc7ccfa56ea755ac55439b0`
with `--enable-pq-mainparams-schedule`. Its ELF SHA-256 is
`a05bdb71b8d2c633ce610015b38f2c7b297fc15bd920ef113212771065c884ba`; the CLI
SHA-256 is `ee318e323883f436cf8f84182cecc97eaef6c597c26fd788d5aa36731e2e954c`.
Both version outputs and P's network user agent carry `pqmainsched`. The focused
`pq_mainparams_schedule_tests` C++ suite passed all seven cases.

R and fresh P first synchronized at the 2500-block snapshot's own mock time and
agreed on its best hash and serialized UTXO hash. Segment mock time then follows
the segment target. Main parameters cap effective `nMaxTipAge` at
`0.8 * 150 * 100 = 12000` seconds, so the two-node driver uses 64-block (9600
second) clean-stop segments. An attempted 500-block segment left R in IBD and
unable to serve headers; R itself accepted the submitted block. This was a test
setup error, not a released-binary rejection, and the attempt was discarded from
the resumed chain and its throughput rows.

The first 64-block segment stopped and restarted cleanly at height 2564. The
external `stop` command then stopped both nodes cleanly at height 2611. `resume`
re-verified height, best hash, chainwork and the complete UTXO comparison at that
tip and advanced to 2612. The first 112 resumed-chain rows measured:

| Measurement | Value |
|---|---:|
| Total hash rate, four workers | 6699.701445 H/s |
| Mining + `submitblock`, per block | 0.775358 s |
| Projection excluding segment restart overhead | 3.431 days |

The restart overhead is measured separately by the live status/receipts and is
not hidden in the per-block mining figure. At the first checkpoint, height 5000,
R and P both left IBD and agreed on best hash
`719c6252c9514ff40aa25e62d7c86999a13ce3a38ccda2f0e0ef18b3edadd55d`,
chainwork `0000000000000000000000000000000000000000000000000000000001488010`
and serialized UTXO hash
`f58aa137093b82cbde87d5674f1ab76fdc6073b6f8e7a07785cef001f211274b`.
P reported DEPLOYMENT_PQ_MLDSA `started`. Both nodes stopped cleanly, the R/P
snapshot recorded their identities and agreement, and the detached supervisor
then resumed above 5000. The full PoW run remains in progress under the later
watch jobs; this is not a completion or activation result.

# FIX-A measured result: 2500-block powLimit chain

## Decision

DECISION: CONTINUE (cheapest projection 3.467756 days < 7)

The checksum-verified, unmodified released R binary accepted 2500 freshly mined
PoW blocks with `nBits = 1f0fffff`. It finished as a working node out of IBD.
Fresh native R-src synchronized the same chain and agreed on height, best hash,
chainwork and serialized UTXO state. No block was rejected for a non-setup
reason. The optional WP2 P sync was not run; R and R-src carry this measurement.

Every block used the deliberate `powlimit` deviation rather than
`GetNextWorkRequired`. In release commit 82ff8754 the retarget-equality checks
are commented out at `src/validation.cpp:3865-3866` and `4012-4013`.
`CheckProofOfWork` still enforces a valid target no greater than main powLimit
and a digest meeting that target (`src/pow.cpp:159-175`). The same omissions and
range rule are present in pq-wallet-dev at `src/validation.cpp:4292-4293`,
`4439-4440`, and `src/pow.cpp:159-175`. This is not evidence of intended
retarget-schedule enforcement; every block row, receipt and snapshot records
`difficulty_mode: powlimit` and the deviation with those source lines.

All rows used `-assumevalid=0 -checkpoints=0 -minimumchainwork=0`, deterministic
`nTime = 1477265354 + height * 150`, and startup mock time at the segment target
plus 16 seconds. The reasons are the measured historical-checkpoint, script and
IBD requirements documented by WP1. No other consensus override was used. The
chain crossed height 2016 without changing `1f0fffff`.

## Rate, validation and resource measurements

Four C miner threads ran at nice 10. R also ran at nice 10 with one validation
worker. The final chain was built in clean-stop segments of at most 500 blocks;
each resume continued from the persisted datadir tip. All 2500 rows are fresh
proofs (`proof_reused_blocks = 0`). The one-minute load averages include other
jobs compiling on the shared eight-logical-CPU machine.

| Measurement | Result |
|---|---:|
| Blocks / total candidate hashes | 2500 / 11196329 |
| Mining wall time | 2102.616657 s |
| `submitblock` RPC time, including R validation | 22.417426 s |
| R `Connect block` time, included in the preceding row | 4.603000 s |
| Combined mining + `submitblock` | 2125.034083 s |
| Mining seconds/block | 0.841046663 |
| `submitblock` seconds/block | 0.008966970 |
| R validation seconds/block | 0.001841200 |
| Combined seconds/block | 0.850013633 |
| Total hash rate | 5324.950205 H/s |
| Per-core hash rate | 1331.237551 H/s |
| Median / maximum `submitblock` | 0.008522618 / 0.049200652 s |
| R maximum RSS while mining | 122680 KiB |
| R maximum RSS in the two-node sync | 125980 KiB |
| R-src maximum RSS | 58468 KiB |

`r_validation_seconds` comes from R's `debug=bench` `Connect block` interval.
It is a subset of the RPC interval, not an additional component to add twice.

| Load sample | Height | 1 min | 5 min | 15 min |
|---|---:|---:|---:|---:|
| Start | 0 | 5.83 | 7.49 | 6.88 |
| Middle | 1250 | 8.82 | 8.57 | 8.17 |
| End | 2500 | 0.75 | 2.98 | 5.30 |

The final measured R datadir contained 28177969 bytes. That is 11271.1876
apparent bytes per chain block; the marginal increase from the 17902100-byte
fresh datadir was 4110.3476 bytes per mined block. The marginal figure is used
below instead of extrapolating fixed preallocation as though it recurred at
every block.

## Fresh R-src agreement

R-src ELF SHA-256 was
`3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935`,
and both roles identify release source commit
`82ff8754c25d549ad866a3bcbe9116f93919ea76`. R-src connected only to R over
loopback and reached the same state in 13.379229 seconds including startup:

- height 2500, best hash
  `8b9ce0a183fe808be95e85b3b50095e43208514359faff90413ab26b3912c252`;
- chainwork `0000000000000000000000000000000000000000000000000000000000ac4010`;
- serialized UTXO hash
  `71c7b41378c16b703b0b0402aca594a10b0a90c88c40d27ce008ec986c672885`;
- total amount 4375000.0, 2500 transactions and 2500 UTXOs.

R does not report `DEPLOYMENT_PQ_MLDSA`; receipts record
`not-reported-by-release`. This run does not reach PoS or PQ activation.

## Both full-chain projections

The retarget alternative prices the untouched WP1 schedule **from genesis** at
the new measured rate. Its expected work is 110237175117.89383 hashes and its
projected final bits remain `1f023bef`:

```text
retarget_mining_seconds = 110237175117.89383 / 5324.950204895572
                        = 20702010.512050543
retarget_submit_validation_seconds = 385021 * 0.008966970311210026
                                   = 3452.4718761923955
retarget_total = 20705462.983926736 seconds = 239.646562 days
```

The powLimit alternative uses exactly 4096 expected hashes per block:

```text
powlimit_mining_seconds = 385021 * 4096 / 5324.950204895572
                        = 296161.6457089344
powlimit_submit_validation_seconds = 385021 * 0.008966970311210026
                                   = 3452.4718761923955
powlimit_total = 299614.1175851268 seconds = 3.467756 days
```

For both, projected disk is:

```text
28177969 + (385021 - 2500) * 4110.3476
= 1600472243.30 bytes = 1.490556 GiB
```

Thus the intended retarget schedule remains infeasible, while the explicitly
deviating powLimit construction is below the seven-day threshold.

## Isolation, controls and snapshot

Every segment checked loopback-only interfaces, an empty route table and failed
external TEST-NET-1 connection at start, around every R restart and after
cleanup. Peerless mining had no peers. Sync had only the two intended fixed
loopback endpoints and their loopback ephemeral reverse connections. R and
R-src stopped over RPC with exit 0, and release/R-src identities were checked
again after shutdown.

The new mode unit check went green, went red with the expected `powlimit mode
did not emit 1f0fffff` error after changing only a private build copy to emit
genesis bits, and returned green after restoration. The retarget boundary
vectors stayed green. A race in the inherited C searcher's solution-flag reset
was fixed with a second worker barrier before the final run; the diagnostic
attempt was discarded and is not part of these 2500 rows. No mutation was
committed.

The clean-stop snapshot records height, tip, chainwork, mock time 1477640370,
the three-option set, difficulty deviation and all binary/miner identities. The
clean-stop snapshot's R directory occupies 27168300 bytes of file content. Its
private copy-on-use WSL path is in the preserved job report. It contains only
the synthetic chain and key material and is not committed.

# WP1 measured result: private main-parameter chain

## Decision

**STOP / INFEASIBLE PROJECTION.** With four miner cores, the measured Scrypt
rate and the released retarget schedule project approximately **172.31 days**
of remaining work to height 385021. Mining alone projects to 170.86 days; the
seven-day decision threshold is therefore not dependent on the small validation
timing sample.

The released binary did **not** reject the private chain for a non-setup reason.
The exact private height-2 rejection without `-checkpoints=0` is the expected
hard-coded historical checkpoint and is reproduced below. No binary, consensus
parameter or PoW target was changed to bypass it.

The mandatory STOP means this WP1 execution does **not** claim a 2500-block
chain, a height-2016 runtime retarget measurement, or a 2500-block resume
snapshot. A deliberately partial height-3 snapshot was preserved for evidence
and native-sync reuse only.

## Binary and chain identities

| Role | Identity |
|---|---|
| R | Release ZIP SHA-256 `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9` |
| R daemon | `scootercoind.exe` SHA-256 `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc` |
| R CLI | `scootercoin-cli.exe` SHA-256 `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344` |
| R-src | ELF SHA-256 `3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935` |
| Source | Release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76` for both roles |
| Final private tip | Height 3, hash `dcdc0d67be28025e7c7b6bc1213c54d88e183a484adb67cc05bc3a51168dc543` |
| Final chainwork | `0000000000000000000000000000000000000000000000000000000000400040` |

R ran byte-for-byte under user-space Wine. R-src was used only for the native
fresh-sync control. Every normal row used `-assumevalid=0`; the release does not
report `DEPLOYMENT_PQ_MLDSA`, recorded as `not-reported-by-release`. No P build
or WP2 main-parameter schedule option was used in WP1.

## Option experiment

All rows used the same synthetic seed and exact blocks. Cached nonces were
independently reverified, and R still validated every submission.

| Case | Non-default consensus-related options | Result | Final IBD |
|---|---|---|---|
| default | none beyond `-assumevalid=0` | Block 1 accepted; block 2 `42486b62…7202` rejected `bad-fork-hardened-checkpoint`; active tip remains height 1 | true |
| minimum only | `-minimumchainwork=0` | Same block-2 rejection and height-1 active tip | false |
| checkpoints only | `-checkpoints=0` | Blocks 1-3 accepted; exact block 2 from the default rejection is accepted | true |
| both | `-checkpoints=0 -minimumchainwork=0` | Blocks 1-3 accepted; R is a working node out of IBD | false |

Thus `-checkpoints=0` is required for private block acceptance at height 2.
`-minimumchainwork=0` does not alter that block's validity; it is required for a
short private chain with a recent tip to leave IBD. No `-maxtipage` override is
needed because startup mock time is the deterministic target tip time plus 16
seconds.

The unconditional synchronized-checkpoint call was exercised by these accepted
extensions. It selects an ancestor of the active private tip and does not impose
the historical hard-coded height-2 hash when extending that tip.

## Fresh mining measurements

The searcher used four threads at nice level 10. R used one validation thread
and was also measured at nice level 10. Mining time below is external searcher
wall time; submission time is the RPC `submitblock` interval, kept separate.
Every listed row was freshly mined (no cached proof).

| Height | nBits | Nonce | Candidate hashes | Mining seconds | `submitblock` seconds | Total H/s | H/s per core |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | `1e0ffff0` | 659155 | 659412 | 79.702510 | 0.008634 | 8273.94 | 2068.49 |
| 2 | `1e0ffff0` | 832559 | 833328 | 93.215657 | 0.006817 | 8940.23 | 2235.06 |
| 3 | `1e0ffff0` | 4455237 | 4455238 | 623.605072 | 0.966297 | 7151.76 | 1787.94 |
| **Aggregate** | | | **5947978** | **796.523239** | **0.981748** | **7467.43** | **1866.86** |

Aggregate seconds per block are 265.507746 mining, 0.327249 submission, and
265.834996 combined. The third submission is a flush/timing outlier in this
small sample. The full-chain mining-only projection below is decisive without
using that outlier.

R's maximum observed RSS was 114704 KiB during the option/mining runs and
118132 KiB in the two-node sync run. R-src's maximum was 56896 KiB. The final
height-3 R datadir's apparent size was 18959738 bytes.

## Native fresh-sync control

A fresh R-src connected only to R over loopback, with `-assumevalid=0`, accepted
the same three blocks. R and R-src matched:

- height 3 and best hash `dcdc0d67…dc543`;
- chainwork `…400040`;
- serialized UTXO hash `6ebd9d8cc71d9bf09ccbb2356135d431d020c93d70ebc0715e08dac768aceb2f`;
- total amount 4000450.0, three transactions and three UTXOs.

Measured startup-plus-sync wall time was 5.456783 seconds (1.818928 seconds per
block). This deliberately includes the proven five-second pre-RPC startup grace
and is not represented as a pure per-block native validation benchmark. A
three-block sync is a correctness sanity check, not a 2500-block performance
measurement.

## Projection

At each future height the projection uses the release compact target and its
integer retarget algorithm:

```text
expected_hashes = sum(2^256 / target(nBits_h), h = 4 .. 385021)
mining_seconds = expected_hashes / 7467.425567507354
validation_seconds = 385018 * 0.3272493943344064
total_seconds = mining_seconds + validation_seconds
```

The schedule starts at about 1,048,592 expected hashes per block. Its projected
final bits are `1f023bef`, or about 29,334 expected hashes for the final block;
the target becomes easier over time but remains far from enough to make the
construction feasible on this machine. The first retarget to `1e104dc8` at
height 2016 is source-derived and unit-tested, **not runtime-measured** in this
STOP run.

| Projection | Expected remaining hashes | Mining seconds | R submission/validation seconds | Total days |
|---|---:|---:|---:|---:|
| Remaining to height 2500 | 2608849115.21 | 349363.93 | 817.14 | **4.0530** |
| Remaining to height 385021 | 110234029341.89 | 14761985.69 | 125996.91 | **172.3146** |

The 2500-block measurement itself would therefore require roughly four more
days and still would not cross PoS. Continuing it would not change the campaign
STOP for the full chain.

### Disk

The apparent-size-only linear extrapolation is:

```text
18959738 * 385021 / 3 = 2433299094833 bytes (2266.19 GiB)
```

The same formula gives 14.71 GiB at height 2500. These are **not reliable disk
requirements**: a three-block datadir is dominated by fixed block-file
preallocation, databases, wallet and logs. The preserved receipt records the
raw formula for audit, but no long-chain disk conclusion is drawn from it. A
reliable marginal disk measurement would require the 2500-block run that the
time STOP prevents.

## Isolation and cleanup

Every successful run proved loopback-only interfaces, an empty routing table and
expected failure of an external documentation-address TCP connection before
and after node starts and after cleanup. Peerless mining had zero peers. The
sync run had exactly one outbound connection from each node to the other's fixed
loopback P2P port; the reverse inbound connections used loopback ephemeral
source ports and were bound to the intended fixed local P2P ports.

R and R-src stopped over RPC with exit 0. No matching private node process
remained. Release hashes were rechecked after shutdown. Logs and receipts are
preserved outside this public repository.

## Mutation and negative controls

| Check | Green control | Mutation/removal | Expected-red result | Restored result |
|---|---|---|---|---|
| Hardened checkpoint | Both options: height 3 accepted | Remove only `-checkpoints=0` | `bad-fork-hardened-checkpoint` at height 2 | Cached same block accepted under checkpoints-only and both |
| Minimum-work IBD guard | Both: IBD false | Remove only `-minimumchainwork=0` | Checkpoints-only remains IBD true at height 3 | Both remains IBD false |
| Independent PoW verification | C search plus Python verification exit 0 | Build-copy comparator accepts a greater digest | Exit 1: `independent Python PoW verification rejected miner output` | Rebuilt control exit 0 |
| Retarget vectors | Exact `1e104dc8`, `1e109d1a` exit 0 | Build-copy retarget returns previous target | Exit 1: `first retarget mismatch` | Restored unit exit 0 |
| Release identity | Pinned ZIP/EXE/CLI exit 0 | Append bytes to a private daemon copy | Fail-closed release-hash self-test observes mismatch | Original green control remains exit 0 |
| Namespace isolation | Loopback/no-route control | Add dummy interface and default route | Isolation self-test observes red and returns success | Fresh normal runs green |
| Proof-cache integrity | Cached blocks accepted by R | Increment cached block-1 nonce | Exit 1 in independent Python PoW verification | Original cache accepted, exit 0 |

The main mutation suite recorded 9/9 expected outcomes; the separate cache
mutation also passed. No mutation was committed and no verified release asset
was modified.

## Partial snapshot and proof limits

The clean-stop height-3 snapshot records tip `dcdc0d67…dc543`, chainwork
`…400040`, startup mock time 1477265820, the three-option set and all release and
miner hashes. Its private WSL path is given only in the preserved job report.
It is copy-on-use and includes synthetic wallet material; it is not committed.

This run proves the minimal R option set, R's validation of three externally
mined private blocks, and native fresh-sync agreement on those blocks. It does
not prove a 2500-block chain, retarget enforcement, PoS, PQ signalling,
activation, post-activation validation, or public-network safety. No activation
is scheduled or approved.
