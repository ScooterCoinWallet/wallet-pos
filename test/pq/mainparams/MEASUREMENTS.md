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
