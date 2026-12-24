# WP5 post-activation results (partial)

Status: **PARTIAL — measurement still running**. This snapshot of the results was
written at 2026-12-24 02:14:47 UTC. The ML-DSA-65 run has passed three of eight
rows and is in the lifecycle R reindex. No invalid-row result is claimed. The
main-mode ML-DSA-44 run is blocked by the consensus/profile constraint described
below and was not started after the initial argument-validation failure.

## Run identity and retained evidence

- Container/run: `pq8c` on `ao-bygg-01`,
  `/home/bitman360/pq-wallet-dev/20261218225334-b96832a2/w4-wp5-20261223T180613Z`.
- Current workdir: `work-mldsa65-rerun10` below that directory.
- Driver log: `mldsa65-rerun10.log`; markers:
  `rerun-mldsa65-rerun10-markers.log`.
- Evidence copy: `evidence/mldsa65-rerun10`; live evidence:
  `work-mldsa65-rerun10/runtime/evidence`.
- Fresh snapshot source: `snapshot-mldsa65-rerun10-source`; proof:
  `snapshot-mldsa65-rerun10.proof.json`. The proof covers 338 regular files and
  4,754,005,398 bytes. Every path, size and SHA-256 matches ACTIVE manifest
  `6b3e30921d3ab71615cd747e34f406b27a514dbc4087433518492fec9c4d24fd`.
- Driver commit recorded by the run:
  `6cf329b2240138be4dbe19b44fd0af261ec8ead1`.
- R is released commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`.
  Every agreement receipt below verifies ZIP SHA-256
  `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`,
  `scootercoind.exe` SHA-256
  `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`,
  and CLI SHA-256
  `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344`.
  In the tables, **R match** means all three exact values and
  `released_binary=true` were present in that row's receipt.
- P source/binary: `3f0c058ac7c53a03fbc7ccfa56ea755ac55439b0` and
  `a05bdb71b8d2c633ce610015b38f2c7b297fc15bd920ef113212771065c884ba`.
- The fake-clock scale is 2. **Fake seconds** below means the explicitly
  calculated accelerated-clock equivalent, `wall_seconds * 2`, not a separate
  wall-clock measurement. Tip times are exact block-header Unix times.

The restored R/P/Q nodes agreed at actual height 386497, best hash
`1663b0d863830caa7fd265f06150c23367ae08fe534e59b618f7a2cf28272dee`,
chainwork `000000000000000000000000000000000000000000000000000000005e9e9659`,
and UTXO hash `ca42974cf06c0e9264b33dc6d91e6ab55c77319886f35c7fb748e2271ddef79a`.
The stale snapshot metadata said height 386496 and hash
`eebe6bb7d9283e03e206e0a1286074c8ed5ea4446a5418add861099d12fa532e`.
The driver used the actual best-header time 1535088800 and recorded the
metadata difference before proceeding.

## ML-DSA-65 rows

All agreement rows compare R, P and Q on height, best hash, chainwork,
serialized UTXO hash, amount, transaction count and UTXO count.

| Row | Outcome | Wall s | Fake s | Tip time start -> end (delta) | Height / best hash | Chainwork | UTXO hash | R checksum |
|---|---|---:|---:|---|---|---|---|---|
| valid-pq | PASS | 5.933566 | 11.867131 | 1535089952 -> 1535091104 (1152) | 386500 / `c24205a701f5ca5c0bd468b9541d1eea496c8a6af4aa5d53a996db470e0dea75` | `000000000000000000000000000000000000000000000000000000005e9f1475` | `199a5d7435116baa40c233db78f8c3e5fd4dc43bd2dcf6a75abdf8d1042f9f09` | R match |
| wallets | PASS | 636.289241 | 1272.578481 | 1535091104 -> 1535091296 (192) | 386502 / `ce0c49f57b9cc4878a08c1daf6d91a3d45f255ba0b9241d5615f86c9977742c2` | `000000000000000000000000000000000000000000000000000000005e9f67d8` | `7f05b4eedd073ef5e1654c6b51030e3f124b6cf037ad9c9ac2fbd0d73e5fe7c1` | R match |
| r-stake | PASS | 1246.191616 | 2492.383232 | 1535091296 -> 1535092512 (1216) | 386503 / `2cdb9abb88e5efdac67924c2061d905a73fb635dca701aa0ee64630c8d90dbd8` | `000000000000000000000000000000000000000000000000000000005e9f9190` | `c896861edccdd3fef145fc911722643666cc6f97df66232432fcd68449686508` | R match |
| lifecycle | RUNNING | — | — | — | Plain restart agreed at 386503 / `2cdb9abb88e5efdac67924c2061d905a73fb635dca701aa0ee64630c8d90dbd8`; R reindex reached 32659 at the status timestamp | Final receipt pending | Final receipt pending | Reindex receipt pending |
| invalid-signature | NOT RUN | — | — | — | — | — | — | — |
| coinstake-output | NOT RUN | — | — | — | — | — | — | — |
| stake-input | NOT RUN | — | — | — | — | — | — | — |
| over-cap | NOT RUN | — | — | — | — | — | — | — |

The valid-PQ row funded native and wrapped outputs in transaction
`d62ec98946cabe8e06af7ff3a4118c2439d5b6a12275dde1e51ad6f4181d93d4`.
R made the expected non-consensus policy refusal
`non-mandatory-script-verify-flag (Witness version reserved for soft-fork upgrades)`
for spends `c21342c8a194549774311856ea396e559832ae2229e167eeb7c7c2a1d5f455bb`
and `3fc7b725eea6ed6a7eaa395897fc7ce2a82783d3099ec7dacdd78334036890ef`.
P relayed both; R then accepted their confirmed block and agreed on all fields.

The wallet row confirmed R->P transaction
`da0ecb9dd14245021a561ea1b2767ec2a27f7657a0a14dadf2d1f0a81a066b7e`
and R->R transaction
`1ecfda5e19e0abb49ee8b3e4a35d4875959ae646751e885cab8d5512a7715861`
in `c4c7b7a80372d065777d87a6bcf76a53b7251875cc1409993f226021a5e040cb`,
then P->R transaction
`88ce84b7662cb7146f27537d075cd84672c7b35016e7a8cf88c38be3bbcc371c`
in `ce0c49f57b9cc4878a08c1daf6d91a3d45f255ba0b9241d5615f86c9977742c2`.
This deliberate two-stage sequence avoids spending unconfirmed R->P funds.

R staked block 386503 on its first attempt with bits `1f0622e2`, 12 coinstake
outputs, and coinstake transaction
`b5310d045b5b7d19dd6ab01f5c5840e33733f6391cb550e4325cd25daaac9f42`.
The 678.465882-second staking interval is included in the row's 1246.191616
seconds; the remainder includes the required restarts and agreement checks.

Lifecycle has not completed, so reindex and fresh-R-sync-from-genesis-from-P-alone
durations are not yet measurements and must not be estimated as results. The
current R process has the intended one-shot `-reindex=1`; its log explicitly says
`Reindexing block file blk00000.dat...`. No invalid fixture has been delivered,
so there is no temporary-R-acceptance/reorg result to report.

## ML-DSA-44 main-mode status

The unused verified copy remains `snapshot-mldsa44`, with
`snapshot-mldsa44.proof.json` covering the same 338 files and 4,754,005,398 bytes
against the same ACTIVE manifest. `attempt1-mldsa44.log` stopped before starting
nodes with `ValueError: main parameters enable ML-DSA-65 only`.

This is a real constraint, not a missing test argument: main sets
`consensus.pqEnabledProfiles` to only `PQ_PROFILE_ID_MLDSA65` in
`src/chainparams.cpp:103-104`, and `ParsePqProfileArgs` rejects `-pqprofile` on
every non-regtest chain at `src/chainparams.cpp:461-478`. Reindex cannot change
that compiled profile mask. The task's file boundary permits test-driver changes
only, so producing main-mode ML-DSA-44 evidence would require a separately
approved flagged P build/profile change and a matching new ACTIVE fixture. A
regtest ML-DSA-44 rehearsal would not be released-R main-mode evidence and was
not substituted.

| Row | Outcome | Wall/fake time | Heights, hashes and receipt fields |
|---|---|---|---|
| valid-pq | BLOCKED / NOT RUN | — | Main profile mask enables ML-DSA-65 only |
| wallets | BLOCKED / NOT RUN | — | Same constraint |
| r-stake | BLOCKED / NOT RUN | — | Same constraint |
| lifecycle | BLOCKED / NOT RUN | — | Same constraint |
| invalid-signature | BLOCKED / NOT RUN | — | Same constraint |
| coinstake-output | BLOCKED / NOT RUN | — | Same constraint |
| stake-input | BLOCKED / NOT RUN | — | Same constraint |
| over-cap | BLOCKED / NOT RUN | — | Same constraint |

## R options and recorded reasons

The row receipts carry sanitized full argv and a reason for every option. The
common R settings are:

| Option | Recorded purpose |
|---|---|
| `-assumevalid=0` | Validate every script; do not use historical assume-valid. |
| `-checkpoints=0` | The private chain differs at historical checkpoint height 2. |
| `-minimumchainwork=0` | The private chain cannot reach the public historical work threshold. |
| `-dnsseed=0 -discover=0 -upnp=0 -listenonion=0 -onlynet=ipv4` | Disable public discovery, router changes, onion and non-IPv4 networking. |
| `-bind=127.0.0.1:39320 -port=39320` | Fixed non-default loopback P2P endpoint. |
| `-rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=39330` | Fixed loopback-only RPC endpoint. |
| `-connect=127.0.0.1:39321` | Exactly the intended private ring peer. |
| `-server=1 -listen=1` | RPC control and explicit private-ring listening only. |
| `-datadir=<WORK>/nodes/R -conf=<WORK>/nodes/R/scootercoin.conf` | Fresh private synthetic datadir and private RPC credentials. |
| `-keypool=16 -wallet= -fallbackfee=0.0001` | Bounded synthetic wallet operations only. |
| `-staking=0` or `-staking=1` | Exactly the selected wallet stakes; R is enabled only for the R-stake row. |
| `-par=1` | One validation worker on the shared machine. |
| `-txindex=1` | Chain and coinstake measurements. |
| `-persistmempool=0` | Do not retain synthetic mempool state. |
| `-printtoconsole=0 -logtimemicros=1` | Private debug logs with precise timing evidence. |
| `-debug=net -debug=validation -debug=bench -debug=mempoolrej -debug=coinstake` | Network, validation, timing, rejection and staking evidence. |
| Lifecycle only: `-reindex=1` | Revalidate the copied private chain and reproduce its UTXO state; removed after that one start. |

R and P/Q run with the same user-space fake clock at scale 2 for consistent
accelerated time. The fresh-R lifecycle role, when reached, uses fixed loopback
P2P/RPC ports 39323/39333 and P as its only outbound peer; that receipt is still
pending. No public peer, existing wallet, real chain datadir or non-synthetic key
is used.

## Defects found and fixed in this wave

| Attempt | Exact defect | Disposition |
|---|---|---|
| initial wrapper | Isolation failed because new namespace `lo` had no address/up state | Operational wrapper fix: `ip link set lo up` before the driver; retained in all subsequent wrappers. |
| rerun2 | Driver expected released R to expose `pqmldsa`, producing `KeyError: 'pqmldsa'` | `60ffe96`: exempt only released-old RPC profile reporting while retaining P/Q ACTIVE checks. |
| rerun3 | R's expected unknown-witness mempool policy refusal was treated as fatal | `60ffe96`: record the exact policy observation, relay via P, and still require R's confirmed-block agreement. |
| rerun4 / rerun8 | Q could not bind its fixed port after the slow block-index load; rerun8 console says `Unable to bind to 127.0.0.1:39322` | `11e848a930e34a00fb6326f00ac60c501086b516`: exclude 39300-39399 from the private namespace's ephemeral range and allow one 20-minute WP5 RPC-readiness wait. No start retries. Namespace smoke test left the container range unchanged. |
| rerun5 | Python/OpenSSL 3 lacked RIPEMD-160 while constructing historical MPoS P2PKH recipients | `60ffe96`: use the pinned C++ verification probe for HASH160; unit-covered known vector and malformed-output failure. |
| rerun6 | R, P and Q all rejected the valid-PQ synthetic block with `bad-stake-signature-verify`; MPoS outputs were appended after signing | `4c40ad990db257946f4a07a3d7d1aa41a47128a0`: re-sign after final outputs; unit test independently verifies ECDSA against the final coinstake. |
| rerun7 | Only aggregate row wall time was recorded; separate lifecycle reindex/fresh-sync times were unavailable | `042a0b1e57c72f0aa03c4a478e37fdc0ae64f027`: add wall/fake-equivalent and tip-time fields plus explicit lifecycle submeasurements. Rerun7 was intentionally stopped before any row and shut down cleanly. |
| rerun9 | P attempted its wallet return payment with `Insufficient funds` before R's payment confirmed | `6cf329b2240138be4dbe19b44fd0af261ec8ead1`: confirm R->P funding first, then P->R; unit test enforces the order. Rerun9 retained its independent valid-PQ PASS evidence. |
| ML-DSA-44 attempt | `ValueError: main parameters enable ML-DSA-65 only` | Not a rig defect to bypass. Main-mode run remains blocked pending an explicitly approved different flagged build/profile and fixture. |

The final driver version used for rerun10 passes 44 tests with
`python3 -B -m unittest test_postactivation test_activation` on Linux.
