# WP5 post-activation results (final)

Status: **FINAL — all eight ML-DSA-65 rows passed**. No single run carries all
eight rows. The canonical rows below deliberately come from rerun12, rerun17,
rerun19 and rerun20, each starting from a fresh copy of the same verified ACTIVE
snapshot. The driver commit is stated for every row; these are composable row
results, not a claim that one process executed the whole matrix without a rig
failure. The main-mode ML-DSA-44 run remains blocked by the consensus/profile
constraint described below.

## Run identity and retained evidence

The preserved run directory is `20261218225334-b96832a2`; WP5 is
`w4-wp5-20261223T180613Z` below it. These evidence aliases keep the tables
readable:

- **E12:** `work-mldsa65-rerun12/runtime/evidence/`; driver
  `1a13c29d1daa93fe41625416e389d669c32983f5` in `driver-commit-rerun12.txt`.
- **E17:** `work-mldsa65-rerun17/runtime/evidence/`; driver
  `29d390b7d5382b79d227c2e56f531db25ab891cc` in `driver-commit-rerun17.txt`.
- **E19:** `work-mldsa65-rerun19/runtime/evidence/`; driver
  `cfb90edf7c696936f80f0a7ae6cd7383fddc2071` in `driver-commit-rerun19.txt`.
- **E20:** `work-mldsa65-rerun20/runtime/evidence/`; driver
  `194b7b0c0a448e61be07ce78baa9f1523dea7e7c` in `driver-commit-rerun20.txt`.

For each canonical run, `snapshot-mldsa65-rerunN.proof.json` covers 338 regular
files and 4,754,005,398 bytes and states that every path, size and SHA-256 matches
ACTIVE manifest
`6b3e30921d3ab71615cd747e34f406b27a514dbc4087433518492fec9c4d24fd`.
Rerun17 and rerun20 also have `PROFILE mldsa65 EXIT 0` in
`rerun-mldsa65-rerun17-markers.log` and
`rerun-mldsa65-rerun20-markers.log`, respectively.

R is released commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`.
Every canonical row receipt has `released_binary=true` and the exact release ZIP
SHA-256 `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`,
`scootercoind.exe` SHA-256
`7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`, and CLI
SHA-256 `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344`.
In the tables, **R match** means those three values and the release flag were
verified in that row's `receipts.jsonl`. P and Q identify source
`3f0c058ac7c53a03fbc7ccfa56ea755ac55439b0` and daemon SHA-256
`a05bdb71b8d2c633ce610015b38f2c7b297fc15bd920ef113212771065c884ba`, built with
`--enable-pq-mainparams-schedule`.

The fake-clock scale is 2. **Fake seconds** means the explicitly calculated
accelerated-clock equivalent, `wall_seconds * 2`, not a separate wall-clock
measurement. Tip times are exact block-header Unix times. All agreement rows
compare R, P and Q on height, best hash, chainwork, serialized UTXO hash, amount,
transaction count and UTXO count. The fresh-sync agreement compares fresh R with
P, its only outbound peer; the subsequent restored-ring receipt again compares
R, P and Q.

At restoration, all nodes agreed at actual height 386497, best hash
`1663b0d863830caa7fd265f06150c23367ae08fe534e59b618f7a2cf28272dee`, chainwork
`000000000000000000000000000000000000000000000000000000005e9e9659`, and UTXO
hash `ca42974cf06c0e9264b33dc6d91e6ab55c77319886f35c7fb748e2271ddef79a`.
The stale snapshot metadata said height 386496 and hash
`eebe6bb7d9283e03e206e0a1286074c8ed5ea4446a5418add861099d12fa532e`.
`restored-tip.json` records the actual best-header time 1535088800 and the
metadata difference; the driver re-anchored from the actual header.

## Canonical ML-DSA-65 rows

The outcome, wall/fake durations and tip times come from each run's
`wp5-rows.jsonl`. Final height, best hash, chainwork and UTXO hash come from the
same run's `agreement.jsonl`; R match comes from its `receipts.jsonl`.

| Row | Canonical run / driver | Outcome | Wall s | Fake s | Tip time start -> end (delta) | Final height / best hash | Chainwork | UTXO hash | R checksum |
|---|---|---|---:|---:|---|---|---|---|---|
| valid-pq | rerun12 / `1a13c29` | PASS | 578.384111 | 1156.768221 | 1535089936 -> 1535091264 (1328) | 386499 / `e816637ec66099be5ba08139d492f7dc8ed6b2d361165cb562c50aa47c0cf619` | `000000000000000000000000000000000000000000000000000000005e9eea7d` | `5a258bc9533246ffba334021ce469c733c548c6a5fc5a1080dadfb4e10dcbc86` | R match |
| wallets | rerun12 / `1a13c29` | PASS | 642.315361 | 1284.630722 | 1535091264 -> 1535093824 (2560) | 386501 / `e45ea6ff3e8cd93b3038743792120762fa581dd2537bd141758535c4c8fdf73a` | `000000000000000000000000000000000000000000000000000000005e9f3d5c` | `90fa0ba74cf1a316dceb2e68fdf8543d39c004ecc9e08163a499a2f08e3d6901` | R match |
| r-stake | rerun12 / `1a13c29` | PASS | 1220.594055 | 2441.188110 | 1535093824 -> 1535094992 (1168) | 386502 / `2da69c5c8a93e1f2311eac13b9409feffbb662f0f2495367902c5ec1fc9c7b98` | `000000000000000000000000000000000000000000000000000000005e9f665a` | `c19d746e9695977e119f5c625284732436c8e432f0bd376f0f4863cf4749e243` | R match |
| lifecycle | rerun17 / `29d390b`, EXIT 0 | PASS | 5643.768109 | 11287.536219 | 1535088800 -> 1535088800 (0) | 386497 / `1663b0d863830caa7fd265f06150c23367ae08fe534e59b618f7a2cf28272dee` | `000000000000000000000000000000000000000000000000000000005e9e9659` | `ca42974cf06c0e9264b33dc6d91e6ab55c77319886f35c7fb748e2271ddef79a` | R match |
| invalid-signature | rerun19 / `cfb90ed` | PASS | 394.415362 | 788.830724 | 1535089936 -> 1535091840 (1904) | 386500 / `4ff90dcf1c3c1f4ccef1f26436605874d8920942013be73e17c17fda92465e6c` | `000000000000000000000000000000000000000000000000000000005e9f13f3` | `37ac34f0b0bc2b88ac861d71f008c7cbb9053b293665604695205c56f12b2055` | R match |
| coinstake-output | rerun19 / `cfb90ed` | PASS | 103.894396 | 207.788792 | 1535091840 -> 1535092048 (208) | 386502 / `39e6bcb4ca0bbc2bce18301da6965c306cb0796a177dd136c881d4d5751091bd` | `000000000000000000000000000000000000000000000000000000005e9f66f5` | `9a86f1ad9e21e7433eb5fb6a2f1433a70137ab06de7f1b7c471aa8d070edeec8` | R match |
| stake-input | rerun20 / `194b7b0`, EXIT 0 | PASS | 47.777507 | 95.555015 | 1535089920 -> 1535091152 (1232) | 386500 / `f546d13f55594ebef1c1425381e09b6b28321214733718c0d89b65cd8098fbee` | `000000000000000000000000000000000000000000000000000000005e9f1427` | `fbc85f8af3b1552bd1e7934a1ae0a1e79af2da7c2d34b5f7d26c31e983ad457d` | R match |
| over-cap | rerun20 / `194b7b0`, EXIT 0 | PASS | 65.072152 | 130.144303 | 1535091152 -> 1535091280 (128) | 386502 / `ae9d85bb82bc997feddfe089ff84ef146cd020b62f18c9af52e303330cb2b828` | `000000000000000000000000000000000000000000000000000000005e9f6788` | `b6c6f75ca0e06010ebfa7772c4263c81ea64a8c6beb192133209b2daa2a65ffb` | R match |

Evidence by row: rerun12 `row-1-valid-pq`, `row-2-wallets` and `row-3-r-stake`;
rerun17 `row-4-plain-restart`, `row-4-reindex`, `row-4-fresh-sync` and
`row-4-restored-ring`; rerun19 `row-5-invalid-signature` and
`row-5-coinstake-output`; rerun20 `row-5-stake-input` and `row-5-over-cap`.

### Valid spends, wallets and R staking

The valid-PQ row funded native and wrapped outputs in transaction
`eafe7e1789168bd8928d0d728278c4b34debe11ae7b99fa4859db39620567fec`.
R made the expected non-consensus policy refusal
`non-mandatory-script-verify-flag (Witness version reserved for soft-fork upgrades)`
for spends `091237b816cbc7023ff1e420ccd5f3ef350ff7ce11285573c69a68f9b9894886`
and `c25d05a752244fcf6149226e866055166ff8b16bf27cfe8bff4a616bf926e1ed`.
P relayed both; R then accepted their confirmed block and agreed on all fields.
See E12 `policy-observations.jsonl` and `wp5-rows.jsonl`.

The wallet row confirmed R->P transaction
`21fb994efbb3badb1873a982ca9dce905c75c1d70d67057629799855effd2b63`
and R->R transaction
`e38352ffffe56667623032f9ba5a1724d4a272fb02ddf7d3e2a6e76947204414`,
then P->R transaction
`a56214a31a568158fc756b1abb9ab8145ed6be49b29f7303933910a574273c27`.
The two confirming blocks were
`565899790182284b5b1296619ebd92900ea8f76f17a3307cb1061fde80d3af34`
and final tip `e45ea6ff...f73a`. The two-stage sequence avoids spending
unconfirmed R->P funds. These are classical wallet payments, not PQ wallet-RPC
or PQ-signature creation by R.

R staked block 386502 on its first attempt with bits `1f063eb5`, 12 coinstake
outputs, and coinstake transaction
`a2446a56d3ea8b04b3afcfc22b8e2b9278d5c9b741da947b79288e46e9ba3d42`.
The 649.365701-second staking interval is included in the row's 1220.594055
seconds; the remainder includes required restarts and agreement checks. P and Q
reported PQ ACTIVE before and after the block. See E12 `pos.jsonl` and
`wp5-rows.jsonl`.

### Lifecycle sub-measurements

All values below are from E17 `wp5-rows.jsonl`; the corresponding agreement and
identity receipts are in E17 `agreement.jsonl` and `receipts.jsonl`.

| Sub-measurement | Wall s | Fake s | IBD-clear delay after tip, wall/fake s | Result |
|---|---:|---:|---|---|
| Plain R/P/Q restart | 568.882198 | 1137.764397 | R 0/0; P 0/0; Q 0/0 | Same ACTIVE state at 386497 and full seven-field agreement. |
| R one-shot `-reindex=1` | 2751.968719 | 5503.937438 | R 0/0; P 0/0; Q 0/0 | Reproduced best hash, chainwork, serialized UTXO hash, amount and counts. |
| Fresh R sync from genesis from P alone | 1728.437173 | 3456.874346 | P 0/0; fresh R 0/0 | Fresh datadir was absent before start; fresh R reached 386497, left IBD and matched P on all seven fields. |
| Restore original R/P/Q ring | included in aggregate | included in aggregate | R 0/0; P 0/0; Q 0/0 | `row-4-restored-ring` restored full agreement at the same tip. |

The fresh/reindex states both record total amount 61974550.0, 387793 transactions
and 390642 UTXOs in addition to the common hash fields in the canonical table.
The aggregate lifecycle row also includes stops, starts, role switches, cleanup
and receipts, so it is not presented as the sum of only the three timings.

### Invalid fixtures: exact node behavior and final agreement

For every row, P and Q rejected the invalid block, marked it `invalid`, and kept
their previous best hash. R temporarily made the same legacy-valid block its
active tip. Two valid P repair blocks then reorganized R to P's valid chain; R
retained the invalid block as `valid-fork`, not `invalid`. Thus these rows prove
upgraded-node rejection and old-node temporary acceptance/reorg, not native PQ
rule enforcement by released R.

| Row | Invalid height / hash | Exact P/Q rejection | P/Q best hash before and after rejection | R temporary acceptance and reorganization | Evidence |
|---|---|---|---|---|---|
| invalid-signature | 386499 / `7a44ece5b7000941fc1de44275bfae752a98c40cfe086fabcaa7bb6a1f61f8c3` | Both logged `mandatory-script-verify-flag-failed (PQ signature verification failed)` and marked the block `invalid`. | `d4b443b193b90631672d2ea21190af375de9b890d7d6cf15a3981550873efa6a` (unchanged) | R's active tip became the invalid hash; after two repairs R and P both used final tip `4ff90dcf...e6c`, with the invalid hash retained as `valid-fork`. Final agreement: 386500, chainwork `...5e9f13f3`, UTXO `37ac34f0...2055`. | E19 `invalid-blocks.jsonl`, P/Q `debug.log`, `agreement.jsonl`, `receipts.jsonl`; `mldsa65-rerun19.log`. |
| coinstake-output | 386501 / `bce91a412d01a82364d54d28f3d2d9e5739166e26f13441bad4d12ad94079fb1` | Both logged `bad-pqmldsa-coinstake-output` and marked the block `invalid`. | `4ff90dcf1c3c1f4ccef1f26436605874d8920942013be73e17c17fda92465e6c` (unchanged) | R's active tip became the invalid hash; after two repairs R and P both used final tip `39e6bcb4...91bd`, with the invalid hash retained as `valid-fork`. Final agreement: 386502, chainwork `...5e9f66f5`, UTXO `9a86f1ad...dec8`. | E19 `invalid-blocks.jsonl`, P/Q `debug.log`, `agreement.jsonl`, `receipts.jsonl`; `mldsa65-rerun19.log`. |
| stake-input | 386499 / `9b5876662251d2727338a96f7f1d07ce576c83884e785027ef9aeae03cdaf95d` | Both logged `bad-pqmldsa-coinstake-input` and marked the block `invalid`. The extra PQ input was validly signed, isolating this rule from a script-signature failure. | `7c02b909432bfccbc457a8c620fff2f45afb23e9b5793a75afdbb2df6ce06c66` (unchanged) | R's active tip became the invalid hash; the reorganisation receipt records R=P=`f546d13f...fbee` and invalid status `valid-fork`. Final agreement: 386500, chainwork `...5e9f1427`, UTXO `fbc85f8a...457d`. | E20 `invalid-blocks.jsonl`, `rejections.jsonl`, `agreement.jsonl`, `receipts.jsonl`. |
| over-cap | 386501 / `35e36f021135cadb8a991889f11eba3dea16c11e9d29df5b6adefb6f0deb78fc` | Both logged `bad-pqcap-weight` and marked the block `invalid`. The main fixed weight limit is 400000 WU; no cap override was used. | `f546d13f55594ebef1c1425381e09b6b28321214733718c0d89b65cd8098fbee` (unchanged) | R's active tip became the invalid hash; the reorganisation receipt records R=P=`ae9d85bb...b828` and invalid status `valid-fork`. Final agreement: 386502, chainwork `...5e9f6788`, UTXO `b6c6f75c...5ffb`. | E20 `invalid-blocks.jsonl`, `rejections.jsonl`, `agreement.jsonl`, `receipts.jsonl`. |

The exact full final hashes, chainwork and UTXO hashes are in the canonical table;
abbreviations in the invalid-behavior table are only for readability.

## Independent repeat rows

These are additional passing row receipts, not substitutes for the canonical
state values above. Each row is in that rerun's `wp5-rows.jsonl`.

| Row | Repeat run / driver | Wall s | Fake s | Outcome |
|---|---|---:|---:|---|
| valid-pq | rerun10 / `6cf329b` | 5.933566 | 11.867131 | PASS |
| valid-pq | rerun11 / `1b29a82` | 6.087035 | 12.174070 | PASS |
| wallets | rerun10 / `6cf329b` | 636.289241 | 1272.578481 | PASS |
| wallets | rerun11 / `1b29a82` | 636.755996 | 1273.511992 | PASS |
| r-stake | rerun10 / `6cf329b` | 1246.191616 | 2492.383232 | PASS |
| r-stake | rerun11 / `1b29a82` | 1225.593098 | 2451.186196 | PASS |
| invalid-signature | rerun16 / `29d390b` | 13.098039 | 26.196078 | PASS |

Lifecycle sub-steps also passed in rerun11, rerun12 and rerun15 before those
runs encountered later setup defects. They are not combined into a second
lifecycle aggregate receipt. Coinstake-output, stake-input and over-cap have no
additional passing repeat claimed here.

## ML-DSA-44 main-mode status

The unused verified copy remains `snapshot-mldsa44`, with
`snapshot-mldsa44.proof.json` covering the same 338 files and 4,754,005,398 bytes
against the same ACTIVE manifest. `attempt1-mldsa44.log` stopped before starting
nodes with `ValueError: main parameters enable ML-DSA-65 only`.

This is a real constraint, not a missing test argument: main sets
`consensus.pqEnabledProfiles` to only `PQ_PROFILE_ID_MLDSA65` in
`src/chainparams.cpp:103-104`, and `ParsePqProfileArgs` rejects `-pqprofile` on
every non-regtest chain at `src/chainparams.cpp:461-478`. Reindex cannot change
that compiled profile mask. Producing main-mode ML-DSA-44 evidence would require
a separately approved flagged P build/profile change and a matching new ACTIVE
fixture. A regtest ML-DSA-44 rehearsal would not be released-R main-mode evidence
and was not substituted.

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
common WP5 R settings are:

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
accelerated time. The fresh-R lifecycle role uses fixed loopback P2P/RPC ports
39323/39333 and P as its only outbound peer. No public peer, existing wallet,
real chain datadir or non-synthetic key is used.

## Defects found and fixed in this wave

All entries below were rig/setup defects. None was an R consensus rejection of a
planned valid row. Failed attempts were stopped cleanly and were not used to
manufacture a passing canonical receipt.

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
| rerun10 | Immediate agreement after R reindex failed while R was still in IBD at height 66202; `mldsa65-rerun10.log` ends `AgreementError: a WP5 node is still in IBD` | `1b29a82`: wait for IBD clearance after WP5 chain sync, then re-read and compare every field. The preceding valid-PQ, wallet and R-stake rows remain passing evidence. |
| rerun11 | Restored ring was still in IBD after restart despite the already-complete reindex/fresh-sync rows; the log ends with the same fail-closed IBD error | `1a13c29`: wait for IBD clearance at WP5 agreements, including the ring-connected receipt, without hiding a state mismatch. The preceding rows remain passing evidence. |
| rerun12 | After fresh sync, the shared fake clock had outrun R's 12000-second maximum tip age; final R state at 386502 remained IBD | `87ae8bd`: re-anchor WP5 clocks before restored-chain restarts and retain exact clock anchors. Rerun12 remains canonical only for its three completed pre-lifecycle rows. |
| rerun13 | Re-anchoring read R while R was still reindexing, leaving the selected tip outside R's maximum tip age | `6b1c2ef`: anchor restarts from the last agreed tip rather than a reindexing node. |
| rerun14 | The clock moved behind a newer stopped-node tip; R VerifyDB logged `CheckBlock() : block timestamp too far in the future` at 386498 and exited 1 | `95b0c6c`: derive restart anchors from stopped node tips and median-time floors. This was startup state validation after a bad test clock, not a submitted valid-row rejection. |
| rerun15 | The stop-clock floor left the restored-ring tip age at 11221 seconds and P remained in IBD | `29d390b`: anchor at the newest stopped tip plus margin. Lifecycle was then rerun to EXIT 0 in rerun17. |
| rerun16 | A repair block could be ahead of the shared clock, producing `time-too-new`; the subsequent repair lookup failed | `6519b05`: keep repair blocks behind the shared clock and require P's repair acceptance. Rerun16's independent invalid-signature PASS is retained as a repeat. |
| rerun18 | Repair reused the invalid block's stake prevout/time; R logged `duplicate proof-of-stake` | `cfb90ed`: select a distinct proof-of-stake pair for the second repair and retain all stake-pair markers. |
| rerun19 | Q's rejection was inferred from a disconnected harness connection even though Q logged `bad-pqmldsa-coinstake-input`; the driver raised `Q did not reject ...` | `194b7b0`: prove rejection from `getchaintips`, unchanged best hash and exact node debug text, never from P2P disconnection. Rerun19 remains canonical for its two already-passing invalid rows. |
| ML-DSA-44 attempt | `ValueError: main parameters enable ML-DSA-65 only` | Not a rig defect to bypass. Main-mode run remains blocked pending an explicitly approved different flagged build/profile and fixture. |

The rerun10 driver passed 44 tests with
`python3 -B -m unittest test_postactivation test_activation` on Linux. Later
fixes are identified by their own commits above; no new node run was performed
for this documentation finalization.

## Proof limits

These are private, synthetic, isolated main-parameter measurements. They do not
schedule or approve activation on any public network and do not measure public
mainnet block time, real stake weight, client distribution or public relay. The
`powlimit` construction and its proof limits are documented in
[MEASUREMENTS.md](MEASUREMENTS.md); the wave/state matrix is in
[MATRIX.md](MATRIX.md).
