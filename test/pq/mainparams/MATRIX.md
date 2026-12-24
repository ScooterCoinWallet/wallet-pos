# Released-binary private main-parameter matrix

Status: **FINAL for the ML-DSA-65 rows listed here**. This matrix combines the
committed source audit and wave receipts with the canonical WP5 row receipts in
[WP5_RESULTS.md](WP5_RESULTS.md). It does not imply that one WP5 process completed
all eight rows: the canonical rows come from rerun12, rerun17, rerun19 and
rerun20, with the driver commit named on each row.

## Scope and isolation

The experiment used a **fresh, private, isolated chain with released main-chain
parameters**, synthetic keys and fresh synthetic datadirs. Nodes ran in new user,
network, mount and PID namespaces with only loopback, no route, and an
expected-failure connection to a documentation-only external address. Discovery,
external address discovery, UPnP, onion and non-IPv4 networking were disabled;
only the intended fixed loopback peers were allowed. Isolation and peer checks
surrounded starts/restarts and cleanup. No existing wallet, public chain datadir,
public peer or non-synthetic key was used.

This is not a public-network runner. **Nothing here schedules, approves or
measures activation on any public network.** Real mainnet block time, real stake
weight, client distribution and public relay behavior were not measured. The
regtest rehearsals cited in [README.md](README.md) are driver/P-only controls and
are not released-R main-parameter evidence.

Evidence remains outside this public repository. References below are relative
to preserved run directory `20261218225334-b96832a2`; no private host path or RPC
credential is included. Principal wave directories are:

- **W1:** `longrun/`; close receipt `receipt-385021-w1.json` and reconciliation
  files `w1-reconciliation.md`, `w1-reconciliation.json` and
  `longrun/evidence/blocks.reconciled.jsonl`.
- **W2:** `w2-wp3c-20261223041751/`; final runtime evidence below
  `wp3c-final/runtime/evidence/` and snapshot `snapshot-385132-wp3c-final`.
- **W3:** `w3-wp4-20261223074347/`; principally `evidence/agreement.jsonl`,
  `evidence/receipts.jsonl`, `evidence/pos.jsonl`, `evidence/window-audits.jsonl`
  and `snapshot-386496-active`.
- **W4:** `w4-wp5-20261223T180613Z/`; each canonical row's
  `work-mldsa65-rerunN/runtime/evidence/` contains `wp5-rows.jsonl`,
  `agreement.jsonl` and `receipts.jsonl`, plus the row-specific files named
  below.

## Roles and binary identities

All digests are SHA-256. R is the only authority for released-binary claims.

| Role | Binary identity | Source and configuration |
|---|---|---|
| **R**, released Windows daemon under headless user-space Wine | ZIP `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`; `scootercoind.exe` `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`; `scootercoin-cli.exe` `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344` | Release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`; no source, asset, parameter or consensus change. Every canonical WP5 row receipt has these values and `released_binary=true`. |
| **R-src**, native Linux release-source control | Daemon `3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935` | Same release commit. Diagnostic fresh-sync control only; not a substitute for R and not a WP5 role. |
| **P**, flagged pq-wallet-dev producer/validator | Daemon `a05bdb71b8d2c633ce610015b38f2c7b297fc15bd920ef113212771065c884ba`; CLI `ee318e323883f436cf8f84182cecc97eaef6c597c26fd788d5aa36731e2e954c` | Source `3f0c058ac7c53a03fbc7ccfa56ea755ac55439b0`; built with `--enable-pq-mainparams-schedule`; version/user-agent marker `pqmainsched`. This flagged private build was never published as a release. |
| **Q**, second independent P validation instance | Same daemon and CLI digests as P | Same source and build option; separate synthetic datadir and process. Q never stakes and adds a second upgraded-validator observation, not a second binary implementation. |

Main enables only ML-DSA-65. The fixed PQ cap is 400000 WU; the main schedule
uses bit 3, a 576-block window and threshold 432. Last PoW is 385021, first PoS
is 385022, LOCKED_IN is since 385920 and ACTIVE is since 386496. See
[PARAMETER_AUDIT.md](PARAMETER_AUDIT.md) and
[POS_ACTIVATION.md](POS_ACTIVATION.md) for the source derivation.

## The deliberate powLimit deviation

Every PoW header in the long-run chain used compact bits `1f0fffff`, the compact
encoding of main `powLimit`
`000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`, rather than
`GetNextWorkRequired`. This is an explicit measurement shortcut, not the intended
retarget schedule and not a parameter change to R.

It is consensus-valid under the released main rules actually measured: the
contextual retarget-equality comparisons are commented out at release
`src/validation.cpp:3865-3866` and `4012-4013`, while `CheckProofOfWork` still
requires a valid nonzero, nonoverflowing target no greater than `powLimit` and a
Scrypt digest meeting that target (`src/pow.cpp:159-175`). pq-wallet-dev has the
same omissions at `src/validation.cpp:4292-4293` and `4439-4440` and the same
range check. Every block row, receipt and snapshot names `powlimit` and the
deviation. These results therefore do **not** prove intended retarget-schedule
enforcement. The source audit and both full-chain projections are in
[MEASUREMENTS.md](MEASUREMENTS.md).

## Non-default R options and recorded reasons

Receipts carry sanitized full argv and `option_reasons`. The common WP5 values
are listed individually here; earlier waves use the same purposes with their
wave-specific fixed ports. No `-maxtipage`, version-bits, block-version,
emergency-staking, PQ-profile or PQ-cap override was used on main parameters.

| Option | Recorded reason |
|---|---|
| `-assumevalid=0` | Validate every script; the historical assume-valid hash must not skip this private history. |
| `-checkpoints=0` | The private block at hard-coded historical checkpoint height 2 differs from the public historical hash. This does not disable the separate synchronized-checkpoint call. |
| `-minimumchainwork=0` | A short private chain cannot reach the public historical work threshold; without this, an otherwise valid recent chain remains in IBD. |
| `-dnsseed=0` | Disable DNS public-peer discovery. |
| `-discover=0` | Disable external address discovery. |
| `-upnp=0` | Do not request router changes. |
| `-listenonion=0` | Disable onion listening. |
| `-onlynet=ipv4` | Restrict the already isolated ring to IPv4 loopback. |
| `-bind=127.0.0.1:39320 -port=39320` | WP5 R's fixed non-default loopback P2P endpoint. W2 uses 39200 and W1 uses its documented fixed private ports. |
| `-rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=39330` | WP5 R's loopback-only RPC endpoint and loopback-only RPC client permission. |
| `-connect=127.0.0.1:39321` | WP5 R connects only to P in the intended private ring. |
| `-server=1` | Enable RPC control for the driver. |
| `-listen=1` | Listen only on the explicit private-ring bind. |
| `-datadir=<WORK>/nodes/R -conf=<WORK>/nodes/R/scootercoin.conf` | Fresh private synthetic datadir and configuration containing private RPC credentials. |
| `-keypool=16` | Bound the synthetic wallet keypool. |
| `-wallet=` | Select only the fresh synthetic default wallet. |
| `-fallbackfee=0.0001` | Deterministic bounded synthetic wallet payments. |
| `-staking=0` or `-staking=1` | Exactly one selected wallet stakes; R is enabled only for the R-stake phase. |
| `-par=1` | One script-validation worker on the shared machine. |
| `-txindex=1` | Support chain and coinstake measurements. |
| `-persistmempool=0` | Do not retain the synthetic mempool across restarts. |
| `-printtoconsole=0` | Keep diagnostics in private debug logs rather than public console output. |
| `-logtimemicros=1` | Retain precise timing evidence. |
| `-debug=net -debug=validation -debug=bench -debug=mempoolrej -debug=coinstake` | Retain network, validation, timing, rejection and staking evidence. |
| Lifecycle R only: `-reindex=1` | Revalidate the copied private chain and reproduce its UTXO state; removed after that one start. |
| PoW mining/resume only: startup `-mocktime=1477265354 + target_height * 150 + 16` | Keep the deterministic private PoW tip recent without RPC `setmocktime`, which is regtest-only. WP3c/WP4/WP5 instead use the shared user-space fake clock. |

During WP5 lifecycle fresh R uses fixed loopback P2P/RPC ports 39323/39333, a
fresh R datadir and P as its only outbound peer. It starts at genesis. The other
non-default options and their reasons remain as above. Fake time at scale 2 is
identical for R's Wine process tree, P and Q. **Fake seconds** below are the
receipt's calculated `wall_seconds * 2`, not an independent wall measurement.
Tip times are exact block-header Unix times.

## W1 evidence reconciliation

The original evidence files were not modified. Reconciled files were written
separately; see `w1-reconciliation.md` and `w1-reconciliation.json`.

- **(a) Missing block rows:** original `blocks.jsonl` had 382518 unique rows.
  `blocks.reconciled.jsonl` has exactly one row for every height 1-385021
  (385021 rows). Heights 1-2500 came from the initial snapshot; genuinely
  unlogged heights 37372, 41682 and 93334 were reconstructed from the
  authoritative restored chain. No alternate input supplied those gaps.
  Original SHA-256 is
  `bd9483a955513a48d3338185b896778a6fcf2de7f6c88caf1d0959ccdc5cd351`;
  reconciled SHA-256 is
  `d7c5aa13b3b48bf18d4c710f510029928e885fc6e75049bf973bd671ff741f17`.
- **(b) Interleaved receipt row 1619:** each original receipt file had 1971
  physical rows and one invalid JSON row. The exact raw bytes were preserved;
  each reconciled file has 1970 valid JSON rows. The private row's complete
  `longrun-start` object was recoverable, but the public
  `longrun-height-302000` object was not safely recoverable and no speculative
  replacement was inserted.
- **(c) Re-mined 300001-307132:** all 7132 final re-mined rows match the
  authoritative final chain. For the 7079 overlapping pre-cut rows
  (300001-307079), hashes, header times, bits, nonces and PoW hashes all match;
  there is no divergent chain. The remaining 53 rows had no pre-cut counterpart.
  Deterministic reconstruction from the persisted seed and fixed schedule
  explains the identical blocks.

## Wave and state-change matrix

An agreement receipt compares height, best hash, chainwork, serialized UTXO hash,
amount, transaction count and UTXO count. “Full agreement” below means all seven
fields match for the named roles. A hash/value abbreviated in prose is written
in full in the cited receipt; the WP5 table retains the full final values.

| Wave / state change | Outcome and measured wall / fake time | Exact chain state | Evidence / receipt | What it proves; what it does not prove |
|---|---|---|---|---|
| **W1 last PoW, 385021** | PASS; clean R/P stop and snapshot. No single canonical whole-wave wall time or fake-clock time is claimed; this PoW phase used startup mock time, not the later shared fake clock. | R=P: height 385021; best `3d0b7ef1a933052294fd97a12a3569f844e9346f97714ed5a017fd0af6897a95`; chainwork `000000000000000000000000000000000000000000000000000000005e0fd010`; UTXO `324855a45ade585a7e9bcbb88c4c9e9975b7c13553386ad0806bd14fcb72177a`; amount 61753150.0; 385021 transactions and UTXOs. | `receipt-385021-w1.json`; `longrun/evidence/agreement.jsonl` row 140; reconciliation (a)/(b)/(c) above. | Proves released R validated this private powLimit PoW history and agreed with flagged P through last PoW. Does not prove intended retargeting, PoS, PQ activation, public-network behavior or an unchanged original evidence log. |
| **W2 first R PoS, 385022** | PASS. Driver start to accepted block: 1130.679767775 / 2261.359535550 s; role-switch-inclusive staking call: 576.379014674 / 1152.758029348 s. | R=P=Q: best `6ca0ee6d0b1e57c08a475e3760c41163eac6f4fc840687437524317108555f88`; chainwork `000000000000000000000000000000000000000000000000000000005e0fe010`; UTXO `27c8dfd3243d27d204ed10b3c2723d92f229a5417bcd0f196933691f35b43266`. | W2 `agreement.jsonl` `first-pos-r`; `receipts.jsonl`; `pos.jsonl`; [POS_ACTIVATION.md](POS_ACTIVATION.md). | Proves R's wallet produced the first private PoS block and upgraded P/Q accepted it. Does not prove PQ ACTIVE, real stake weight or public block timing. |
| **W2 first P PoS, 385122** | PASS. Role-switch-inclusive staking call: 501.940704404 / 1003.881408808 s. Driver start to block: approximately 8754.7 / 17509.4 s, reconstructed as documented. | Height 385122; best `5f92381eb5287675fde9c8a919a4937f77b2472e9afefc28f0dde7f1135b1602`; version `0x20000008`. R, P and Q propagation checks accepted the same height/hash. A dedicated agreement receipt was lost to the documented off-by-one trigger, so no separate chainwork/UTXO value is claimed at this height. | W2 `pos.jsonl`, `harness.log`, `status.json`; the explicit receipt limitation in [POS_ACTIVATION.md](POS_ACTIVATION.md). | Proves flagged P staked and R accepted its signalled PoS block. Does not provide a standalone seven-field receipt at 385122 or prove PQ ACTIVE. |
| **W2 first MPoS candidate, 385132** | PASS; no separate whole-row wall/fake duration is claimed. | R=P=Q: best `7e503295c59690383ea6e99ca5269f4e2c40c7f340c5a22c62adf1317c7ff793`; chainwork `000000000000000000000000000000000000000000000000000000005e16c0a7`; UTXO `0a12ccbc01f445a54f3eb871b88f6ea88d0af6f838d730fca28955b076aef880`; R coinstake had 11 outputs. | W2 `agreement.jsonl` `first-mpos-r`; `receipts.jsonl`; `pos.jsonl`. | Proves R constructed the main-height MPoS payout shape and P/Q validated it. Does not prove post-PQ-active behavior. |
| **W2 WP3c complete / actual 385133** | PASS. Complete WP3c: 9471.573382138 / 18943.146764276 s, including final validation, shutdown and snapshot. | R=P=Q: best `2d9c988b9b1e3d7e7bcf11e07c5ce786b1b7aecdf11ffae01fd2080ab120b808`; chainwork `000000000000000000000000000000000000000000000000000000005e16d0ae`; UTXO `19a57303fcacb3e4cb8b342ba1218ca51b0239aa49ce891182c1fba6a9358849`. | W2 `agreement.jsonl` `wp3c-complete`; snapshot manifest SHA-256 `7110b56db243bfcd71fdcebaf9cdb325697c71ecf871e34b50ce658c7ae9bc1a`. | Proves clean handoff state for WP4. Does not hide the extra block beyond the directory name 385132; consumers must use snapshot metadata/actual headers. |
| **W3 LOCKED_IN observed at tip 385919; since 385920** | PASS; 576/576 signals in 385344-385919 against threshold 432. Start to milestone: 25217.615869 / 50435.231739 s. Cumulative staking calls: 20852.499525 / 41704.999049 s. | R=P=Q: best `713fa334a9c6a008c20933e28b3d4db88dc0ea15f53022dda82a984a9f25adbb`; chainwork `000000000000000000000000000000000000000000000000000000005e52c71f`; UTXO `dc978752cd1791e5268b38ca12d24395fbf6e459cbeaad48232214266fbb4a24`. | W3 `agreement.jsonl` and `receipts.jsonl` `locked-in`; `window-audits.jsonl`; [POS_ACTIVATION.md](POS_ACTIVATION.md). | Proves the flagged private schedule locked in and released R accepted every block. R does not report the PQ deployment; this is not public activation approval or timing. |
| **W3 ACTIVE observed at tip 386495; since 386496** | PASS. Start to milestone: 31344.478892 / 62688.957784 s. Cumulative staking calls: 25944.271596 / 51888.543192 s. | R=P=Q: best `60eb3e663462c4da6215a637d0b3f55e1d3b1b5d5e3d7b20b2ce21456bd2400e`; chainwork `000000000000000000000000000000000000000000000000000000005e9e41c4`; UTXO `075a0272bd14f8b685bfeccb564edcb49d487f934ccbf041087f9fa7dd5d085f`. | W3 `agreement.jsonl` and `receipts.jsonl` `active-before-first-active-block`; `window-audits.jsonl`. | Proves P/Q observed ACTIVE and R remained in full agreement. Does not yet exercise a block produced under the first ACTIVE height. |
| **W3 first ACTIVE-rules block, 386496** | PASS. Start to final snapshot: 32867.605928 / 65735.211856 s. Cumulative staking calls: 26455.360083 / 52910.720167 s. | R=P=Q: best `eebe6bb7d9283e03e206e0a1286074c8ed5ea4446a5418add861099d12fa532e`; chainwork `000000000000000000000000000000000000000000000000000000005e9e6c2e`; UTXO `743c7fb89c0a156d79f35f284d60519a80db616d9a17da425c2428463574eb78`. | W3 `agreement.jsonl` and `receipts.jsonl` `active-first-block`; `pos.jsonl`; `snapshot-386496-active`. Manifest SHA-256 `6b3e30921d3ab71615cd747e34f406b27a514dbc4087433518492fec9c4d24fd`. | Proves R accepted the first private ACTIVE block and P/Q agreed. Does not measure public activation or remove the documented later-386497 bookkeeping caveat. |

## WP5 post-activation matrix

Each canonical run started from a fresh copy verified against the same ACTIVE
manifest. Its `snapshot-mldsa65-rerunN.proof.json` covers 338 regular files and
4754005398 bytes and records an exact path/size/SHA-256 match. The final state
columns below are from `agreement.jsonl`; timing is from `wp5-rows.jsonl`; R
checksum verification is from `receipts.jsonl`.

| WP5 row | Run / driver; wall / fake s; tip start -> end | Final height / best hash / chainwork / UTXO hash | Evidence | What it proves; what it does not prove |
|---|---|---|---|---|
| **valid-pq — PASS** | rerun12 / `1a13c29`; 578.384111 / 1156.768221 s; 1535089936 -> 1535091264 (delta 1328). | 386499 / `e816637ec66099be5ba08139d492f7dc8ed6b2d361165cb562c50aa47c0cf619` / `000000000000000000000000000000000000000000000000000000005e9eea7d` / `5a258bc9533246ffba334021ce469c733c548c6a5fc5a1080dadfb4e10dcbc86`. | rerun12 `wp5-rows.jsonl`, `agreement.jsonl` `row-1-valid-pq`, `receipts.jsonl`, `policy-observations.jsonl`. | Proves native/wrapped PQ spends confirmed and all nodes agreed. R first made the expected unknown-witness **policy** refusal and P relayed the spends; this does not prove R PQ signing or PQ mempool relay. |
| **wallets — PASS** | rerun12 / `1a13c29`; 642.315361 / 1284.630722 s; 1535091264 -> 1535093824 (delta 2560). | 386501 / `e45ea6ff3e8cd93b3038743792120762fa581dd2537bd141758535c4c8fdf73a` / `000000000000000000000000000000000000000000000000000000005e9f3d5c` / `90fa0ba74cf1a316dceb2e68fdf8543d39c004ecc9e08163a499a2f08e3d6901`. | rerun12 `wp5-rows.jsonl`, `agreement.jsonl` `row-2-wallets`, `receipts.jsonl`. | Proves confirmed classical R->P, R->R and P->R wallet interoperability. Does not claim regtest-only PQ wallet RPCs on main or R-created PQ signatures. |
| **r-stake — PASS** | rerun12 / `1a13c29`; 1220.594055 / 2441.188110 s; 1535093824 -> 1535094992 (delta 1168). Staking interval 649.365701 s is included. | 386502 / `2da69c5c8a93e1f2311eac13b9409feffbb662f0f2495367902c5ec1fc9c7b98` / `000000000000000000000000000000000000000000000000000000005e9f665a` / `c19d746e9695977e119f5c625284732436c8e432f0bd376f0f4863cf4749e243`. | rerun12 `wp5-rows.jsonl`, `agreement.jsonl` `row-3-r-stake`, `receipts.jsonl`, `pos.jsonl`. | Proves R staked once at its first attempt after PQ ACTIVE with 12 MPoS coinstake outputs and P/Q agreed. Does not measure real mainnet stake weight, distribution or expected time to stake. |
| **lifecycle — PASS, EXIT 0** | rerun17 / `29d390b`; aggregate 5643.768109 / 11287.536219 s; tip 1535088800 -> 1535088800 (delta 0). Plain restart 568.882198 / 1137.764397 s; reindex 2751.968719 / 5503.937438 s; fresh R from genesis from P alone 1728.437173 / 3456.874346 s. Every recorded post-tip IBD-clear delay was 0 / 0 s. | All lifecycle states: 386497 / `1663b0d863830caa7fd265f06150c23367ae08fe534e59b618f7a2cf28272dee` / `000000000000000000000000000000000000000000000000000000005e9e9659` / `ca42974cf06c0e9264b33dc6d91e6ab55c77319886f35c7fb748e2271ddef79a`. Reindex/fresh state also amount 61974550.0, 387793 transactions, 390642 UTXOs. | rerun17 `wp5-rows.jsonl`; `agreement.jsonl` `row-4-plain-restart`, `row-4-reindex`, `row-4-fresh-sync`, `row-4-restored-ring`; `receipts.jsonl`; `rerun-mldsa65-rerun17-markers.log`. | Proves R plain restart, one-shot reindex and fresh sync reproduce the same chain/UTXO state and fresh R can sync solely from P. Does not generalize these shared-machine Wine timings to other hardware or public-chain performance. |
| **invalid-signature — PASS** | rerun19 / `cfb90ed`; 394.415362 / 788.830724 s; 1535089936 -> 1535091840 (delta 1904). | 386500 / `4ff90dcf1c3c1f4ccef1f26436605874d8920942013be73e17c17fda92465e6c` / `000000000000000000000000000000000000000000000000000000005e9f13f3` / `37ac34f0b0bc2b88ac861d71f008c7cbb9053b293665604695205c56f12b2055`. Invalid 386499: `7a44ece5b7000941fc1de44275bfae752a98c40cfe086fabcaa7bb6a1f61f8c3`. | rerun19 `invalid-blocks.jsonl`, P/Q `debug.log`, `agreement.jsonl` `row-5-invalid-signature`, `receipts.jsonl`. | P/Q logged `mandatory-script-verify-flag-failed (PQ signature verification failed)`, marked the block invalid and kept best `d4b443b193b90631672d2ea21190af375de9b890d7d6cf15a3981550873efa6a`. R temporarily activated it, then reorged after two repairs and retained it as `valid-fork`. Does not prove R enforces the PQ signature rule. |
| **coinstake-output — PASS** | rerun19 / `cfb90ed`; 103.894396 / 207.788792 s; 1535091840 -> 1535092048 (delta 208). | 386502 / `39e6bcb4ca0bbc2bce18301da6965c306cb0796a177dd136c881d4d5751091bd` / `000000000000000000000000000000000000000000000000000000005e9f66f5` / `9a86f1ad9e21e7433eb5fb6a2f1433a70137ab06de7f1b7c471aa8d070edeec8`. Invalid 386501: `bce91a412d01a82364d54d28f3d2d9e5739166e26f13441bad4d12ad94079fb1`. | rerun19 `invalid-blocks.jsonl`, P/Q `debug.log`, `agreement.jsonl` `row-5-coinstake-output`, `receipts.jsonl`. | P/Q logged `bad-pqmldsa-coinstake-output`, marked invalid and kept best `4ff90dcf1c3c1f4ccef1f26436605874d8920942013be73e17c17fda92465e6c`. R temporarily activated it, then reorged to the shown valid tip and retained `valid-fork`. Does not prove old R rejects a PQ coinstake output. |
| **stake-input — PASS, EXIT 0** | rerun20 / `194b7b0`; 47.777507 / 95.555015 s; 1535089920 -> 1535091152 (delta 1232). | 386500 / `f546d13f55594ebef1c1425381e09b6b28321214733718c0d89b65cd8098fbee` / `000000000000000000000000000000000000000000000000000000005e9f1427` / `fbc85f8af3b1552bd1e7934a1ae0a1e79af2da7c2d34b5f7d26c31e983ad457d`. Invalid 386499: `9b5876662251d2727338a96f7f1d07ce576c83884e785027ef9aeae03cdaf95d`. | rerun20 `invalid-blocks.jsonl`, `rejections.jsonl`, `agreement.jsonl` `row-5-stake-input`, `receipts.jsonl`; `rerun-mldsa65-rerun20-markers.log`. | P/Q logged `bad-pqmldsa-coinstake-input`, marked invalid and kept best `7c02b909432bfccbc457a8c620fff2f45afb23e9b5793a75afdbb2df6ce06c66`; the extra PQ input was validly signed. R temporarily activated it, then the reorg receipt records R=P at the shown tip and `valid-fork`. Does not prove old R enforces the input rule. |
| **over-cap — PASS, EXIT 0** | rerun20 / `194b7b0`; 65.072152 / 130.144303 s; 1535091152 -> 1535091280 (delta 128). | 386502 / `ae9d85bb82bc997feddfe089ff84ef146cd020b62f18c9af52e303330cb2b828` / `000000000000000000000000000000000000000000000000000000005e9f6788` / `b6c6f75ca0e06010ebfa7772c4263c81ea64a8c6beb192133209b2daa2a65ffb`. Invalid 386501: `35e36f021135cadb8a991889f11eba3dea16c11e9d29df5b6adefb6f0deb78fc`. | rerun20 `invalid-blocks.jsonl`, `rejections.jsonl`, `agreement.jsonl` `row-5-over-cap`, `receipts.jsonl`; `rerun-mldsa65-rerun20-markers.log`. | P/Q logged `bad-pqcap-weight`, marked invalid and kept best `f546d13f55594ebef1c1425381e09b6b28321214733718c0d89b65cd8098fbee`. R temporarily activated it, then reorged to the shown valid tip and retained `valid-fork`. Proves the default 400000-WU upgraded-node rule; does not prove old R cap enforcement. |

Additional independent passing rows are retained in rerun10/rerun11 for valid-PQ,
wallets and R staking, and in rerun16 for invalid-signature. Their exact timings
and limitations are in [WP5_RESULTS.md](WP5_RESULTS.md); they are not merged into
the canonical final-state receipts above.

## ML-DSA-44 main-mode blocking constraint

No main-mode ML-DSA-44 row ran. `attempt1-mldsa44.log` stopped before node start
with `ValueError: main parameters enable ML-DSA-65 only`. Main's compiled
`consensus.pqEnabledProfiles` contains only `PQ_PROFILE_ID_MLDSA65`
(`src/chainparams.cpp:103-104`), and `ParsePqProfileArgs` rejects `-pqprofile` on
every non-regtest chain (`src/chainparams.cpp:461-478`). Reindex cannot change
that profile mask. Producing such evidence would require a separately approved
flagged P build/profile change and a matching new ACTIVE fixture; a P-only
regtest rehearsal is not released-R main-mode evidence.

## Overall proof boundary

The completed matrix demonstrates released-R interoperability on this specific
private synthetic main-parameter history, including PoS, MPoS, private PQ
activation, the eight ML-DSA-65 post-activation rows and the explicitly observed
old-node acceptance/reorg behavior. It does not demonstrate ML-DSA-44 on main,
the intended PoW retarget schedule, real mainnet timing or stake distribution,
public client adoption, public relay/mining policy, or any activation decision.
No public release, tag, master merge or public-network action is authorized by
this document.
