# Mixed-node matrix after PQ activation

This matrix covers isolated regtest only, with synthetic keys and values. It does
not schedule or approve activation on any public network. Every row ran with
ML-DSA-65 and ML-DSA-44. The default cap mode was weight; row 4d also ran in
count mode with both profiles.

## Node identities and role limit

| Role | Binary SHA-256 | Source and use |
|---|---|---|
| R, released Windows daemon under headless Wine | `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc` (`scootercoind.exe`) | Released commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`; ZIP `scootercoin-0.20.1-win64.zip` SHA-256 `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`; CLI EXE `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344`. Used only through height 110. |
| U | `36e10dfe3f60cb66d1d79b1131b0faf6fdcbdb1bc82ece61c80e01e814603038` | Commit `72f66387b9282aa4ef6c2e86eeeadcd1b2776445`: release plus the regtest PoW cutoff only, with source/archive/object provenance established by the old-binary work package. Used for every ACTIVE/PoS old-node row. |
| P | `1ed29585869f13c6abbd5b62b9c0d68cb4936f0e9e9e75ae76b8b530607c077e` | Final WP3b binary, built from `2142459d2d9d1a40ef63f70708d453141b59fbbc` with the pinned liboqs/BDB inputs. The earlier WP1/WP3 runs used `916af36fb8bc4bc68647547e3af71cfe8e78d31cec2d31fd08a3feb35277855b` from `2dd8a5a0b1f2058419bffe4935d3cf12993e900f`; those results remain history below. |

The exact `src/` delta from the earlier P at `2dd8a5a` to the final P is 34
files (1454 insertions, 28 deletions): `Makefile.am`,
`Makefile.qttest.include`, `Makefile.test.include`, `chainparams.cpp`,
`clientversion.cpp`, `init.cpp`, `interfaces/wallet.{cpp,h}`, `miner.h`,
`qt/createwalletdialog.{cpp,h}`, `qt/forms/createwalletdialog.ui`,
`qt/locale/bitcoin_sv.ts`, `qt/overviewpage.{cpp,h}`,
`qt/sendcoinsdialog.cpp`, `qt/test/pqoptintests.{cpp,h}`,
`qt/test/test_main.cpp`, `qt/test/wallettests.cpp`, `qt/walletcontroller.cpp`,
`qt/walletmodel.{cpp,h}`, `test/pq_testnet_schedule_tests.cpp`,
`wallet/exposure.{cpp,h}`, `wallet/rpcdump.cpp`, `wallet/rpcwallet.cpp`,
`wallet/test/pq_optin_tests.cpp`, `wallet/test/pq_wallet_crypto_tests.cpp`,
`wallet/test/pq_wallet_spend_tests.cpp`, `wallet/wallet.{cpp,h}` and
`wallet/walletutil.h`. No validation, `consensus/`, script, versionbits, PoW,
PoS or transaction-primitive path changed. `chainparams.cpp` adds only an
opt-in private-testnet schedule behind `ENABLE_PQ_TESTNET_SCHEDULE`; the final
P does not define that macro, so regtest is unchanged and mainnet/testnet
remain unscheduled. The other changes are wallet opt-in, interfaces, Qt,
build and tests.

The released R binary has the stock regtest PoW limit and cannot validate the
PoS chain after height 110. Rows 1-5 therefore use U, not a purported ACTIVE R
result. R performs the release-binary part of row 6 at heights 101-110 and is
then stopped over RPC before U and P activate PoS. Each `receipts.jsonl` records
these identities per matrix row, including the release ZIP and Wine version.
The post-ACTIVE receipt helper imports U's commit and expected SHA-256 from the
pre-ACTIVE helper and rejects any other U binary. For R it also records
`launcher_sha256` and rejects a launcher that is P or has P's hash. U's cutoff
change is a deliberate regtest-only loosening relative to released R, required
to exercise old-line PoS above height 110; it is not evidence that R itself can
cross that height.

## Matrix

Receipt IDs below are the row keys in `mixed-post-rows.jsonl` and
`receipts.jsonl`. The earlier WP3 weight-mode logs are `final-65-weight-03` and
`final-44-weight-03`; its count-mode logs are `final-65-count-02` and
`final-44-count-02`.

| Row | Named check and roles | Outcome | Receipt ID | Mutation proof |
|---|---|---|---|---|
| 1 | Valid native and P2SH-wrapped PQ spends, both migration directions; U and P reach identical best hash, chainwork, UTXO hash and amount. Roles: **U, P**. | PASS, both profiles | `1-valid-pq-blocks` | Rule-level negative signature case is row 4a. |
| 2 | Old wallet sends to P and to itself, receives from P, and produces a real PoS block; all classical payments and U/P-produced blocks confirm on the shared chain. Roles: **U, P**. | PASS, both profiles | `2-old-wallets-and-staking` | No separate rule removal; valid-chain interoperability checks carry the row. |
| 3 | Plain U restart, U `-reindex=1`, and fresh U from genesis connected only to P; identical chain and UTXO snapshots. Roles: **U, fresh U, P**. | PASS, both profiles | `3-restart-reindex-fresh-sync` | No separate rule removal; independent fresh validation carries the row. |
| 4a | Invalid PQ signature: P rejects with `PQ signature verification failed`; U temporarily accepts, records branch tips, then reorgs to two valid P repair blocks. Roles: **U, P**. | PASS, both profiles | `4a-invalid-pq-signature` | `signature`: bypass `profile.verify`; P accepted the invalid block, exit 1; restore/rebuild was green. |
| 4b | Native PQ output in coinstake: P rejects `bad-pqmldsa-coinstake-output`; U accepts then reorgs. Roles: **U, P**. | PASS, both profiles | `4b-pq-output-in-coinstake` | `coinstake-output`: disable the output-ban condition; P accepted, exit 1; restored green. |
| 4c | PQ input in coinstake: P rejects `bad-pqmldsa-coinstake-input`; U accepts then reorgs. Roles: **U, P**. The extra PQ input has a valid PQ signature so no later script error can mask the ban. | PASS, both profiles | `4c-pq-stake-input` | `stake-input`: disable the input-ban condition; P accepted the signed coinstake block, exit 1; restored green. |
| 4d | Over-cap block: P rejects `bad-pqcap-weight` (71 ML-DSA-65 or 98 ML-DSA-44 transactions) or `bad-pqcap-count` (5 transactions); U accepts then reorgs. Roles: **U, P**. | PASS in weight and count modes, both profiles | `4d-over-pq-cap` | `cap`: disable the weight comparison; P accepted the over-cap block, exit 1; restored green. |
| 5 | Competing branches from shared height 111: P's original branch activates for block 120; old U's branch delays LOCKED_IN by one period and activates for block 124. Nodes reorg ACTIVE to pre-ACTIVE, back to delayed ACTIVE, and back to the original ACTIVE branch. The same unsigned spend is accepted under old branch rules and rejected after ACTIVE returns. Roles: **old U branch builder B, P branch builder A, U, P**. | PASS, both profiles | `5-activation-boundary-reorg` | `activation`: force every branch ACTIVE; P rejected the delayed over-cap/unsigned history and did not follow it, exit 1; restored green. |
| 6a | Pre-ACTIVE risk with released R: P's mempool refuses creation, but R mines a PoW block with the v1/32 output at height 101 and another spending it with a garbage witness at 102. R and P accept both and share tip, chainwork and UTXO hash through 110. Roles: **released R, P**. | PASS, both profiles; demonstrates the risk | `6a-released-R-preactive-anyone-can-spend` | This is an intentional old-rule consensus demonstration, not a rule to weaken or fix. |
| 6b | After U/P activation, the same garbage-witness shape is rejected by P (`PQ witness requires exactly three items`), accepted temporarily by U, then removed by valid P repair stake. Roles: **U, P**. | PASS, both profiles | `6b-U-postactive-rule-tightening` | Signature and activation mutations above carry the rule and boundary. |

**Risk statement:** a native or revealed wrapped v1/32 output created before
ACTIVE is anyone-can-spend under the old consensus rules. Wallet and mempool
refusals are not network-wide protection. A P2SH-wrapped PQ output cannot be
recognised as PQ when it is created because its redeem script is still hidden;
it is classified when revealed at spend. After ACTIVE, the stricter rule
applies only on the ACTIVE branch and only while upgraded stake maintains the
valid chain. This is a known soft-fork property, not a bug fixed by this matrix.

## Earlier WP3 check counts and commands

| Profile and mode | Suite results | Exit |
|---|---|---:|
| ML-DSA-65, weight | accept 118/118; invalid 95/95; reorg 104/104; risk 80/80 | 0 |
| ML-DSA-44, weight | accept 118/118; invalid 95/95; reorg 104/104; risk 80/80 | 0 |
| ML-DSA-65, count, `PQ_MIXED_POST_CASE=cap` | cap row 56/56 | 0 |
| ML-DSA-44, count, `PQ_MIXED_POST_CASE=cap` | cap row 56/56 | 0 |

The commands use the common runner and verified binary paths:

```bash
test/pq/run.sh --u <U> --p <P> --old test/pq/oldbinary/scootercoind \
  --old-cli test/pq/oldbinary/scootercoin-cli --suite mixed-post \
  --profile mldsa65 --build-dir <HARNESS> --workdir <FRESH-65>
test/pq/run.sh --u <U> --p <P> --old test/pq/oldbinary/scootercoind \
  --old-cli test/pq/oldbinary/scootercoin-cli --suite mixed-post \
  --profile mldsa44 --build-dir <HARNESS> --workdir <FRESH-44>
PQ_MIXED_POST_CASE=cap test/pq/run.sh --u <U> --p <P> \
  --old test/pq/oldbinary/scootercoind --suite mixed-post --cap count \
  --profile mldsa65 --build-dir <HARNESS> --workdir <FRESH-COUNT-65>
PQ_MIXED_POST_CASE=cap test/pq/run.sh --u <U> --p <P> \
  --old test/pq/oldbinary/scootercoind --suite mixed-post --cap count \
  --profile mldsa44 --build-dir <HARNESS> --workdir <FRESH-COUNT-44>
```

`PQ_MIXED_POST_CASE` also accepts `accept`, `signature`, `coinstake-output`,
`stake-input`, `reorg` and `risk` for isolated development and mutation runs.
An unset filter executes every row. Each test verifies loopback-only interfaces
and peers at start/end, stops nodes over RPC, and checks for zero daemon and
Wine processes. Every mutation used a green control in the same setup, a fresh
`touch` plus `make -j2` build in the private copy, and a restore/rebuild/green
run afterwards. No mutation is committed here.

## WP3b final-P rerun and receipt mutations

The final-P runs are `origin-65-weight`, `origin-44-weight`,
`origin-65-count` and `origin-44-count`. Their receipts name P commit
`2142459d2d9d1a40ef63f70708d453141b59fbbc` and SHA-256
`1ed29585869f13c6abbd5b62b9c0d68cb4936f0e9e9e75ae76b8b530607c077e`.
The completed post-ACTIVE rows were green: invalid 99/99, reorg 106/106 and
risk 82/82 in each weight-mode profile; count-cap was 57/57 in each profile.
The accept row initially stopped at 34/34 with the new wallet's explicit
`enablepqwallet` refusal. The same fixture gap stopped release smoke and two
pre-ACTIVE refusal cases. This was a test-fixture blocker, not a chain split or
a hard-fork result. WP3c repaired the opt-in setup without changing the rule
assertions; its complete replacement runs are recorded below.

| Receipt rule | Build-copy-only substitution | Measured red and restored-green result |
|---|---|---|
| U provenance hash | Execute the signature row with a byte-appended U copy (`4128901f59857365816ad2ee644f5579530298ff34d6bf13849c240844d569d3`) | Control 57/57; red 49/50 at `mixed-post U binary matches the WP1 provenance build`; restored 57/57 |
| R launcher identity and hash | Call the shared post-ACTIVE receipt fixture with final P as the R launcher | Control 5/5; red 4/5 at `mixed-post R launcher cannot be silently replaced by the P daemon`; restored 5/5 |

Using P as R in the whole risk row is not a valid receipt mutation because P's
intentional pre-ACTIVE policy fails earlier. The isolated receipt call proves
the new guard itself; the full risk row separately passed 82/82. An attempted
R-src substitution for U likewise failed before its receipt and is not claimed
as proof. No substitution or test-only probe is committed here.

No valid chain failed on the provenance-matched U in the completed rows, so the
campaign stop rule did not trigger.

## WP3c final-P opt-in completion

PQ wallet RPCs require explicit per-wallet opt-in. The accept fixture checks
`getwalletinfo.pq_enabled` and enables P only if needed before its first PQ
operation; release smoke does the same for P2. Both are idempotent if shared
startup helpers have already enabled the wallet. The pre-ACTIVE refusal fixtures
additionally prove `pq_enabled=true` before asserting the activation reason.

| Final run | Profile, cap and selection | Completed checks | `run.sh` exit |
|---|---|---|---:|
| `final-65-weight` | ML-DSA-65, weight, complete `mixed` | release smoke 69/69; accept 123/123; invalid 99/99; reorg 106/106; risk 82/82 | 0 |
| `final-44-weight-rerun` | ML-DSA-44, weight, complete `mixed` | release smoke 69/69; accept 123/123; invalid 99/99; reorg 106/106; risk 82/82 | 0 |
| `final-65-count` | ML-DSA-65, count, `PQ_MIXED_POST_CASE=cap` | cap 57/57 | 0 |
| `final-44-count` | ML-DSA-44, count, `PQ_MIXED_POST_CASE=cap` | cap 57/57 | 0 |

All final rows use the R, U and P identities and hashes pinned above. Receipts
are written per row to `receipts.jsonl`; post-ACTIVE row summaries are in
`mixed-post-rows.jsonl`. The two complete `mixed` runs also contain every green
pre-ACTIVE case listed in [the pre-ACTIVE matrix](mixed_pre_MATRIX.md). One
preceding ML-DSA-44 attempt had a transient 6/7 R-to-P connection failure after
P began a clean shutdown. The unchanged isolated risk diagnostic passed 82/82,
and the complete rerun above passed every case; no assertion was changed.
