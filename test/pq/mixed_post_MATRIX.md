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
| P | `916af36fb8bc4bc68647547e3af71cfe8e78d31cec2d31fd08a3feb35277855b` | Commit `2dd8a5a0b1f2058419bffe4935d3cf12993e900f`. The later branch delta changed only `src/Makefile.am`, not chain parameters, validation, consensus or script code. |

The released R binary has the stock regtest PoW limit and cannot validate the
PoS chain after height 110. Rows 1-5 therefore use U, not a purported ACTIVE R
result. R performs the release-binary part of row 6 at heights 101-110 and is
then stopped over RPC before U and P activate PoS. Each `receipts.jsonl` records
these identities per matrix row, including the release ZIP and Wine version.

## Matrix

Receipt IDs below are the row keys in `mixed-post-rows.jsonl` and
`receipts.jsonl`. Final weight-mode logs are `final-65-weight-03` and
`final-44-weight-03`; final count-mode logs are `final-65-count-02` and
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
refusals are not network-wide protection. After ACTIVE, the stricter rule
applies only on the ACTIVE branch and only while upgraded stake maintains the
valid chain. This is a known soft-fork property, not a bug fixed by this matrix.

## Check counts and commands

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

No valid chain failed on U in these rows, so the campaign stop rule did not
trigger.
