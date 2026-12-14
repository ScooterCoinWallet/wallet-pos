# Mixed-node matrix before PQ activation

This matrix covers only isolated regtest while `pqmldsa` is DEFINED, STARTED or
LOCKED_IN. No row reaches ACTIVE. Every run uses synthetic keys and values,
loopback-only peers and one network namespace. Run both profiles with
`test/pq/run.sh --suite mixed-pre --old <R-wrapper> --u <U> --p <P> --profile
mldsa65|mldsa44 ...`.

## Roles and receipts

- **R** is the released v0.20.1 Windows daemon under the headless Wine wrapper.
  Its receipt records the release ZIP SHA-256, daemon and CLI EXE SHA-256 values,
  release source commit, wrapper SHA-256 and Wine version. The suite rejects a
  launcher that is the P binary or has the same hash as P.
- **U** is the v0.20.1 source plus only the isolated-regtest PoW cutoff change.
  Its receipt records the ELF SHA-256 and source commit and cites WP1's
  byte-level provenance. U is used only where a row needs PoS or height above
  110, which released R cannot validate on regtest.
- **P** is the PQ node. Its receipt records the ELF SHA-256, full source commit,
  selected profile and weight-cap mode. The final WP3b binary is
  `1ed29585869f13c6abbd5b62b9c0d68cb4936f0e9e9e75ae76b8b530607c077e` from
  `2142459d2d9d1a40ef63f70708d453141b59fbbc`. Earlier pre-ACTIVE runs used
  `916af36fb8bc4bc68647547e3af71cfe8e78d31cec2d31fd08a3feb35277855b` from
  `2dd8a5a0b1f2058419bffe4935d3cf12993e900f` and remain history below.

The exact 34-file `src/` delta from `2dd8a5a` to final P is: `Makefile.am`,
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
`wallet/walletutil.h` (1454 insertions, 28 deletions). Validation,
`consensus/`, script, versionbits, PoW, PoS and transaction primitives are
unchanged. The chain-parameters delta affects only private testnet when
`ENABLE_PQ_TESTNET_SCHEDULE` is explicitly defined; final P does not define it,
so its regtest behaviour is unchanged and public networks remain unscheduled.

Receipt IDs below are stable identifiers within each suite run. Their JSON
records are written to `receipts.jsonl`; row outcomes and state snapshots are in
`matrix-rows.jsonl` and `deployment-states.json` under the suite's run directory.

## Matrix

| Row | Deployment state | Roles | Check | Outcome | Receipt IDs |
|---|---|---|---|---|---|
| 1a | DEFINED, heights <= 110 | **R, P** | R wallet to P wallet; R-first relay reaches P; R's PoW block includes it and P accepts | PASS (both profiles) | `tx-R-R`, `tx-P-P` |
| 1b | DEFINED, heights <= 110 | **R, P** | P wallet to R wallet; P-first relay reaches R; P's PoW block includes it and R accepts | PASS (both profiles) | `tx-R-R`, `tx-P-P` |
| 1c | DEFINED, heights <= 110 | **R, P** | R wallet to R wallet; relay reaches P; R's PoW block includes it and both converge | PASS (both profiles) | `tx-R-R`, `tx-P-P` |
| 1a-pos | STARTED | **U, P** | U wallet to P wallet; U-first relay reaches P; U's real staker includes it and P accepts | PASS (both profiles); U is required above R's cutoff | `stake-U-U`, `stake-P-P` |
| 1b-pos | STARTED | **U, P** | P wallet to U wallet; P-first relay reaches U; P's real staker includes it and U accepts | PASS (both profiles) | `stake-U-U`, `stake-P-P` |
| 1c-pos | STARTED | **U, P** | U wallet to U wallet; relay reaches P; U's real staker includes it and both converge | PASS (both profiles) | `stake-U-U`, `stake-P-P` |
| 1d | DEFINED, height 110 | **R, P** | Best block, chainwork, serialized UTXO hash and amount agree at the cutoff | PASS (both profiles) | `tx-R-R`, `tx-P-P` |
| 2a | DEFINED -> STARTED -> LOCKED_IN | **U, P** | Real U and P wallet stakers alternate. U blocks 111/113 do not signal bit 3; P blocks 112/114/115 do. Every node accepts every block and reaches LOCKED_IN | PASS (both profiles); U is required for PoS | `stake-U-U`, `stake-P-P` |
| 2b | LOCKED_IN, height 118 | **U, P** | Further old/new-produced blocks converge; U does not signal, P retains its LOCKED_IN signal, and the tip is still not ACTIVE | PASS (both profiles) | `stake-U-U`, `stake-P-P` |
| 3a | DEFINED, height 110 | **R, P** | Fresh R syncs from P only; fresh P syncs from R only over a chain made by both; best block, chainwork and UTXO sets agree | PASS (both profiles) | `sync-r-R1-R`, `sync-r-R2-R`, `sync-r-P1-P`, `sync-r-P2-P` |
| 3b | DEFINED, height 110 | **R, P** | R and P restart with `-reindex-chainstate` and retain identical chain and UTXO snapshots | PASS (both profiles) | `sync-r-R2-R`, `sync-r-P2-P` |
| 3c | First PoS block 111 | **R, P** | R stops at 110 and rejects block 111 as `bad-proof-of-stake`; P accepts it | PASS (both profiles); known regtest-parameter limitation, **not** a PQ incompatibility | `sync-r-R2-R`, `sync-r-P2-P` |
| 3d | LOCKED_IN, height 118 | **U, P** | Fresh U syncs the full chain from P only; fresh P syncs it from U only; all chain and UTXO snapshots agree | PASS (both profiles); U is required for the full PoS chain | `sync-u-U1-U`, `sync-u-U2-U`, `sync-u-P2-P`, `sync-u-P3-P` |
| 3e | LOCKED_IN, height 118 | **U, P** | Fresh U and P restart with `-reindex-chainstate` and retain identical snapshots | PASS (both profiles) | `sync-u-U2-U`, `sync-u-P3-P` |
| 4a | DEFINED, height 110 | **R, P** | All documented PQ key, send, migration, raw transaction, PSBT, signing, generation and mempool paths refuse before ACTIVE. R's balance, mempool and tip are unchanged | PASS (both profiles) | `refusal-r-R-R`, `refusal-r-P-P` |
| 4b | STARTED | **U, P** | Same complete refusal set, including hand-built PQ output and spend; U's view is unchanged | PASS (both profiles) | `refusal-u-U-U`, `refusal-u-P-P` |
| 4c | LOCKED_IN, height 115 | **U, P** | Repeat the complete refusal set and compare U/P snapshots; never ACTIVE | PASS (both profiles) | `refusal-u-U-U`, `refusal-u-P-P` |
| 4d | LOCKED_IN, height 116 | **U, P** | A block spending an unprotected PQ output without ML-DSA is accepted by both and both retain the same tip. This is the pre-ACTIVE consensus boundary, not a wallet safety claim | PASS (both profiles); early-activation mutation must split the tips and fail | `boundary-U-U`, `boundary-P-P` |

## Mutation carriers

| Rule | Build-copy-only mutation | Measured red and restored-green result |
|---|---|---|
| Pre-ACTIVE wallet key-creation refusal | Remove the `getnewpqaddress` activation guard in a private final-P build copy | **PROVEN on a PQ-enabled wallet.** Red `87/88`: key creation unexpectedly succeeds in DEFINED; restored binary is byte-identical to its control and green `88/88`. Earlier STARTED/LOCKED_IN proof was red `191/193`, restored `193/193` |
| Fixture really enables the wallet | Remove the DEFINED setup's `enable_pq_wallet` call | **PROVEN.** Red `4/4`, exit 1 with the explicit `enablepqwallet` opt-in error; restored `88/88` |
| Pre-ACTIVE mempool output refusal | Disable the `HasPqOutput` pre-ACTIVE rejection | **PROVEN.** Red `63/64`: P admits the reloaded PQ payment; restored `193/193` |
| Exact activation boundary | Treat LOCKED_IN as ACTIVE in P's PQ script/policy activation helper | **PROVEN.** Red `40/41`: U accepts the unsigned-spend block, P stays on the parent, and the common-tip check fails; restored `51/51` |
| R receipt provenance | Supply P as the R launcher | **PROVEN.** The receipt check rejects the substituted launcher before the transaction row; restored `48/48` |

Mutations are never committed. Each source mutation requires a green control,
a touched fresh-object rebuild, a red result, then source restoration, rebuild
and a green rerun. The harness-only R substitution likewise uses a fresh run.

## WP3b final-P rerun (historical)

With final P, the completed pre-ACTIVE suites were green in both profiles:
boundary 51/51, stake 159/159, sync 134/134 and transactions 48/48. The two
refusal suites initially stopped at 4/4 when the new wallet correctly required
its explicit `enablepqwallet` confirmation. Release smoke stopped at 56/56 and
post-ACTIVE accept at 34/34 for the same fixture reason. Those were fixture
stops, not chain splits. WP3c repaired the opt-in setup without changing any
activation assertion; its complete replacement runs are recorded below and in
[the post-ACTIVE matrix](mixed_post_MATRIX.md).

## WP3c final-P opt-in completion

PQ wallet RPCs require explicit per-wallet opt-in. The fixtures first inspect
`getwalletinfo.pq_enabled`, call `enablepqwallet` only when needed, tolerate an
already-enabled wallet, and explicitly check the enabled state before each
activation-refusal set. Thus the refusals below are activation-rule results,
not opt-in errors.

| Final run | Profile and cap | Completed checks | `run.sh` exit |
|---|---|---|---:|
| `final-65-weight` | ML-DSA-65, weight | release smoke 69/69; boundary 51/51; STARTED/LOCKED_IN refusals 196/196; DEFINED refusals 88/88; stake 159/159; sync 134/134; transactions 48/48 | 0 |
| `final-44-weight-rerun` | ML-DSA-44, weight | release smoke 69/69; boundary 51/51; STARTED/LOCKED_IN refusals 196/196; DEFINED refusals 88/88; stake 159/159; sync 134/134; transactions 48/48 | 0 |

Both were complete `test/pq/run.sh --suite mixed` runs; their post-ACTIVE and
count-cap results are in [the post-ACTIVE matrix](mixed_post_MATRIX.md). Every
row receipt names final P `1ed29585869f13c6abbd5b62b9c0d68cb4936f0e9e9e75ae76b8b530607c077e`
at `2142459d2d9d1a40ef63f70708d453141b59fbbc`, U
`36e10dfe3f60cb66d1d79b1131b0faf6fdcbdb1bc82ece61c80e01e814603038`
at `72f66387b9282aa4ef6c2e86eeeadcd1b2776445` where PoS is required, and
released R `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`
from ZIP `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`
where the row stays at height 110 or below.

An earlier ML-DSA-44 attempt stopped at 6/7 in the risk fixture when P began a
clean shutdown before R's one-shot connection. The unchanged risk case passed
82/82 in an isolated diagnostic, and the complete rerun above passed 82/82 and
exited 0. No assertion was weakened; the failed attempt remains in the evidence.
