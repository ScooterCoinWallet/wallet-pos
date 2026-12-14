# PQ acceptance test map

This map connects the planning study's eight acceptance items and stop rule to
executable checks. All scenarios use synthetic keys and values on isolated
regtest. "Carried" means that the rule is exercised by the listed tests; it does
not mean that production capacity, deployment support, or timing has been
established. Function names identify the test oracle or the scenario driver that
calls the detailed checks.

Both `mldsa65` and `mldsa44` run in every row below. `weight` means the default
400,000-PQ-WU mode. `count` means the count-plus-window alternative. The
`readiness` group and `--suite all` use weight mode because the end-to-end and
sustained-spam scenarios intentionally fix that mode.

| Item | Coverage | Suites and test functions | Profile and cap mode |
|---|---|---|---|
| 1. Native and wrapped ML-DSA-65 spends are accepted only with a correct signature; all eleven corresponding negative cases run in both forms. | **Carried.** Native and wrapped valid spends, the eleven native negatives, their wrapped equivalents, an outer-P2SH-signature negative, unknown/disabled/cross-profile cases, exact P reject reasons, U's legacy acceptance, and repair reorgs are checked. A separate activation-boundary scenario derives the transition from node-reported deployment status and checks an invalid signature immediately before and after ACTIVE. | `pq_softfork_test.py:main`, `pq_softfork_test.py:exercise_profile_case`, `pq_softfork_test.py:activation_boundary_case` | Both profiles; weight mode. |
| 2. Exactly 400,000 PQ-WU is accepted; 400,001 is rejected by P, accepted by U, then removed by upgraded stake. | **Carried.** The boundary is tested with hand-built blocks and again through the real patched staker. Independent per-block recounts check the exact weight. | `pq_cap_test.py:weight_suite`, `pq_cap_test.py:reject_and_repair`, `pq_staker_mix_test.py:boundary_case`, `pq_e2e_test.py:native_cap_block`, `pq_e2e_test.py:block_recount` | Both profiles; weight mode. Count-mode N/N+1 boundaries additionally run in `pq_cap_test.py:count_suite` and `pq_staker_mix_test.py:boundary_case`. |
| 3. A mixed classical+PQ input counts the whole transaction; PQ funding without a PQ input is excluded; wrapped coinstake inputs are rejected. | **Carried.** The exact/one-over mixed-transaction fixtures distinguish whole-transaction from PQ-input-only accounting. Funding-only and native/wrapped stake bans have separate negative checks. | `pq_cap_test.py:weight_suite`, `pq_cap_test.py:output_and_stake_bans`, `pq_softfork_test.py:main`, `pq_staker_mix_test.py:boundary_case` | Both profiles; weight mode. Native/wrapped cap classification and stake bans also run in count mode. |
| 4. Packages/CPFP and RBF cannot split or move a PQ spend past the cap; class and weight are rechecked after replacement. | **Carried.** Mempool package/RBF cases and PoW/PoS assembler cases check atomic selection and post-replacement classification. The weight package case includes a PQ parent and child that fit separately but exceed the cap together; the reorg-fee case checks that below-floor disconnected transactions re-enter only through normal lane accounting. | `pq_lane_mempool_test.py:rbf_case`, `pq_lane_mempool_test.py:package_case`, `pq_lane_mempool_test.py:reorg_bypass_fee_case`, `pq_lane_miner_test.py:over_cap_package_case`, `pq_lane_miner_test.py:check_cpfp_selection`, `pq_lane_miner_test.py:reject_over_cap_package` | Both profiles; weight and count modes. |
| 5. PoW templates and empty/filled PoS staker templates select valid packages; low classical fees do not stop high PQ fees and vice versa. | **Carried.** Both fee directions run for PoW and the real staker. The mixed-staker scenario separately checks empty and over-subscribed filled PoS templates and blocks accepted by U. | `pq_lane_miner_test.py:pow_lane_case`, `pq_lane_miner_test.py:staker_lane_case`, `pq_staker_mix_test.py:old_staker_policy_case`, `pq_staker_mix_test.py:patched_template_case` | Both profiles; weight and count modes. |
| 6. The 8 MiB class limit, separate minimum fee/eviction and relay limits preserve classical traffic under PQ spam. | **Partly carried.** Thirty blocks of faster-than-cap injection check class occupancy, zero classical evictions, classical confirmation bounds and relay backpressure. The outer mempool is reduced to 16 MiB so the class limit binds. A dedicated-lane case without classical ballast separately proves that the scaled one-MiB test lane, rather than global trimming, bounds PQ usage and raises only the PQ rolling fee. One-machine regtest cannot establish production-optimal values, distributed bandwidth, orphan rates, or behavior at the normal 300 MB outer limit. | `pq_spam_test.py:sustained_spam`, `pq_lane_mempool_test.py:spam_case`, `pq_lane_mempool_test.py:dedicated_lane_limit_case`, `pq_lane_mempool_test.py:reorg_bypass_fee_case`, `pq_lane_relay_test.py:precheck_ordering_case`, `pq_lane_relay_test.py:announcement_case` | Both profiles; sustained spam is weight-only, while the lane suites run in weight and count modes. |
| 7. Reorg across activation and fresh sync from genesis reproduce UTXO state, deployment status, cap accounting and mempool correctly. | **Carried.** The scenarios compare snapshots and independently recounted branches on original, fresh and reindexed nodes, including disconnected side history and reactivation. The activation boundary is derived from RPC status rather than a hard-coded height; cap and deployment marker changes fail closed unless an explicit reindex rebuilds the chain and marker. | `pq_e2e_test.py:main`, `pq_e2e_test.py:compare_snapshots`, `pq_e2e_test.py:recount_branch`, `pq_softfork_test.py:activation_boundary_case`, `pq_cap_test.py:reorg_across_activation`, `pq_cap_test.py:fresh_sync_and_final`, `pq_cap_test.py:cap_marker_case`, `pq_lane_mempool_test.py:reorg_restore_case`, `pq_lane_mempool_test.py:reorg_bypass_fee_case` | Both profiles; end-to-end and activation boundary are weight-only; cap and lane scenarios run in weight and count modes. |
| 8. Measure 1/2/4/8-input ML-DSA-44/65 transactions to verify or replace the formulas, and prove encrypted backup/restore with mixed migration. | **Partly carried.** The suites measure and log the 1/2/4/8-input matrix, independently compare single-spend serialization with RPC, migrate multiple exposure classes, and restore an encrypted wallet on a fresh node before spending. PSBT coverage also proves that a hash-matching full transaction for another wallet's PQ coin cannot make P sign without its own usable key. The closed-form W(k) comparison is evidence analysis rather than a test assertion for every row. CPU, full-block and sync timing are separate measurements, not claimed by this item's functional runs. | `pq_wallet_spend_test.py:main`, `pq_softfork_test.py:measure`, `pq_e2e_test.py:main`, `pq_e2e_test.py:wallet_spend`, `pq_wallet_keystore_test.py:start_restored`, `pq_migration_test.py:main` | Both profiles; weight mode. |

## Beta opt-in and identity coverage

The `beta` group (also included in `all`) adds explicit per-wallet opt-in and
beta identity checks without changing the pre-opt-in suites' assertions:

| Behaviour | Suites and test functions | Profile and cap mode |
|---|---|---|
| PQ is disabled by default; the exact confirmation enables it without moving funds or creating a key/transaction; the choice persists across restart and older binaries refuse an enabled wallet. | `pq_optin_wallet.py:main`, `pq_optin_wallet.py:old_wallet_phase` | Both profiles; weight mode. |
| Classical, protected-PQ and unprotected-PQ balances stay separate, and unprotected PQ value never enters the ordinary total. | `pq_optin_balances.py:main` | Both profiles; weight mode. |
| PQ destinations are refused before ACTIVE; PQ-only spends never fall back to classical inputs. | `pq_optin_send.py:b4_refuse_pq_destination_before_active`, `pq_optin_send.py:b5_no_silent_classical_fallback` | Both profiles; weight mode. |
| Touched GUI/RPC texts avoid security overclaims, Swedish translations are complete, and a supplied Qt test binary proves the opt-in GUI behaviour. | `pq_optin_gui.py:phrase_sweep`, `pq_optin_gui.py:translations`, `pq_optin_gui.py:qt_tests` | Both profiles; static checks always run, Qt checks require `PQ_QT_TEST`. |
| Daemon/CLI beta identity and the real P2P version handshake match the beta; positional CLI `createwallet ... pq_enabled=true` creates an enabled wallet. | `version_identity_test.py:VersionIdentityTest.run_test` | Both profiles; weight mode. |

Existing suites opt patched wallet nodes in through
`pq_softfork_test.enable_pq_wallet`; their original check counts are unchanged.
The dedicated opt-in suites use their own harness so disabled-by-default remains
covered. Removing the shared opt-in makes the existing PQ-key suites fail at the
wallet's explicit opt-in refusal, while restoring it returns them to green.

## Open operator decision: production deployment window and threshold

Regtest deliberately uses a four-block PQ confirmation window with a three-block
activation threshold. Mainnet and testnet have separate per-network fields, but
currently inherit their ordinary versionbits window and threshold only as
placeholders; the PQ deployment remains unscheduled there. The production PQ
window and threshold are therefore still an open operator decision, not values
established by this regtest matrix. `pq_cap_tests` covers the per-network values
and the regtest marker's fail-closed locking of both fields.

## Stop rule

The stop rule is a signature or cap bypass through wrapping or any package
combination, or a valid block that an unpatched node cannot follow. A triggering
result blocks any activation campaign. The executable carriers are:

| Stop-rule condition | Test functions | Modes |
|---|---|---|
| Wrapped or native signature bypass, including the exact activation boundary | `pq_softfork_test.py:main`, `pq_softfork_test.py:exercise_profile_case`, `pq_softfork_test.py:activation_boundary_case` | Both profiles; weight. |
| Block-cap bypass, including mixed and wrapped spends and the exact activation boundary | `pq_softfork_test.py:activation_boundary_case`, `pq_cap_test.py:weight_suite`, `pq_cap_test.py:count_suite`, `pq_cap_test.py:reject_and_repair`, `pq_staker_mix_test.py:boundary_case` | Both profiles; weight and count; activation boundary is weight-only. |
| Package/CPFP or assembler bypass | `pq_lane_mempool_test.py:package_case`, `pq_lane_mempool_test.py:reorg_bypass_fee_case`, `pq_lane_miner_test.py:over_cap_package_case`, `pq_lane_miner_test.py:reject_over_cap_package`, `pq_lane_miner_test.py:check_cpfp_selection`, `pq_staker_mix_test.py:patched_template_case` | Both profiles; weight and count. |
| U cannot follow valid blocks or valid competing history | `pq_softfork_test.py:main`, `pq_softfork_test.py:activation_boundary_case`, `pq_e2e_test.py:compare_snapshots`, `pq_e2e_test.py:recount_branch`, `pq_staker_mix_test.py:competing_branches_case` | Both profiles; end-to-end and activation boundary are weight-only; staker mix also runs in count mode. |

A failure in one of these checks must be reproduced and classified before it is
called a stop-rule finding. Consensus or policy source changes are outside the
acceptance runner's scope.
