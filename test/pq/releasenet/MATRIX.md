# Released-binary private testnet-mode matrix

## Scope and isolation

This document records the attempted use of the unmodified released v0.20.1
binary on a fresh, private chain in testnet mode. The nodes were confined to
new user, network and PID namespaces with only loopback, no route, synthetic
keys and fresh data directories. They were configured to connect only to the
intended local peer, with DNS discovery, external discovery and UPnP disabled.
No public-network transaction was made. This work does not schedule or approve
activation on any public network.

WP2 recorded loopback-only addresses, an empty routing table and an expected
`Network is unreachable` external-connection failure at start and after cleanup.
WP2b repeated those checks at start and end for every testnet control and for
the isolated mainnet control. The final WP2b cleanup record contains no leftover
daemon or Wine processes. Receipt references below use these evidence sets:

- **WP2:** job `20261214143806-fc72efef`; principally
  `run-06/receipts.jsonl`, `run-06/rejections.jsonl`, `run-06/isolation.jsonl`,
  `stop-release-genesis.json`, `validation.txt` and `selftests/`.
- **WP2b:** job `20261214154348-abb9f8c7`; principally `receipts.jsonl`,
  `isolation.jsonl`, `recomputed-genesis.json`, `final-validation.json`,
  `history-log.txt` and `history-728fa0bf.patch`.
- **WP1b:** job `20261214155545-6084e1fd`; principally the final binary identity
  logs, unit/functional test logs, `mutation-receipts.jsonl` and
  `release-paths-schedule-flag-final.log`.

The evidence directories are preserved outside this public repository. No logs
or private workdir paths are committed here.

## Roles and binary identities

All digests in this table are SHA-256. `WP1 option` means the build option
`--enable-pq-testnet-schedule`; it was not applicable to the release builds.

| Role | Binary identity | Source and configuration |
|---|---|---|
| **R**, released Windows daemon under headless user-space Wine | ZIP `scootercoin-0.20.1-win64.zip`: `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`; `scootercoind.exe`: `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc`; `scootercoin-cli.exe`: `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344` | Release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`; Wine `wine-6.0.3 (Ubuntu 6.0.3~repack-1)`; no source, asset, parameter or consensus change. WP2 `run-06/receipts.jsonl` records R's full sanitized argv. |
| **R-src**, native Linux release-source control | Daemon `3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935` | Release commit `82ff8754c25d549ad866a3bcbe9116f93919ea76`. This is a diagnostic control, not a replacement for R. |
| **P**, stock pq-wallet-dev build used by WP2/WP2b | Daemon `629245f098c2c9e7372fecbb6cda2132f05905fb8cc3d84857aa68165478366f`; CLI `6a3b6781ec36e2053c38fc9758244e706c9a04c9633999cad1730852cfbc6d2a` | Commit `f451e8fb894d68f4deb0bf74e979541f5058407d`; WP1 option off. |
| **P-default**, WP1b default-build control | Daemon `8b987bee00df0ad43aff7807a64658f6b314d6c8739c3b4652be2e8bd74336a8`; CLI `59d9cfa5d3fdb321d0988f48b51062d7be9ed6e7bec34476ec645f1f62e9212c` | Commit `2049a2b695b26313fb9f4b9390c6969d32129d4a`; option `no`; testnet and mainnet PQ deployment `{3, 0, 0}`. |
| **P-scheduled**, WP1b opt-in build control | Daemon `96ae8c774ed6c42b7972c7c5a7ec557a503c6e405918f7540d87939d2730110d`; CLI `6b83113b34a5b9495a83dbd384a67c9903949690de0f204e99552c7e8f594398` | Commit `2049a2b695b26313fb9f4b9390c6969d32129d4a`; option `yes`; testnet-only PQ deployment `{3, 1596107187, NO_TIMEOUT}` and version marker `pqtestnetsched`. It was not started on testnet because of the genesis stop below. |

R's pinned assets were verified before the attempted run. The green checksum
control and the expected-red substitution of P for R are in WP2
`selftests/release-green.log` and `selftests/release-p-as-r-red.log`.

## Matrix

`NOT RUN` means that the height-0 STOP prevented execution. It is not a failure
of a PQ validation rule. Apart from the isolation self-tests and the explicit
startup controls, no planned row has a row receipt because R exited before RPC
became ready. The blocking receipt is cited for each such row.

Only ML-DSA-65 is enabled by the stock testnet parameters. ML-DSA-44 was
therefore not an enabled testnet profile; the planned both-profile WP4 coverage
is retained below to make that limitation and the missing execution explicit.
The regtest-only `-pqprofile` option was not used to change testnet behavior.

| Planned step | Roles | Outcome | Evidence / receipt |
|---|---|---|---|
| Namespace isolation, release identity checks, cleanup, and fail-closed self-tests | R, P | **PASS** | WP2 `run-06/isolation.jsonl`, `validation.txt`, `selftests/release-green.log`, `selftests/release-p-as-r-red.log`, `selftests/isolation-red.log`; WP2b `isolation.jsonl`, `final-validation.json`. Adding a route and substituting P for R both failed closed as intended. |
| R startup on a fresh testnet datadir | R | **STOP** at height 0; RPC never ready | WP2 `run-06/receipts.jsonl` steps 1-2, `run-06/rejections.jsonl`, `stop-release-genesis.json`. |
| Independent startup controls for the same rejection | R-src, stock P, R | **STOP** at height 0 for all three testnet controls | WP2b `receipts.jsonl` rows 1-3 and the corresponding testnet console/debug logs. The isolated R-src mainnet control started and stopped cleanly at height 0 in row 4. |
| Grow PoW through `nLastPOWBlock = 501` | R, P | **NOT RUN — blocked by the height-0 STOP** | No row receipt; WP2 `run-06/receipts.jsonl` step 2 and `stop-release-genesis.json`. |
| First PoS block staked by R and accepted by P, then first PoS block staked by P and accepted by R | R, P | **NOT RUN — blocked by the STOP** | No row receipt; WP2 `run-06/receipts.jsonl` step 2. No post-501 snapshot exists. |
| PQ signalling through STARTED and LOCKED_IN to ACTIVE, with identical best hash, chainwork and UTXO hash | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP3 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| Valid native and P2SH-wrapped PQ spends in both planned profiles | R, scheduled P | **NOT RUN — blocked by the STOP; ML-DSA-44 is not enabled on stock testnet** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| R wallet sends to and receives from P and itself | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| R stakes a post-activation block that P accepts | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| Plain restart with unchanged chain and deployment state | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| Reindex and reproduce the same chain/UTXO state | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| Fresh sync from genesis with identical best hash, chainwork and UTXO hash | Fresh R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. |
| Invalid PQ signature rejection and convergence to a valid chain | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. This is not a PQ-rule failure. |
| PQ output in coinstake rejection | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. This is not a PQ-rule failure. |
| PQ stake-input rejection | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. This is not a PQ-rule failure. |
| Over-cap block rejection | R, scheduled P | **NOT RUN — blocked by the STOP** | No WP4 row or receipt exists; WP2 `run-06/receipts.jsonl` step 2. This is not a PQ-rule failure. |

## Blocking rejection

The checksum-verified released R wrote its testnet genesis and then exited
before RPC readiness. The exact three-line error recorded by WP2 is:

```text
ERROR: ReadBlockFromDisk: Errors in block header at FlatFilePos(nFile=0, nPos=8)
*** Failed to read block
Error: A fatal internal error occurred, see debug.log for details
```

The rejection is at height 0. The written block hash is
`dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad`.
`getchaintips` and peer/deployment RPC state are unavailable because RPC never
became ready. WP2b reproduced the same header rejection independently with
R-src, stock P and released R, so this is not a Wine-only or test-harness
artifact.

WP2b independently reconstructed the genesis from the release parameters and
compared it with all three binaries' on-disk headers. Each disk header matched
the recomputed 80-byte header byte for byte.

| Quantity | Recomputed actual value | Configured/commented expectation or target | Result |
|---|---|---|---|
| Testnet merkle root | `4db42f7b571df82cc049231f8ac54100e0ba40b7dc9815e4870f52020975ba30` | Commented-out assert: `fc44eaded503eb48afae3768f272d3ec731ada62b7aeb00d9636fdc73c5b7f98` | Different. |
| Testnet header hash | `dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad` | Commented-out assert and `defaultAssumeValid`: `000002a62d284b34a40e18f27fc770bf26f7a61560ae6a072a2c95aabc60a129` | Different; the configured value does not designate the serialized genesis and cannot skip its PoW check. |
| Testnet Scrypt-1024/1/1 PoW | `cd2794777161a1b3e55a1114b93ab086b96198dce42732cca0d93bf0fa5d029f` | Target from `nBits = 0x1e0fffff`: `00000fffff000000000000000000000000000000000000000000000000000000` | PoW is greater than target and therefore invalid. |
| Testnet header fields | Time `1596107187`, nonce `398386`, bits `0x1e0fffff`, 80-byte header | Same retained fields in release source | Exact header reproduced. |
| Mainnet control | Hash `d9bf94a4fa2d53855b3eb082446cda22c6f69f85895491b95dff7140ad3e621f`; Scrypt `00000f10571660b8dd69ced351ff2b5c4533ee93e27e1ef9790b7795e87ca19e` | Target `00000ffff0000000000000000000000000000000000000000000000000000000` | PoW is at or below target; isolated R-src started at mainnet height 0. |

The release code path has no genesis exemption. At release commit `82ff8754`,
`src/validation.cpp:1199-1224` deserializes a block in `ReadBlockFromDisk` and,
for every non-PoS block, calls `CheckHeaderProof`; failure produces the observed
error. `CheckHeaderPoW` at `src/validation.cpp:1123-1126` calls
`CheckProofOfWork(block.GetPoW().GetPoWHash(), block.nBits, consensusParams)`.
This disk-read path has no height or block-index condition that exempts genesis.

The history evidence identifies how the stale expectations arose. Commit
`9a9dd4290ff4c524057efe10918fe4da12dae466` (`Initial commit`) had a testnet
genesis valid under its then 117-byte double-SHA256 header-hash model. Commit
`728fa0bf04b861e1a743188d35afd7bc105ada98` (`Scootercoin`) changed the genesis
coinbase scriptSig and switched to the 80-byte Scrypt PoW hash. It updated the
mainnet genesis and asserts, but retained testnet's time, nonce, bits and old
expected hashes while commenting out the testnet asserts. Release commit
`82ff8754` contains that change. See WP2b `history-log.txt` and
`history-728fa0bf.patch`.

This is a released testnet-genesis failure, not a PQ activation rejection. The
campaign did not change the genesis, R or any consensus parameter to bypass it.

## Activation time

Activation time was **not measured**. No chain beyond height 0 exists in
testnet mode, so there was no signalling period, LOCKED_IN transition or ACTIVE
height from which to derive a measurement.

For source context only, the stock testnet parameters use a 2016-block miner
confirmation window and a threshold of 1512 (`src/chainparams.cpp`). These
values are not an activation-time measurement and do not imply that activation
occurred.

## Default-build proof (WP1b)

WP1b added the opt-in `--enable-pq-testnet-schedule` configure flag and the
`ENABLE_PQ_TESTNET_SCHEDULE` macro. Without the flag, testnet and mainnet retain
`DEPLOYMENT_PQ_MLDSA = {3, 0, 0}`. With it, only testnet receives
`{3, 1596107187, NO_TIMEOUT}` and the `pqtestnetsched` version marker; mainnet
remains unscheduled. The P-default/P-scheduled rows above identify only the
`2049a2b695b26313fb9f4b9390c6969d32129d4a` binaries. Not every suite result
below was measured with those binaries; each result names its actual source
revision and job.

Historical results are attributed individually below. "No receipt found" means
that no matching receipt was found in the named job's preserved evidence.

| Suite/result | Build | Source commit | Job | Result |
|---|---|---|---|---|
| `pq_testnet_schedule_tests` | default | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | Exit 0; 3/3 cases and 150/150 assertions. |
| `pq_testnet_schedule_tests` | scheduled | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | Exit 0; 3/3 cases and 149/149 assertions. |
| `versionbits_tests` | default | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | Exit 0; 3/3 cases and 28,432/28,432 assertions. |
| `versionbits_tests` | scheduled | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | No receipt found. |
| `pq_version_identity_tests` | default | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | Exit 0; 3/3 cases and 42/42 assertions. |
| `pq_version_identity_tests` | scheduled | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | No receipt found. |
| `pq_testnet_schedule_tests` | default | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | Exit 0; 3/3 cases and 150/150 assertions. |
| `pq_testnet_schedule_tests` | scheduled | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | Exit 0; 3/3 cases and 149/149 assertions. |
| `pq_version_identity_tests` | default | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | Exit 0; 3/3 cases and 49/49 assertions. |
| `pq_version_identity_tests` | scheduled | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | Exit 0; 3/3 cases and 49/49 assertions. |
| `pq_cap_tests` | default | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | 35/35 cases and 3,378/3,378 assertions passed in the full run. |
| `pq_cap_tests` | scheduled | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | 34/35 cases and 3,377/3,378 assertions passed in the full run; `pq_deployment_window_is_per_network` failed its old unscheduled-testnet timeout expectation. |
| `versionbits_tests` | default | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | 3/3 cases and 28,230/28,230 assertions passed in the full run. |
| `versionbits_tests` | scheduled | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | 3/3 cases and 28,390/28,390 assertions passed in the full run. |
| Full `test_bitcoin` | default | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | Exit 201; 520/522 cases and 5,453,607/5,453,609 assertions passed. The two failures were `miner_tests/CreateNewBlock_validity` and `validation_block_tests/mempool_locks_reorg`. |
| Full `test_bitcoin` | scheduled | `ac59aba42700209aaf91fbd9790671c9b6ccdbbd` | `20261214193247-f031dabd` | Exit 201; 518/522 cases and 5,548,232/5,548,236 assertions passed. The failures were the same two PoW cases plus `pq_cap_tests/pq_deployment_window_is_per_network` and `pq_mldsa_tests/pqprofile_option`, both with old timeout expectations. |
| `test/pq/pq_testnet_schedule_test.py` | default | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | Exit 0; mainnet/regtest runtime checks and version checks on all three chains passed, with an explicit testnet-runtime SKIP naming the genesis defect. |
| `test/pq/pq_testnet_schedule_test.py` | scheduled | `2049a2b695b26313fb9f4b9390c6969d32129d4a` | `20261214155545-6084e1fd` | Exit 0; the same checks and explicit testnet-runtime SKIP passed. |
| Mutation `default-schedule` | default | `0faa40b241176e4bc2a998a7cd8a73a93e70edff` | `20261214155545-6084e1fd` | Green control exit 0, expected-red mutant exit 201, green restored test exit 0. |
| Mutations `mainnet-schedule`, `testnet-window`, `version-marker` | scheduled | `0faa40b241176e4bc2a998a7cd8a73a93e70edff` | `20261214155545-6084e1fd` | Each had green control exit 0, expected-red mutant exit 201 and green restored test exit 0. |

Job `20261218203909-205fe75b` then measured branch-head commit
`b6fd0b171902bfd585eaa25053cbc880a69bc174` in new default and scheduled build
copies, without changing source code. Every targeted suite exited 0. The full
runs exited 201 as detailed below.

| Suite/result | Build | Source commit | Job | Result |
|---|---|---|---|---|
| `pq_version_identity_tests` | default | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 3/3 cases and 49/49 assertions. |
| `pq_version_identity_tests` | scheduled | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 3/3 cases and 49/49 assertions. |
| `pq_testnet_schedule_tests` | default | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 3/3 cases and 150/150 assertions. |
| `pq_testnet_schedule_tests` | scheduled | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 3/3 cases and 149/149 assertions. |
| `pq_cap_tests` | default | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 35/35 cases and 3,378/3,378 assertions. |
| `pq_cap_tests` | scheduled | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 35/35 cases and 3,379/3,379 assertions. |
| `versionbits_tests` | default | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 3/3 cases and 28,302/28,302 assertions. |
| `versionbits_tests` | scheduled | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 0; 3/3 cases and 28,208/28,208 assertions. |
| Full `test_bitcoin` | default | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 201; 524/526 cases and 5,328,254/5,328,256 assertions passed. |
| Full `test_bitcoin` | scheduled | `b6fd0b171902bfd585eaa25053cbc880a69bc174` | `20261218203909-205fe75b` | Exit 201; 524/526 cases and 5,351,099/5,351,101 assertions passed. |

Each `b6fd0b171902bfd585eaa25053cbc880a69bc174` full run had exactly the two
KNOWN `nLastPOWBlock`-related failures `miner_tests/CreateNewBlock_validity`
and `validation_block_tests/mempool_locks_reorg`, both rejecting proof-of-work
at height 111. No NEW failure occurred. The scheduled-only `pq_cap_tests` and
`pq_mldsa_tests` failures recorded at `ac59aba` no longer appeared at `b6fd0b1`.

The option is off by default. A grep of the release/beta build paths for
`--enable-pq-testnet-schedule` found no matches (expected no-match exit 1), as
recorded in WP1b `release-paths-schedule-flag-final.log`. No release or beta
path enables the testnet schedule.

## What is proven / what is not proven

- **Proven with the released binary R:** on isolated regtest, R interoperates
  only through height 110 in the existing [mixed-node matrix](../mixed_post_MATRIX.md),
  which is unchanged by this document. In testnet mode, nothing is proven beyond
  the confirmed fact that R—and independently R-src and stock P—reject the
  serialized testnet genesis at height 0. The checksum and isolation controls
  are proven, but no chain-growth or interoperability row passed.
- **Not proven with R:** STARTED, LOCKED_IN or ACTIVE validation, and every
  post-activation row in the matrix above. Those results remain proven only
  with **U** (the release plus the regtest PoW cutoff), as documented in
  `test/pq/mixed_post_MATRIX.md`; they are not released-R results.
- The label **"soft fork verified in test" is not widened** by this work.
  WP1b proves build-time scheduling isolation and runtime-safe behavior on
  mainnet/regtest, not testnet activation with R.
- Testing R through activation would require a chain that R can start. Neither
  regtest (because released R has the stock PoW-only cutoff at height 110) nor
  testnet (because its serialized genesis fails the release PoW check) provides
  such a chain under the released parameters. This document does not choose an
  alternative and does not propose a hard fork or a genesis change.
