# Isolated testnet PQ schedule build option

`--enable-pq-testnet-schedule` is a **test-only, opt-in** configure option for a
future isolated chain using the testnet parameters. It is **off by default** and
must never be enabled for a release, beta, Gitian or Guix build. It does not
schedule or approve activation on any public network.

For a private chain with main-chain parameters, which avoids the testnet genesis
limitation below, see the separate
[private main-chain PQ schedule build option](pq-mainparams-schedule.md). The two
options cannot be combined.

## Current testnet genesis limitation

The option currently **cannot be exercised by a running testnet node**. The
testnet genesis in both release 0.20.1 and this branch is constructed with time
1596107187, nonce 398386 and `nBits = 0x1e0fffff`. Its actual hash is
`dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad`, but its
Scrypt proof exceeds the target encoded by `nBits`. A fresh testnet node therefore
rejects the genesis while reading it from disk, before RPC becomes available.
The configured `defaultAssumeValid` and genesis checkpoint name a different hash;
they do not repair the invalid proof.

This campaign does **not** change the genesis, checkpoint, proof-of-work rule or
any other consensus rule to bypass that defect. Runtime testnet activation tests
remain blocked independently of this build option. Mainnet and regtest runtime
tests, static testnet parameter tests and `-version` checks do not read the
testnet genesis from disk and remain usable.

## Exact build-variant difference

The option defines `ENABLE_PQ_TESTNET_SCHEDULE`. In `CTestNetParams` only, this
changes `DEPLOYMENT_PQ_MLDSA` from `{bit 3, start 0, timeout 0}` to:

- `start_time = 1596107187`, the testnet genesis timestamp, so a valid future
  private chain can enter STARTED at its first period boundary;
- `timeout = Consensus::BIP9Deployment::NO_TIMEOUT`, so an isolated activation
  experiment cannot expire while its chain is being constructed.

The default zero-length schedule cannot enter STARTED or ACTIVE: at the first
period boundary it expires directly from DEFINED to FAILED. The flagged schedule
uses the existing PoS-only signalling rule and does not itself activate PQ.

Every other consensus field is unchanged, including the confirmation window
(2016), threshold (1512), PQ confirmation window and threshold, enabled ML-DSA-65
profile, PQ resource limits, PoW/PoS rules, last PoW height (501), genesis hash,
and the other deployment. Mainnet and regtest are unchanged.

A flagged binary carries `pqtestnetsched` in `scootercoind -version`,
`scootercoin-cli -version`, `getnetworkinfo.subversion` and the P2P user agent;
its numeric version remains unchanged. A default binary has no such marker.

Configure a flagged private-test build by adding only:

```bash
./configure --enable-pq-testnet-schedule [other local build options]
```

A default configure invocation leaves the option disabled. Release and beta build
inputs under `contrib/gitian-descriptors`, `contrib/guix`, `contrib/pq-beta`,
`ci`, `build_msvc` and the top-level CI descriptors must not pass this option.
Check with:

```bash
git grep -n -- '--enable-pq-testnet-schedule' -- \
  contrib/gitian-descriptors contrib/guix contrib/pq-beta ci build_msvc .github \
  .appveyor.yml .cirrus.yml .travis.yml
# Expected: no matches (exit status 1).
```

## Tests

`src/test/pq_testnet_schedule_tests.cpp` constructs mainnet, testnet and regtest
parameters without reading blocks from disk. It hard-codes the default consensus
values, permits only the documented testnet schedule difference in a flagged
build, evaluates versionbits state on synthetic headers, and checks the version
marker in both variants:

```bash
src/test/test_bitcoin --run_test=pq_testnet_schedule_tests
```

The functional script checks daemon and CLI `-version` on all three chains and
starts fresh peerless mainnet and regtest nodes in a loopback-only namespace. Its
testnet runtime row is an explicit `SKIP` naming the genesis defect; it is not a
passing testnet activation result. Build the default variant first to produce a
baseline, then the flagged variant:

```bash
python3 test/pq/pq_testnet_schedule_test.py \
  --daemon /absolute/default/src/scootercoind \
  --cli /absolute/default/src/scootercoin-cli \
  --expect default --source-commit FULL_SOURCE_COMMIT \
  --workdir FRESH_DEFAULT_WORK --evidence-dir DEFAULT_EVIDENCE \
  --output DEFAULT_EVIDENCE/observations.json

python3 test/pq/pq_testnet_schedule_test.py \
  --daemon /absolute/scheduled/src/scootercoind \
  --cli /absolute/scheduled/src/scootercoin-cli \
  --expect scheduled --source-commit FULL_SOURCE_COMMIT \
  --baseline DEFAULT_EVIDENCE/observations.json \
  --workdir FRESH_SCHEDULED_WORK --evidence-dir SCHEDULED_EVIDENCE \
  --output SCHEDULED_EVIDENCE/observations.json
```

Receipts contain binary hashes, source commit, sanitized argv, chain tip and PQ
state where runtime is available, plus start/end isolation evidence. Nodes use
fresh data directories, synthetic RPC credentials, `-connect=0 -dnsseed=0
-discover=0 -upnp=0 -listen=0`, are stopped over RPC, and must leave no daemon
processes.
