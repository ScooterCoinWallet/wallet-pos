# Isolated testnet PQ schedule build option

`--enable-pq-testnet-schedule` is a **test-only, opt-in** configure option for a
private chain grown from the testnet genesis. It is **off by default** and must
never be enabled for a release, beta, Gitian or Guix build. It does not schedule
or approve activation on any public network.

The option defines `ENABLE_PQ_TESTNET_SCHEDULE`. In `CTestNetParams` only, this
changes `DEPLOYMENT_PQ_MLDSA` from `{bit 3, start 0, timeout 0}` to:

- `start_time = 1596107187`, the testnet genesis timestamp, so a private chain
  can enter STARTED immediately;
- `timeout = Consensus::BIP9Deployment::NO_TIMEOUT`, so an isolated activation
  experiment cannot expire while its chain is being constructed.

The confirmation window (2016), threshold (1512), enabled ML-DSA-65 profile,
PoW/PoS rules and every other consensus parameter remain unchanged. Mainnet and
regtest are unchanged. A flagged binary carries `pqtestnetsched` in
`scootercoind -version`, `scootercoin-cli -version`, `getnetworkinfo.subversion`
and the P2P user agent; its numeric version remains unchanged.

Configure a flagged private-test build by adding only:

```bash
./configure --enable-pq-testnet-schedule [other local build options]
```

A default configure invocation leaves the option disabled. The release and beta
build inputs under `contrib/gitian-descriptors`, `contrib/guix`, `ci`,
`build_msvc` and the top-level CI descriptors do not pass this option. This can
be checked with:

```bash
git grep -n -- '--enable-pq-testnet-schedule' -- \
  contrib/gitian-descriptors contrib/guix ci build_msvc .github \
  .appveyor.yml .cirrus.yml .travis.yml
# Expected: no matches (exit status 1).
```

## Built-binary test

Build both variants from the same source commit. The default run produces a
baseline observation file; the scheduled run consumes it:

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

The test re-executes under `unshare -Urnpf --mount-proc`, raises loopback,
requires an empty routing table and a failed external connection, and starts
fresh peerless nodes sequentially on mainnet, testnet and regtest. Nodes use
`-connect=0 -dnsseed=0 -listen=0`, are stopped over RPC, and must leave no
daemon processes. Receipts contain binary hashes, source commit, sanitized argv,
chain tip, PQ deployment state and isolation evidence.

`getblockchaininfo` intentionally omits BIP9 entries whose timeout is before
2009. Therefore the default mainnet/testnet assertion checks both the actual
absence of `softforks.pqmldsa` and its normalized meaning: DEFINED with start and
timeout zero. The scheduled testnet entry must be present and STARTED with bit
3 and the values above. The scheduled run also compares all other readable
height-zero consensus fields and network metadata with the default baseline,
and requires mainnet and regtest PQ deployments to be identical.
