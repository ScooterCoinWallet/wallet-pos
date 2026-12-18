# Private main-chain PQ schedule build option

`--enable-pq-mainparams-schedule` is a **test-only, opt-in** configure option for
an isolated **private** chain that uses the main-chain parameters. It is **off by
default** and must never be passed to a release, beta, Gitian or Guix build.
It does **not** schedule or approve activation on any public network: a flagged
binary refuses to start on main-chain parameters unless it is explicitly told
that it runs on a private chain and its network configuration is loopback-only.

Its purpose is a soft-fork compatibility test in which the unmodified released
binary follows a private main-parameter chain through PQ activation. Regtest
cannot reach proof-of-stake with the released parameters, and testnet cannot
start (see [the testnet option](pq-testnet-schedule.md)).

## Exact build-variant difference

The option defines `ENABLE_PQ_MAINPARAMS_SCHEDULE`. In `CMainParams` only, it
changes `DEPLOYMENT_PQ_MLDSA` from `{bit 3, start 0, timeout 0}` to:

- `start_time = 1477265354`, the main genesis timestamp, so a private chain
  enters STARTED at its first 576-block period boundary whose median time has
  passed that value (every block after genesis). The deployment only counts
  signalling on proof-of-stake blocks, so the first window that can lock in is
  the first full window after the private chain's last proof-of-work block;
- `timeout = Consensus::BIP9Deployment::NO_TIMEOUT`, so the experiment cannot
  expire while its chain is being built.

Nothing else changes: bit 3, confirmation window 576, threshold 432, PQ
confirmation window 576 and threshold 432, PQ resource limits, PoW/PoS limits and
retargeting, `nLastPOWBlock` 385021, BIP34/65/66 heights, minimum chain work,
default assume-valid hash, checkpoints, chain transaction data, genesis block,
message start, default port, address prefixes and DNS seeds are identical to the
default build. Testnet and regtest parameters are unchanged.

`CMainParams` enables exactly one ML-DSA profile in both builds:
`pqEnabledProfiles = PqProfileMaskBit(PQ_PROFILE_ID_MLDSA65)` (mask value 4,
ML-DSA-65 only). This option does not change it.

The option cannot be combined with `--enable-pq-testnet-schedule`; configure and
the compiler both refuse the combination.

## Runtime flag and guard

A flagged binary adds the option `-pqprivatemainparams`. On main-chain
parameters it **refuses to start** (exit status 1, before any network or block
database is opened) unless all of the following hold. The check runs in
`AppInitParameterInteraction` after the standard parameter interactions, so the
values below are the effective values:

| Rule | Error (prefixed `Error: pqprivatemainparams: `) |
| --- | --- |
| `-pqprivatemainparams` is given | `this test-only build schedules DEPLOYMENT_PQ_MLDSA ... must never join the public network ...` |
| at least one `-connect`, not `-noconnect` | `at least one -connect=<loopback address> is required` |
| every `-connect`, `-addnode`, `-seednode`, `-externalip` is a numeric 127.0.0.0/8 or `::1` address (host names are never resolved and are refused; `0.0.0.0` is refused) | `-connect must be a numeric 127.0.0.0/8 or ::1 address, got '...'` (likewise for the other options) |
| no `-proxy` and no `-onion` (a proxy can relay to a routed network even from loopback) | `-proxy is not allowed` / `-onion is not allowed` |
| no `-zmqpub*` argument from the command line or config file, including empty, negated, high-water-mark and future publisher names (an endpoint need not be loopback) | `-zmqpub<name> is not allowed in the private main-parameter build` |
| `-dnsseed`, `-discover`, `-upnp`, `-listenonion` are effectively 0; `-forcednsseed` is not 1 | `-dnsseed=0 is required` (likewise) |
| `-listen=0`, or every `-bind`/`-whitebind` is a numeric loopback address and at least one is given | `-listen=0 or a loopback -bind/-whitebind is required`, `-bind must be ...`, `-whitebind must be ...` |

On testnet or regtest the flagged binary behaves like a default build, and
`-pqprivatemainparams` is refused there (`only valid with main-chain parameters`).
When the guard passes, the node logs a startup warning naming the test-only build.

The guard is a startup check. It does not filter the `addnode` RPC: the private
chain must additionally run in a network namespace whose only interface is
loopback, as the test below does, and RPC must stay bound to loopback. The
reviewed proposal to filter the `addnode` RPC was rejected by the operator;
namespace isolation, rather than RPC filtering, is the defence.

In a **default build** `-pqprivatemainparams` is not a registered option. On the
command line it is rejected (`Error parsing command line arguments: Invalid
parameter -pqprivatemainparams`, exit status 1). In a configuration file it is
ignored (`Ignoring unknown configuration value pqprivatemainparams` in
`debug.log`) and the deployment stays unscheduled. It cannot enable anything.

## Version marker

A flagged binary carries `pqmainsched` in `scootercoind -version`,
`scootercoin-cli -version` (`v0.21.0-beta1-pqmainsched`), `getnetworkinfo`
`subversion` and the P2P user agent (`/Scootercoin:0.21.0(beta1; pqmainsched)/`).
The numeric client and protocol versions are unchanged. A default binary has no
marker.

## Build and run

Configure a flagged private-test build by adding only the option to an
otherwise ordinary local configure line, for example:

```bash
./configure --enable-pq-mainparams-schedule \
  --enable-wallet --with-incompatible-bdb --without-gui --without-miniupnpc \
  --without-bip70 --enable-tests --disable-bench --disable-zmq \
  --with-liboqs=/absolute/oqs-install \
  BDB_CFLAGS=-I/absolute/bdb/usr/include \
  BDB_LIBS=/absolute/bdb/usr/lib/x86_64-linux-gnu/libdb_cxx.a
```

Start a flagged node only inside a network namespace whose only interface is
loopback, with fixed non-default ports, for example:

```bash
scootercoind -pqprivatemainparams -datadir=/fresh/private/datadir \
  -listen=1 -bind=127.0.0.1:41001 -port=41001 -connect=127.0.0.1:41002 \
  -dnsseed=0 -discover=0 -upnp=0 -listenonion=0 -onlynet=ipv4 \
  -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=41101
```

A default configure invocation leaves the option disabled. Release and beta build
inputs must not pass it. Check with:

```bash
git grep -n -- '--enable-pq-mainparams-schedule' -- \
  contrib/gitian-descriptors contrib/guix contrib/pq-beta ci build_msvc .github \
  .appveyor.yml .cirrus.yml .travis.yml
# Expected: no matches (exit status 1).
```

## Tests

`src/test/pq_mainparams_schedule_tests.cpp` builds main, testnet and regtest
parameters without reading blocks from disk. It pins every enumerated consensus
field, the genesis block, network identity and all main checkpoints, and permits
only the documented start time and timeout difference in a flagged build. It
evaluates versionbits state on synthetic headers, checks the version marker,
checks that a default build does not register `-pqprivatemainparams`, and, in a
flagged build, runs the guard on accepted and refused argument sets:

```bash
src/test/test_bitcoin --run_test=pq_mainparams_schedule_tests
```

A flagged build intentionally fails the default-build pins in other suites
(`pq_version_identity_tests`, `pq_testnet_schedule_tests`, the main-chain
`nTimeout` checks in `pq_mldsa_tests` and `pq_cap_tests`, and the main-chain
"unscheduled means permanently unprotected" check in `pq_preactive_tests`). Those
failures are the expected signature of a flagged build; run the full unit test
suite on a default build.

`test/pq/pq_mainparams_schedule_test.py` re-executes itself in a fresh user,
network and PID namespace, proves that it has only loopback, no routes and no
external connectivity before and after every node start and stop, and uses only
ports 41000-41999 and fresh data directories. Run the default build first, then
the flagged build:

```bash
python3 test/pq/pq_mainparams_schedule_test.py \
  --daemon /absolute/default/src/scootercoind \
  --cli /absolute/default/src/scootercoin-cli \
  --expect default --source-commit FULL_SOURCE_COMMIT \
  --workdir FRESH_DEFAULT_WORK --evidence-dir DEFAULT_EVIDENCE \
  --output DEFAULT_EVIDENCE/observations.json --port-base 41000

python3 test/pq/pq_mainparams_schedule_test.py \
  --daemon /absolute/flagged/src/scootercoind \
  --cli /absolute/flagged/src/scootercoin-cli \
  --expect scheduled --source-commit FULL_SOURCE_COMMIT \
  --baseline DEFAULT_EVIDENCE/observations.json \
  --workdir FRESH_SCHEDULED_WORK --evidence-dir SCHEDULED_EVIDENCE \
  --output SCHEDULED_EVIDENCE/observations.json --port-base 41100
```

The default run proves the flag is rejected on the command line, ignored in a
configuration file, and that the deployment is unscheduled on a fresh main-chain
datadir at height 0. The flagged run proves each refusal (no flag, flag set to 0,
non-loopback or `0.0.0.0` `-connect`, missing `-connect`, `-dnsseed=1`,
`-discover=1`, `-upnp=1`, `-listenonion=1`, non-loopback `-bind`, `-listen=1`
without a bind, `-proxy`, `-zmqpubrawblock` on the command line,
`zmqpubhashtx` in the config file, the flag on regtest) with exit status 1 and
the documented error. It then starts two flagged nodes connected to each other over
loopback and checks the scheduled deployment and the marker in both version
outputs, `getnetworkinfo` and the peer's user agent. Finally it compares the
consensus view and version text with the default run. Testnet runtime is an
explicit skip because of the testnet genesis defect; testnet parameters are
covered by the unit test. Each row writes a receipt with binary hashes, source
commit, sanitized argv with the reason for every non-default option, chain tip
and deployment state.
