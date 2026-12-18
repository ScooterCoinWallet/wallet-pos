# PQ schedule build test matrix

The unit tests support the default build and both mutually exclusive, test-only
schedule builds. The matrix below was measured on source revision
`8ad36049141a98d739ea9a15bfc1675e5978c028`. Every full run executed its
complete test set directly, without an output pipe, and was judged by its exit
code. The main-parameter build has three additional guard test cases.

| Build | Configure schedule option | Source commit | `test_bitcoin` cases | Exit code | Failures |
| --- | --- | --- | ---: | ---: | --- |
| Default | none | `8ad36049141a98d739ea9a15bfc1675e5978c028` | 526 | 0 | none |
| Testnet schedule | `--enable-pq-testnet-schedule` | `8ad36049141a98d739ea9a15bfc1675e5978c028` | 526 | 0 | none |
| Main-parameter schedule | `--enable-pq-mainparams-schedule` | `8ad36049141a98d739ea9a15bfc1675e5978c028` | 529 | 0 | none |

The default build continues to prove that both mainnet and testnet are
unscheduled (`nStartTime == 0`, `nTimeout == 0`, and the corresponding FAILED
versionbits state at the first period boundary). The main-parameter build
proves bit 3, start time 1477265354 and `NO_TIMEOUT`; the testnet build proves
bit 3, start time 1596107187 and `NO_TIMEOUT`. Version and user-agent checks
also distinguish the two schedule markers.

## Commands

Each variant was exported from the same revision and built in its own source
directory. `SCHEDULE_OPTION` is the option shown in the table and is empty for
the default build. `DEPS` is the local read-only dependency prefix containing
the verified liboqs and Berkeley DB installations.

```bash
./autogen.sh
./configure $SCHEDULE_OPTION \
  --enable-wallet --with-incompatible-bdb --without-gui \
  --without-miniupnpc --without-bip70 --enable-tests --disable-bench \
  --disable-zmq --with-liboqs="$DEPS/oqs/oqs-install" \
  BDB_CFLAGS="-I$DEPS/bdb/usr/include" \
  BDB_LIBS="$DEPS/bdb/usr/lib/x86_64-linux-gnu/libdb_cxx.a"
nice -n 10 unshare -Urn make -j2
timeout 540 unshare -Urn ./src/test/test_bitcoin
```

The touched suites were also run individually in every variant, each with exit
code 0:

```bash
for suite in \
  miner_tests validation_block_tests pq_cap_tests pq_mldsa_tests \
  pq_preactive_tests pq_testnet_schedule_tests pq_version_identity_tests
do
  timeout 540 unshare -Urn ./src/test/test_bitcoin --run_test="$suite" || exit $?
done
```

Before the fixes, the unchanged main-parameter build ran 528 cases and exited
201 with 15 detected failures. Thirteen were schedule/version expectations and
two were PoW fixtures crossing regtest's last PoW block at height 110. Mutation
runs restored the old main-parameter start-time expectation, a default zero
start-time expectation, the 110-block miner fixture, and the depth-12 reorg
fixture separately; each mutation exited 201, and each exact restoration
returned to exit 0.
