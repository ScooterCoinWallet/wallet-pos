# PQ mempool, relay and fee-market lanes

This document describes the post-quantum (PQ) **policy** lanes on the
`pq-wallet-dev` prototype branch. The instructions are for an operator of an
isolated regtest node. Use only synthetic keys and values, loopback-only peers,
and the private network namespace described in
[the PQ regtest build guide](pq-regtest-build.md). Do not use this prototype on
mainnet or testnet.

The [PQ harness guide](../test/pq/README.md) gives the complete build and test
setup. The C++ and Python tests named below are the executable specification of
these rules.

## PQ transaction classification

Classification uses the existing `IsPqMldsaSpend` and
`GetEffectiveWitnessProgram` helpers against the transaction's prevouts. It does
not duplicate witness-program detection and does not inspect the witness profile
to decide the class.

A transaction is **PQ-classed** when at least one input spends an effective
witness version 1 program of exactly 32 bytes, either native or P2SH-wrapped.
The consequences are deliberate:

- Creating a PQ output does not make an otherwise classical transaction PQ.
- A mixed classical and PQ spend is PQ-classed. Its entire weight, virtual size,
  fee and allocation usage belong to the PQ lane; there is no classical discount.
- A classical child that spends a classical output of a PQ parent remains
  classical. If an atomic package contains a PQ member, only the PQ members
  contribute to PQ weight and count limits.
- Coinbase and coinstake are not ordinary mempool transactions. Their separate
  consensus restrictions are unchanged.

`MemPoolAccept::PreChecks` computes the class once after prevouts and fees are
available. It stores the result on `CTxMemPoolEntry`; `CTxMemPoolEntry::IsPq()`
is the cached class used by accounting, block assembly, announcements and fee
estimation.

## Mempool lane

### Ordering before ML-DSA verification

For every candidate, including an RBF replacement, the cheap PQ work precedes
`PrecomputedTransactionData` and all script verification:

1. classify against prevouts;
2. check the PQ entry allocation and the applicable global, rolling PQ and
   static PQ fee floors;
3. for a network-received transaction, acquire its per-peer PQ relay slot and
   charge its serialized bytes;
4. after RBF conflicts and their descendants are known, recheck the package's
   PQ weight or count and the fee floors, excluding conflicting entries from
   the replacement's ancestor totals;
5. only then run policy and consensus script checks.

The relay charge is made at most once even though the lane check runs twice. A
package rejected by the second pass can therefore already carry that single
first-pass charge, but it reaches no ML-DSA verification. Transactions restored
from disconnected blocks have no relay callback and are not charged.

The `pq_mempool_tests` C++ cases use the process-wide ML-DSA verification counter
to prove zero library calls for rejected low-fee, over-cap and relay-budget
transactions. `pq_lane_relay_test.py` proves the same ordering from raw-peer node
logs and checks the exact verification increment for accepted one-input spends.

### Size limits and minimum fee

`-maxpqmempool=<n>` limits the sum of PQ entry allocation usage, not merely the
sum of serialized transaction sizes. PQ entries also count toward the ordinary
`-maxmempool` usage; the lane is not additional memory outside the global pool.

| Setting | Default | Bounds and meaning |
|---|---:|---|
| `-maxmempool=<n>` | 300 | Existing global allocation limit in MB. Its existing startup bounds still apply. |
| `-maxpqmempool=<n>` | 8 | PQ allocation limit, converted to `n * 1,000,000` bytes. Integer range 1 through the validated `-maxmempool` value. |
| `PQ_MIN_RELAY_TX_FEE` | 1000 sat/kvB | Compile-time static PQ relay floor (`0.00001` coin/kB). There is no runtime option for this value. |

For an ordinary PQ admission the required rate is the maximum of the global
rolling minimum, the PQ rolling minimum, `PQ_MIN_RELAY_TX_FEE`, and the ordinary
`minRelayTxFee`. The comparison uses the entry's modified fee and virtual size.
Disconnected-block restoration bypasses these fee floors, but never bypasses the
PQ allocation or package-cap checks.

A single PQ entry larger than the lane allocation limit is rejected. In weight
mode, the candidate plus all non-conflicting PQ ancestors must not exceed the
active `-pqcapweight`; in count mode their number must not exceed
`-pqcapcount`. Classical ancestors stay in the package but add no PQ weight or
count. This mempool precheck does not replace the consensus cap in block
validation.

### Eviction and rolling minima

Normal admission trims the PQ lane first and then the shared pool:

- `TrimPqToSize` removes the worst PQ-rooted package by descendant score until PQ
  allocation usage fits. All descendants, including classical ones, leave with
  the selected root. Only this lane-local eviction raises the PQ rolling fee.
- Under global pressure, `TrimToSize` removes PQ-rooted packages first while any
  PQ entries remain, preserving standalone classical transactions from PQ spam.
  Global trimming does not raise the PQ rolling fee. Once no PQ entries remain,
  ordinary classical trimming resumes and maintains the classical rolling fee.

The two rolling minima decay independently after a block. The nominal half-life
is 12 hours, reduced to 6 hours below half of the relevant size limit and 3 hours
below one quarter. A rolling value below half of `incrementalRelayFee` becomes
zero. The effective admission and announcement floors still include the static
and peer-specific values described here.

### Packages, CPFP and replacement

The usual ancestor/descendant limits and BIP 125 rules remain in force. A
replacement is classified from its own inputs, so RBF can change a transaction
from PQ to classical or from classical to PQ. Its class, allocation usage,
package totals and fee floor are evaluated before scripts. Ordinary rules still
require a higher feerate, sufficient absolute fees and incremental relay fee.

A high-fee child cannot move a PQ ancestor past the block cap. Mempool package
admission rejects a package whose PQ members can never fit an empty capped
block. During block assembly, a package that fits the mempool but not the cap
room remaining is skipped atomically; see below.

### Reorganisation handling

Transactions from disconnected blocks are re-added in reverse disconnect order
with fee-limit bypass, then ancestor state is rebuilt. They remain subject to PQ
lane capacity and package limits and are not charged to a peer's relay bucket.
Mempool size limits are applied again afterwards. If the reorg crosses back
below activation, existing PQ-output transactions, PQ spends and their
descendants are removed recursively. Ordinary maturity and locktime reorg rules
are unchanged.

### Mempool RPC

- `getmempoolinfo.pq` contains:
  - `size`: PQ transaction count;
  - `bytes`: sum of PQ virtual sizes;
  - `usage`: PQ entry allocation usage;
  - `maxpqmempool`: configured PQ allocation limit in bytes;
  - `pqmempoolminfee`: maximum of the PQ rolling and static PQ relay floors;
  - `pqminrelaytxfee`: static PQ relay floor.
- `getmempoolentry.<txid>.pqclass` is the cached class.
- `getrawmempool true` includes the same `pqclass` Boolean in every entry.

Fee values use the RPC's normal coin/kB representation; sizes and weights are
integers.

## Per-peer relay policy

Each connection has an independent PQ token bucket and in-flight counter:

| Option or constant | Default | Bounds and meaning |
|---|---:|---|
| `-pqrelaybytespersec=<n>` | 8000 bytes/s | Refill rate for each peer's PQ token bucket; range 1..100,000,000. |
| `-pqrelayburst=<bytes>` | 1,200,000 bytes | Initial tokens and burst ceiling for each peer; range 1..100,000,000. |
| `MAX_PEER_PQ_TX_IN_FLIGHT` | 10 | Compile-time maximum simultaneously processed PQ transactions from one peer. |

The bucket charges full serialized transaction bytes, including witness data.
Refill uses steady-clock time, preserves fractional bytes, never moves its epoch
backwards and saturates at the burst limit. Missing-input orphans are not
charged; if a later parent makes them processable, each accepted orphan attempt
is charged once. Exhausting a budget is a policy rejection, not by itself a ban
or disconnect.

Announcements use the cached class. A PQ announcement must meet the maximum of
the peer's ordinary `feefilter`, the PQ rolling minimum and the static PQ relay
floor. Classical announcement filtering retains its existing behaviour. This
applies to trickle inventory and BIP35 `mempool` responses.

Two protocol limitations are explicit:

- An `inv` contains only a txid, so the receiver cannot know its class before
  download. The existing 100 shared transaction-request slots therefore are not
  strictly reserved by class; the separate limit of 10 applies once a received
  transaction is classified and processed.
- The single existing `feefilter` message cannot express two fee markets.
  Class-aware announcement selection is local behaviour. A distinct PQ
  `feefilter` message would be a peer-to-peer protocol change and is not
  implemented here.

These limits are denial-of-service controls, not Sybil protection. An attacker
can open more connections or pay higher fees.

## Class-aware block assembly

PoW templates and the wallet staker's PoS templates use the same
`BlockAssembler` selection logic and cached entry class.

| Setting | Default | Meaning |
|---|---:|---|
| `-blockmintxfee=<amt>` | 1000 sat/kvB | Existing classical package minimum; parsed with the normal money parser. |
| `DEFAULT_BLOCK_MIN_PQ_TX_FEE` | 2000 sat/kvB | Compile-time PQ package minimum. There is no separate runtime PQ option. |

Candidates remain in one global descending ancestor-feerate order. The first
package below its class minimum cuts off only that class, so a low classical fee
does not stop high-fee PQ selection and a low PQ fee does not stop classical
selection. Size/sigops failures use the existing near-full-block cut-off of more
than 1000 consecutive failures. In a mixed mempool the other class receives a
fresh budget; a single-class mempool retains the upstream early exit. Successful
selection resets the common streak. PQ-cap skips and below-minimum fee skips do
not count as failures.

For every candidate package, assembly sums only its PQ members' full weight and
count and checks the selected consensus mode:

- weight mode requires the candidate total plus package PQ weight to remain at
  or below `pqCapWeight`;
- count mode checks both the candidate's PQ count and the rolling window count.

A package that would exceed either applicable limit is skipped in full. Parent
and child are never split to evade the cap. Classical capacity is not separately
reserved: unused classical room does not enlarge the PQ cap, and no forced 90%
classical cap was added.

Before returning a PoW template and again in the PoS template path before
signing, `CheckPqCapBlock` recounts the completed candidate through the consensus
helper. A failure returns no template with internal reason `PQ_CAP_INVALID` and
is retryable by the staker. Count-mode history failure uses
`PQ_WINDOW_HISTORY_UNAVAILABLE` and is also retryable. While that history is
unreadable, `getblocktemplate` and the internal `generateBlocks` helper return
JSON-RPC `RPC_MISC_ERROR` (code `-1`) with the exact message `PQ cap window history
unavailable`; other null-template failures retain their existing RPC errors.
The wallet staker logs the unavailable window, waits its normal staking polling
interval and retries instead of exiting. Its RAII priority guard restores
`THREAD_PRIORITY_LOWEST` on every normal, break and early-return exit from the
signing and template-fill scope, including these retry paths. After signing,
`CheckPqCoinstakeOutput` runs before PoS publication, covering coinstake outputs
that did not exist in the dummy template.

The final recount is a guard, not permission to alter the consensus accept or
reject decision. `ConnectBlock` remains the backstop.

## Independent fee estimators

`CBlockPolicyEstimator` owns two `CBlockPolicyEstimatorLane` engines. Mempool
addition and block processing route entries by `CTxMemPoolEntry::IsPq()`. By
contrast, `removeTx` calls both lane engines and only the lane holding the hash
removes it; `FlushUnconfirmed` likewise calls both engines so each clears its
own unconfirmed state. Classical congestion therefore does not enter PQ history,
and an uncleared PQ queue does not enter classical history.

### RPC arguments and results

Both estimation RPCs accept an optional final `lane` string:

```text
estimatesmartfee conf_target ( estimate_mode ) ( "classical"|"pq" )
estimaterawfee conf_target ( threshold ) ( "classical"|"pq" )
```

The default is `classical`. `estimatesmartfee` retains `CONSERVATIVE` as its
default mode; `estimaterawfee` retains threshold `0.95`. An invalid lane returns
`Invalid lane parameter; expected "classical" or "pq"`.

For `lane="pq"`, `estimatesmartfee` additionally returns:

- `pq.queueweight`: total weight of current PQ mempool entries in weight units;
- `pq.oldestentryage`: age in seconds of the oldest PQ entry, or zero for an
  empty lane.

Queue context is present even when no estimate is available. Classical responses
have no `pq` object. `estimaterawfee` routes each horizon to the selected engine
but has no extra queue object.

Insufficient history never falls back to the static relay fee or the other
lane. `estimatesmartfee` omits `feerate` and reports
`Insufficient data or no feerate found`; an insufficient raw-fee horizon omits
`feerate` and reports `Insufficient data or no feerate found which meets
threshold`. A forecast is historical estimation, not a guarantee of inclusion in
the capped lane.

### Fee-estimate persistence

The new `fee_estimates.dat` outer format marker is the little-endian 32-bit value
`0x50514631` (`PQF1`), followed by the writing client version and both lane
engines. An old reader rejects this as an up-version file instead of
misinterpreting PQ bytes as classical history.
A current reader can load a legacy one-engine file into the classical lane and
starts the PQ lane empty. Reads are transactional: corrupt or truncated lane
data is rejected without replacing live estimates.

## Options and reject strings

The consensus/profile options are repeated here because the mempool package
precheck mirrors the selected cap. Their full startup and activation semantics
are in [the build guide](pq-regtest-build.md#pq-transaction-caps).

| Option | Default | Bounds |
|---|---:|---|
| `-pqprofile=mldsa65|mldsa44` | `mldsa65` | Regtest only; exactly one enabled profile. |
| `-pqcap=weight|count` | `weight` | Regtest only. |
| `-pqcapweight=<WU>` | 400,000 | 1..4,000,000 WU. |
| `-pqcapcount=<N>` | 4 | 2..4 transactions per block. |
| `-pqcapwindow=<Y>` | 24 | 1..256 blocks including the candidate. |
| `-pqcapwindowmax=<X>` | 48 | 1..1,000,000 and at least N. |
| `-maxpqmempool=<n>` | 8 | 1..validated `-maxmempool`. |
| `-pqrelaybytespersec=<n>` | 8000 | 1..100,000,000 bytes/s. |
| `-pqrelayburst=<bytes>` | 1,200,000 | 1..100,000,000 bytes. |

The PQ-specific transaction or block reject strings are:

| String | Meaning |
|---|---|
| `pqmldsa-not-active` | A scheduled deployment is not ACTIVE for this PQ output or spend. |
| `pq-lane-package-too-large` | PQ entry allocation or PQ package weight/count exceeds its limit. |
| `pq-mempool-min-fee-not-met` | Modified fee is below the applicable PQ/global fee maximum. |
| `pq-relay-byte-budget` | The sending peer lacks enough PQ relay tokens. |
| `pq-relay-in-flight-limit` | The sending peer already has 10 PQ transactions being processed. |
| `bad-pqcap-weight` | Block exceeds the consensus PQ weight cap. |
| `bad-pqcap-count` | Block exceeds the consensus per-block PQ count. |
| `bad-pqcap-window` | Block exceeds the consensus rolling-window count. |
| `bad-pqcap-window-history` | Required bounded count history cannot be read; validation fails closed. |
| `bad-pqmldsa-coinbase-output` | A PoW coinbase creates a native PQ output after activation. |
| `bad-pqmldsa-coinstake-output` | A coinstake creates a native PQ output after activation. |

The existing PoS empty-coinbase rule can reject a PoS fixture first as
`bad-cb-missing`; that ordering is intentional. Standard upstream transaction,
RBF, script and policy errors are unchanged and are not renumbered here.
`mempool full` remains possible when the admission itself is removed by size
trimming.

Startup validation errors for the three lane options are:

```text
-maxpqmempool must be at least 1 MiB and no greater than -maxmempool (<n> MiB).
-pqrelaybytespersec must be between 1 and 100000000 bytes per second
-pqrelayburst must be between 1 and 100000000 bytes
```

## Regression tests

Build P with tests enabled and run the focused C++ suites:

```bash
src/test/test_bitcoin --run_test=pq_mempool_tests
src/test/test_bitcoin --run_test=pq_fees_tests
src/test/test_bitcoin --run_test=pq_cap_tests
```

Run all node-level lane tests through the harness from the exported P source:

```bash
timeout 900 test/pq/run.sh \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --suite lanes --profile mldsa65 --cap weight \
    --build-dir "$PQ_WORK/harness" --workdir "$PQ_WORK/lanes-65-weight"
```

Use a fresh workdir for every run. `--profile mldsa44` selects the other profile
and `--cap count` exercises count-plus-window mode. `--suite lanes` runs all four
lane files in the selected mode, and `--suite all` includes that same lane run:
weight by default, or count with `--cap count`. The mempool, miner and fee files
select their P-node cap from `PQ_CAP`. The relay file applies it to both P and
its receiver Q, asserts the mode reported by both nodes, and executes its
count-mode parent/child/over-cap ordering branch in a count run. Each
`pq_lane_*_test.py` file can also be run directly with the harness environment
described in the PQ test guide.

Coverage by file:

- `pq_lane_mempool_test.py`: RPC class/accounting, cheap-check rejection,
  native/wrapped/mixed classification, RBF in both directions, package limits,
  lane and global eviction, rolling-fee bypass and reorg restoration.
- `pq_lane_relay_test.py`: byte-budget and refill behaviour, zero-script rejection
  ordering, exact accepted-spend verification increments, orphan charging,
  classical relay survival and class-aware trickle/BIP35 announcements.
- `pq_lane_miner_test.py`: both fee floors, PoW and PoS selection, over-cap
  rejection and atomic CPFP skipping.
- `pq_lane_fees_test.py`: independent estimates, insufficient history, queue
  statistics, restart persistence and safe legacy-file handling.

In count mode, `--suite cap` (including the cap portion of `--suite all`) runs
`pq_cap_test.py` and then `pq_staker_retry_test.py`. The latter moves synthetic
`rev*.dat` files aside, restarts P with `-checklevel=0` so startup verification
does not hide the runtime read failure, checks the dedicated RPC error and at
least two real staker retries, then restores the files and requires a staked
block. Weight-mode cap runs omit this count-window-only test.

## What this is not

- **Policy, not new consensus behaviour.** This lane work changes admission,
  relay, estimation and template selection. It does not change `ConnectBlock`,
  `CheckBlock`, the cap's accept/reject decision or script-verification
  semantics.
- **No mainnet activation.** No deployment is scheduled or activated on mainnet
  or testnet by this work. Do not use the prototype there.
- **Shape-based policy still exists outside regtest.** Native or revealed
  P2SH-wrapped v1/32 spends can be tagged as PQ on other chains even while the
  deployment is inactive. Consequently the mempool class, lane allocation and
  package policy, per-peer relay limits, `pqclass`, and estimator routing can
  apply to that shape there. This does **not** activate ML-DSA verification or
  the consensus PQ cap on those chains and is not a recommendation to relay such
  transactions outside isolated regtest.
- **Not Sybil protection or a migration guarantee.** Per-peer budgets and fee
  floors bound cheap abuse but cannot distinguish a genuine migration from paid
  spam and cannot stop an attacker with many peers. The consensus cap and fee
  auction remain necessary.
- **No guaranteed block share beyond the PQ maximum.** The two fee markets avoid
  premature fee cut-offs; they do not reserve unused capacity for either class.

### Bounded oldest-entry lookup

The `pq_entry_time` ordered, non-unique multi-index is keyed by `(IsPq(),
GetTime())`. When `removeUnchecked` removes the cached oldest PQ entry, it starts
at `equal_range(true).first` and steps once only if that iterator is the entry
being removed. The lookup therefore visits at most two entries and costs
O(log n), independently of the number of classical entries or same-second PQ
entries. `GetPqQueueStats` remains constant-time. When mempool sanity checks are
enabled, `check()` also verifies that the PQ index range contains exactly the
PQ entries present in `mapTx` and that its first timestamp equals the cached
oldest-entry time.
