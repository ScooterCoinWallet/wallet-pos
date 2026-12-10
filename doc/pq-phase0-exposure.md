# Phase 0: wallet-local public-key exposure

This document describes wallet-only inventory and migration helpers. They do not
change consensus, block validation, staking rules or relay policy. The implementation
uses only the loaded wallet's transaction history and its own unspent outputs. It
never scans another wallet and never queries an external system.

A published classical public key can never become hidden again. Moving funds to a
fresh output removes the exposed UTXOs; it does not erase the key from prior
transactions, blocks or message signatures.

## Exposure classes

`src/wallet/exposure.cpp` contains the single classifier used by `listexposure`,
`sweepkeyoutputs` and the receive-warning paths. Classes are not mutually exclusive.
The class enumerators and their names are centralized so a later local-only class can
be added without changing the inventory format.

- `p2pk`: the output script itself contains the public key. This includes owned PoW
  coinbase and PoS coinstake outputs.
- `bare_multisig`: a bare multisig output publishes all participant keys. The stock
  wallet deliberately excludes top-level bare multisig from spendable `IsMine`;
  the inventory includes wholly controlled and watch-only instances without
  changing normal coin-selection behavior. Every participant key is reveal
  evidence, including partially owned and watch-only participants.
- `revealed_key`: this wallet has a transaction spending another owned output with
  the same scriptPubKey or an associated classical key, owns a P2PK or
  bare-multisig output publishing that key, or has signed a message with it.
  The `revealed_by` field gives known on-chain evidence when available. Matching
  by key also connects P2PKH, P2WPKH and P2SH-P2WPKH forms. P2SH/P2WSH outputs
  are marked revealed when their output script has been spent or when a known
  associated key has been revealed.
- `message_signed`: an associated key has successfully signed a wallet
  `signmessage` message. The persisted `message_signed` destination marker is
  matched to the key across all owned script forms. This class also makes the
  key `revealed_key`: a compact recoverable signature reveals its public key.
- `stake_key`: an associated key controlled an owned input of a coinstake in this
  wallet's history. This is how the wallet can determine that the key signed a PoS
  block without scanning unrelated chain data. The coinstake txid is also the reveal
  evidence.
- `hidden`: a P2PKH, P2WPKH, P2SH or P2WSH commitment for which this wallet has no
  matching spend history. This is wallet-local knowledge, not a claim that nobody
  else has disclosed the key or script.
- `pq`: a native v1/32 witness program, or a known P2SH redeem script of that form.
  These outputs are reported separately rather than called classically exposed or
  hidden.

Only this wallet's recorded outputs, spends and message-signing markers are
considered. A key disclosed exclusively by an external wallet or an exported
xpub/descriptor is outside this module's evidence. Unspent owned P2PK and every
wallet-relevant bare-multisig output seed reveal history immediately, so a sibling
hash-committed output on the same key is never incorrectly called `hidden`. The
sweep destination check also consults the persisted message marker directly, so
a message-signed identity key is refused even when it has never had an output.

## `listexposure`

```text
listexposure ( include_outputs minconf )
```

`include_outputs` defaults to `true`; `minconf` defaults to `1`. The result contains a
unique `output_count` and `total_amount`, plus an object for every class. Each class
has `count`, `amount` and, when requested, `outputs`. An output belonging to several
classes appears in each corresponding class and contributes to each class total.
Output details include txid, vout, address when representable, amount, confirmations,
classes, reveal evidence, spendability, solvability, immaturity and lock state.
Immature and manually locked coins remain visible in the inventory.

The RPC is read-only: it creates no addresses, changes no destination metadata and
writes no wallet records.

## `sweepkeyoutputs`

```text
sweepkeyoutputs "address" "destination" ( options )
```

The source address identifies one classical key. The RPC builds one transaction
spending **all** of this wallet's mature, trusted and unlocked UTXOs for that key in
these forms:

- P2PK;
- P2PKH;
- P2WPKH;
- known P2SH-P2WPKH.

It explicitly includes UTXOs marked `used` by `avoid_reuse`, rather than relying on
normal coin selection to include them. Bare multisig, other script forms and PQ
outputs are not treated as single-key UTXOs. The destination amount is the total
input amount minus the fee, so there is no change output back to the exposed key.

The RPC refuses:

- an unknown or watch-only source key;
- a destination already revealed/used by this wallet, including another script form
  of an exposed key and every script form of a message-signed key;
- a P2PK or bare-multisig destination script;
- every matching immature output, with an additional explicit message for an
  immature coinstake (`stake-locked`);
- every matching manually locked output, naming its txid:vout;
- unsafe unconfirmed outputs and outputs the wallet cannot sign;
- a PQ source, which requires its dedicated PQ spending path;
- a locked wallet and a `staking only` unlock. A normal unlock is required even for
  a dry run because the result is a fully signed transaction.

The options object accepts:

- `broadcast` (default `true`);
- `conf_target`;
- `estimate_mode` (`UNSET`, `ECONOMICAL` or `CONSERVATIVE`);
- `feeRate` in the chain currency per kB, mutually exclusive with the preceding fee
  estimation options.

With `"broadcast": false`, the result contains signed `hex`; nothing is added to the
wallet or mempool, and repeated dry runs do not reserve or consume keypool keys.
The sweep supplies its sole destination as the otherwise-unused change destination
because fee subtraction guarantees that no change output is created. Otherwise the
transaction is committed and broadcast. Both forms return the txid, fee, input
amount and complete input list.

## Receive warnings

Receiving is never blocked. Message-signed keys count as revealed for this warning.
When a newly added wallet transaction pays one of this wallet's outputs classified
as `p2pk` or `revealed_key`, the wallet writes one
`debug.log` line containing only the warning and its txid:vout. Received entries in
`gettransaction` and `listtransactions`, and affected `listunspent` entries, contain:

```json
"exposure_warning": "received to an address whose public key is already revealed"
```

A fresh hidden destination omits the field. `listsinceblock` uses the common
transaction serializer and therefore carries the same per-entry field. No global
`getwalletinfo` warning is set: there is no existing persistent per-wallet warning
state in this code base, and deriving a global value on every call would duplicate
the per-output report without adding evidence.

## History caching

Reveal history is monotonic: a published key cannot become hidden again. The wallet
therefore builds it lazily and updates it incrementally for each newly inserted
wallet transaction. `listtransactions`, `listsinceblock`, `listunspent` and
`listexposure` share the cached history instead of rebuilding it per listed entry.
Message-marker changes and every successful import path invalidate the cache;
new keys, watch-only scripts, multisig scripts and HD-seed changes are covered.
Adding a parent also reprocesses already-cached children through `mapTxSpends`,
so out-of-order insertion cannot lose a spend reveal. Transactions without an
owned output skip warning classification entirely, but there is no script-type
prefilter: watch-only bare multisig and revealed nonstandard scripts can warn.
Full rebuilds are logged as `Exposure history rebuilt`. The integration suite
requires no such line while inserting 220 transactions, listing 500 entries or
rescanning, and then requires exactly one rebuild after a deliberate message-
marker invalidation. The cache suite covers imports, child-before-parent
insertion, unfunded message-signed destinations and partial/watch-only multisig.

## Isolated regtest

The checks use synthetic keys and values only. Build P and U and the harness as in
`doc/pq-regtest-build.md` and `test/pq/README.md`. Use
`test/pq/run.sh --suite fas0 --profile mldsa65|mldsa44` for every phase-0 suite.
Set `PQ_WORK` to the private build workspace to run just this file directly:

```bash
timeout 900 unshare -Urn bash -c '
    ip link set lo up
    export PQ_U_DAEMON="$PQ_WORK/bin/U/scootercoind"
    export PQ_U_CLI="$PQ_WORK/bin/U/scootercoin-cli"
    export PQ_P_DAEMON="$PQ_WORK/bin/P/scootercoind"
    export PQ_P_CLI="$PQ_WORK/bin/P/scootercoin-cli"
    export PQ_WORKDIR="$PQ_WORK/exposure-run"
    python3 -B -u "$PQ_WORK/p-source/test/pq/fas0_exposure_test.py" run-01 --profile mldsa65
'
```

`PQ_WORKDIR` must not already exist. Expected output ends with
`SUMMARY n/n checks passed; exit=0`. The suite checks loopback-only interfaces and
peers at both ends, stops nodes over RPC and requires `pgrep` to report zero leftover
`scootercoind` processes from its own run directory. The log also records the global
namespace count so parallel jobs are visible rather than mistaken for this suite's
leftovers.

Fixtures include P2PK coinbase and raw outputs, bare multisig, address reuse, all four
single-key sweep forms, a hidden address, a PQ output after the existing regtest
activation, and a real wallet-produced coinstake. Raw transactions are signed through
`signrawtransactionwithwallet`, so the bare-multisig fixture does not depend on normal
wallet send policy.
