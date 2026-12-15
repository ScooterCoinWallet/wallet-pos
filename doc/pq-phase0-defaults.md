# Phase 0 wallet defaults and exposure policy

These wallet-only defaults reduce unnecessary public-key exposure without changing
consensus, transaction relay, mempool policy, or proof-of-stake validation.

## New wallet defaults

- New wallets have the `avoid_reuse` wallet flag enabled. This includes wallets
  created automatically at startup, wallets named with `-wallet=`, and wallets
  created with `createwallet` when its `avoid_reuse` argument is omitted.
- `createwallet(..., avoid_reuse=false)` remains an explicit opt-out. Existing
  wallets are never changed during loading. Loading an existing wallet without
  the flag logs a recommendation to run `setwalletflag avoid_reuse` and leaves
  the flag unchanged.
- `-avoidpartialspends` defaults to enabled. Coin selection groups outputs by
  address so that spending from an address does not needlessly leave another
  output on the same revealed key. Set `-avoidpartialspends=0` to disable this
  behavior.
  `getwalletinfo.avoidpartialspends` reports this configured default.

## Change destinations

The existing default behavior is preserved: when no explicit change destination
is supplied, transaction construction reserves a new internal wallet destination.
Successive transactions do not use a fixed change address.

`fundrawtransaction` and `walletcreatefundedpsbt` reject an explicit
`changeAddress` whose wallet key is already marked as used by the `avoid_reuse`
logic. The error names the explicit override:

```json
{"changeAddress": "address", "allow_reused_change": true}
```

An explicit change address whose key has not been revealed remains valid without
an override. The override only controls the change destination; it does not
change input selection or the wallet's `avoid_reuse` flag.

## Outputs that reveal public keys

Wallet transaction construction rejects recipient scripts whose standard solver
type is P2PK (`TX_PUBKEY`) or bare multisig (`TX_MULTISIG`). This common guard
covers wallet RPCs that fund raw recipient scripts, including
`fundrawtransaction` and `walletcreatefundedpsbt`, as well as the ordinary send
paths that call `CreateTransaction`.

Advanced callers can explicitly allow these recipients in funding options:

```json
{"allow_pubkey_outputs": true}
```

P2SH- and P2WSH-wrapped multisig outputs remain allowed without this option.
Creating a raw transaction or signing an already funded transaction is not a
wallet output-creation path and is not changed by this policy.

The proof-of-stake coinstake path is a deliberate exception. Current consensus
requires the existing conversion of a P2PKH stake kernel to a P2PK coinstake
output, so coinstake construction, kernel selection and block signing are
unchanged. Staking coin selection does not skip keys marked as used by
`avoid_reuse`. The existing balance gates in `GetStakeWeight` and
`CreateCoinStake` explicitly call `GetBalance(0, false)` as well: staking
inherently reuses the stake key, so the spend-oriented reuse filter must not
remove a matured coinstake from its balance or weight. `SelectCoinsForStaking`
also normalizes a reuse-filtered target to the same full eligible balance, so
its candidate set cannot shrink merely because a key was previously used.
Staking still reveals that key in the classical PoS input and block signature.

## Address type

The default `-addresstype` is unchanged. Address-format selection is separate
from these exposure rules and should be evaluated with its compatibility impact.

## Consecutive sends and unconfirmed change

Because `-avoidpartialspends` is on by default, a send spends every selected coin
on an address instead of leaving another output on the same revealed key. When
those were the wallet's available confirmed coins, the next send chains on the
first send's unconfirmed change. Both transactions can wait together if the
first stalls, and `bumpfee` on the first transaction is refused while the second
spends its change. This is a wallet coin-selection consequence of the phase-0
hardening, not a consensus or relay-rule change. Disable
`-spendzeroconfchange` to forbid that chaining; the second send then fails when
no other confirmed coins are available.

`test/pq/beta_two_sends.py` proves both directions on isolated regtest with PQ
off: two sends coexist in the mempool, the second spends the first's change,
`bumpfee` is refused, and both mine together. The same test run with
`-spendzeroconfchange=0` must fail at the second send. It is intentionally not
registered in `run.sh`; see `test/pq/beta_README.md` for the direct commands.

## Regtest coverage

`test/pq/fas0_policy_test.py` checks automatic and RPC-created wallet defaults,
the explicit opt-out and load warning, grouped spending, fresh internal change,
both change-destination RPCs, P2PK and bare-multisig rejection and overrides,
P2SH-wrapped multisig compatibility, and successful staking with `avoid_reuse`.
`test/pq/fas0_integration_test.py` additionally stakes twice on the same key:
after every other mature legacy coin has left the wallet, its matured coinstake
must retain nonzero stake weight and produce a second block.

Run the policy suite through `test/pq/run.sh --suite fas0`, or directly with the
same P/U binary environment, a fresh `PQ_WORKDIR`, and
`run-01 --profile mldsa65|mldsa44` as its arguments. It prints a
`SUMMARY n/n checks passed; exit=0` line and exits nonzero on any failure.
