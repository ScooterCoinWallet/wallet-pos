# PQ wallet on isolated regtest

This branch contains an **isolated regtest prototype**, not production wallet or
consensus code. Use synthetic keys and values only. Never use these interfaces
on mainnet or testnet, with an existing wallet, or with a node that can reach a
real network. Build and isolate the nodes as described in
[Reproducible PQ regtest prototype build](pq-regtest-build.md) and run them with
loopback as their only network interface.

This document covers encrypted PQ keys, backup and restore, multi-input PQ
spending, activation safety and guided migration. For exposure classes and
same-key classical sweeps, see [Phase 0 wallet exposure controls](pq-phase0-wallet.md).
For mempool classification and the two fee markets, see
[PQ mempool, relay and fee-market lanes](pq-lanes.md).

PQ staking remains forbidden. Do not put native or P2SH-wrapped PQ inputs or
outputs in a coinstake, and do not use a PQ output as the stake prevout.

## PQ is opt-in per wallet

**PQ is off by default for every wallet.** A wallet only gets PQ functions when
the user explicitly enables them for that wallet:

- `enablepqwallet "enable-pq-wallet"` enables PQ for the loaded wallet. The
  exact confirmation string is required; any other value is refused with
  `RPC_INVALID_PARAMETER` (`-8`) and an explanation of the consequences. The
  result is `{"pq_enabled": true, "already_enabled": <bool>, "warning": ...}`.
- `createwallet <name> ... pq_enabled=true` (sixth positional argument, default
  `false`) creates a wallet with PQ enabled. The command line also accepts the
  literal strings `true` and `false`.
- In the GUI, the *Create Wallet* dialog has an *Enable PQ (post-quantum)
  functions* checkbox. It is unchecked by default, is unavailable when *Disable
  Private Keys* is selected, and is shown with an explanation of the
  consequences.

In this beta, PQ can be enabled only on regtest; on other chains both RPCs fail
with `PQ wallet functions are only available on regtest in this beta`. A wallet
with private keys disabled cannot enable PQ.

Enabling PQ creates no key, address, keypool entry or transaction, spends
nothing and changes no existing output or balance. It only writes the
persistent wallet flag `pq_enabled`, which survives restarts and backups.
Starting this version on an existing wallet never enables PQ by itself.

> **Consequence warning:** the `pq_enabled` flag is a *mandatory* wallet flag.
> Scootercoin Core 0.20.1 and older versions refuse to open a PQ-enabled wallet
> instead of loading it while silently ignoring its PQ keys and outputs. Do not
> try to open a wallet with PQ keys in 0.20.1. Going back to an older version is
> not safe for funds moved to the new PQ format: older versions cannot see or
> spend PQ outputs. Enabling cannot be undone. Back up the wallet before
> enabling PQ, and again after creating any PQ key. A wallet that never enabled
> PQ does not carry the flag and remains loadable by 0.20.1.

While PQ is disabled for a wallet, these functions refuse with `RPC_WALLET_ERROR`
(`-4`) and a message that names how to enable PQ (`PQ is not enabled for this
wallet. ...`): `getnewpqaddress`, `migratetopq` (also with `dry_run`),
`spendpqoutput`, `importwallet` of a dump that contains PQ key records, and
`pq_inputs` values other than `exclude` on `sendtoaddress`, `sendmany`,
`fundrawtransaction` and `walletcreatefundedpsbt`. The wallet core enforces the
same rule: no PQ key enters a wallet that did not enable PQ, and a transaction
with `pq_inputs` other than `exclude` is refused. `planpqmigration` stays
available because it is read-only and creates no key. Paying someone else's PQ
address is an ordinary send and does not require the opt-in; it is subject to
the activation refusal below.

A wallet created by an earlier prototype build of this branch that already holds
PQ keys, but has no `pq_enabled` flag, is treated as PQ-enabled so that its keys
remain usable; loading it does not write the flag.

`getwalletinfo` and `getbalances` report `pq_enabled`.

## 1. Activation safety and the explicit consensus warning

The wallet and RPC transaction builders refuse to create a recognized native PQ
output until the PQ deployment is ACTIVE for the next block. The refusal is:

```text
Refusing to create a PQ output before the PQ deployment is ACTIVE: such an output is anyone-can-spend at consensus level
```

Wallet paths return `RPC_WALLET_ERROR` (`-4`). The wallet send RPCs
(`sendtoaddress`, `sendmany`, `fundrawtransaction`, `walletcreatefundedpsbt`)
append the current deployment state and that nothing was created or sent, for
example `... at consensus level. The PQ deployment state is started
(pq_protection=unprotected), so no transaction was created or sent.`
Non-wallet raw-transaction
builders and `generatetoaddress`/`generatetodescriptor` return
`RPC_INVALID_PARAMETER` (`-8`). The mempool independently rejects recognized PQ
outputs and native or revealed wrapped PQ spends before ACTIVE with
`pqmldsa-not-active`. This also applies when the deployment is FAILED or is not
defined on the chain.

The guarded wallet paths include `getnewpqaddress`, ordinary sends, PQ change,
`fundrawtransaction`, `walletcreatefundedpsbt`, `bumpfee`, `migratetopq`,
`signrawtransactionwithwallet` and `walletprocesspsbt`. Raw construction and
PSBT paths guard `createrawtransaction`, `combinerawtransaction`,
`signrawtransactionwithkey`, `createpsbt`, `combinepsbt`, `finalizepsbt`,
`converttopsbt`, `utxoupdatepsbt`, `joinpsbts` and PSBT analysis. A raw broadcast
is still subject to the independent mempool guard. Before ACTIVE,
`signrawtransactionwithwallet` and `walletprocesspsbt` also refuse to produce a
PQ signature, using the same wallet error and text.

> **Explicit consensus warning before ACTIVE:** a PQ output created before the
> PQ deployment is ACTIVE is **anyone-can-spend at consensus level**, even on a
> patched node, because the PQ rule is not yet active. Unpatched nodes relay the
> creation of such outputs, so the wallet and mempool refusals are not a
> network-wide protection. If someone creates the output anyway, anyone can
> spend it without an ML-DSA signature for as long as the rule is not active;
> the wallet marks the output as unprotected and the owner must assume the
> funds may be lost. If the deployment fails or times out without reaching
> ACTIVE, such outputs remain permanently without PQ protection. A rollback or
> a failed activation does not make an already created output safe.

A P2SH hash alone cannot reveal a future PQ redeem script. Consequently, the
creation guards cannot recognize every externally constructed wrapped output in
advance. The spend-side guards still recognize it when the redeem script is
revealed.

### `pq_protection`

PQ entries carry `pq_protection` with one of these values:

| Value | Meaning |
|---|---|
| `active` | The PQ rule is ACTIVE for the next block. |
| `unprotected` | The deployment is DEFINED, STARTED or LOCKED_IN, but not ACTIVE. Such an output is anyone-can-spend at consensus level. |
| `unprotected_permanent` | The deployment is FAILED or is not defined on this chain (including no deployment timeout or no witness support). These outputs never gain PQ protection under the current parameters. |

The field appears on PQ entries in `listunspent`, `gettransaction.details`,
`listtransactions`, `listsinceblock` and `listexposure` output lists.
`listunspent` also reports `pq_profile` when the wallet holds the key. Before
ACTIVE, an unprotected PQ output is not spendable or solvable by the ordinary
coin-selection path.

`getwalletinfo` additionally returns:

- `pq_enabled`: whether PQ was enabled for this wallet;
- `classical_balance` and `pq_protected_balance`: the trusted classical and the
  trusted protected PQ balance; `balance` is their sum;
- `pq_protection`: the state at the active tip;
- `pq_unprotected_outputs`: the number of this wallet's unspent native or known
  wrapped PQ outputs while protection is not ACTIVE;
- `pq_unprotected_amount`: their total amount;
- `warnings`, when that count is nonzero: an anyone-can-spend warning, with an
  additional permanent-protection warning for `unprotected_permanent`.

### Three separate balances

The wallet keeps three figures apart and never folds PQ outputs that are not
protected by active PQ consensus rules into an ordinary total. `getbalances`
returns, in addition to `mine` (and `watchonly`):

| Field | Meaning |
|---|---|
| `pq_enabled` | Whether PQ was enabled for this wallet. |
| `pq_protection` | `active`, `unprotected` or `unprotected_permanent`, as above. |
| `classical` | Classical (non-PQ) outputs: `trusted`, `untrusted_pending`, `immature`. |
| `pq_protected` | PQ outputs protected by active PQ consensus rules (`pq_protection` `active`). |
| `pq_unprotected` | PQ outputs that are not protected (`unprotected` or `unprotected_permanent`). They are anyone-can-spend at consensus level. |
| `pq_warning` | Present when `pq_unprotected` is nonzero: the explicit consensus warning. |

`mine` equals `classical` plus `pq_protected`, field by field. It never contains
`pq_unprotected`; neither do `getbalance`, `getwalletinfo.balance`,
`unconfirmed_balance`, `immature_balance` or the GUI totals. Because protection
is a property of the chain state, the same PQ output moves from
`pq_unprotected` to `pq_protected` when the deployment becomes ACTIVE.

`planpqmigration` reports the same top-level `pq_protection` value and a Boolean
`pq_active`. It is read-only and may be used to inspect a plan before ACTIVE;
`migratetopq` itself refuses before ACTIVE.

## 2. Encrypted PQ keys and wallet locking

`getnewpqaddress` creates a key for the chain's single enabled regtest profile.
It requires a private-key regtest wallet and verified ACTIVE status. Its result
is an object, not a bare address string:

| Field | Meaning |
|---|---|
| `address` | The new native witness-v1 address. |
| `pq_profile` | `mldsa65` or `mldsa44`, matching the chain profile. |
| `backup_required` | Always `true`. |
| `warning` | `PQ keys are not derived from the HD seed; a backup taken before this key was created does not contain it.` |

In an unencrypted wallet, legacy `pqkey01` and current `pqkey02` database
records hold plaintext PQ secrets. `encryptwallet` converts every such record to
a `cpqkey` record containing the profile, public key and encrypted secret, and
erases the plaintext records in the same wallet-database transaction. New keys
in an encrypted wallet are written directly as `cpqkey`. The public-key hash is
used as the encryption IV, as for classical wallet secrets.

An encrypted wallet never retains a decrypted PQ-secret cache. A full unlock
verifies every encrypted PQ key. Each signing or dump operation decrypts the
required secret on demand and verifies that it matches the stored public key.
ML-DSA key generation and randomized (hedged) signing obtain their random bytes
from liboqs through a process-wide callback backed by the node's
`GetStrongRandBytes`. Two signatures by one key over the same message therefore
differ while both verify; the wallet unit tests pin this behavior and exercise
the callback.
Mixed plaintext/encrypted records, plaintext PQ keys in an encrypted wallet, or
encrypted PQ keys in an unencrypted wallet fail wallet loading with:

```text
invalid or inconsistent PQ key encryption records
```

Use the normal wallet locking RPCs:

```bash
scootercoin-cli -regtest walletpassphrase "synthetic-test-passphrase" 120
scootercoin-cli -regtest walletlock
scootercoin-cli -regtest walletpassphrasechange "synthetic-test-passphrase" "new-synthetic-test-passphrase"
```

A locked wallet returns `RPC_WALLET_UNLOCK_NEEDED` (`-13`) for PQ key creation,
signing and sensitive dumps. **Staking-only unlock cannot sign PQ transactions
or create PQ keys.** `walletpassphrase <passphrase> <timeout> true` permits the
existing classical staking operation only; PQ operations still return `-13`.
This is not cold staking or key separation.

## 3. Backup, restore and the HD-seed limitation

**PQ keys are not derived from the wallet HD seed.** Backing up only the seed
never backs up a PQ key. Every new receive, change or migration PQ key requires
a new wallet backup. An older backup can restore earlier PQ keys but cannot
recognize or spend outputs belonging to later keys.

Two backup forms are supported:

1. `backupwallet <destination>` copies the wallet database, including encrypted
   `cpqkey` records. To restore on a new isolated node, place the copied
   database as that new wallet's `wallet.dat` before starting it, synchronize
   the regtest chain, fully unlock it, and verify ownership and a spend.
2. `dumpwallet <filename>` writes `pq02 <profile> <pubkey> <secret>` records in
   addition to classical material. `importwallet <filename>` imports them and
   rescans from genesis because PQ dump records have no birth time. Both RPCs
   require a full unlock when the wallet is encrypted. Importing into an
   encrypted wallet writes encrypted `cpqkey` records, not plaintext records.

A dump file contains **plaintext private secrets**, even when its source wallet
is encrypted. Protect it as a sensitive backup, use a private file mode, never
share it through an insecure channel, and do not use an existing dump file as an
`encryptwallet` substitute. `dumpwallet` resolves and decrypts every PQ record
before creating the file. An unknown profile, corrupt `cpqkey` or failed PQ
decryption therefore aborts the RPC without leaving a partial plaintext dump.

After any restore, verify more than address ownership: fully unlock the restored
wallet and create a regtest spend from a restored PQ output. The
`pqwallet_keystore` suite proves this on a separate node after unloading the
original signing wallet. It also proves that a backup made before a second PQ
key cannot spend that later key's output.

Any send or migration operation that creates a new PQ key returns
`backup_required=true` and a backup warning. Make the backup after the operation
and retain the earlier classical backup securely; migration is not a reason to
destroy recovery material.

## 4. Sending with PQ inputs

### Input selection

`sendtoaddress` accepts `pq_inputs` as its last positional argument, after
`avoid_reuse`. `sendmany` accepts it as its last positional argument, after
`estimate_mode`. `fundrawtransaction` and `walletcreatefundedpsbt` accept
`pq_inputs` in their `options` object.

| Value | Behavior |
|---|---|
| `exclude` | Default. Ordinary coin selection uses classical inputs only. An explicitly selected PQ input is refused. |
| `only` | Select and spend PQ inputs automatically. Explicit classical inputs are not permitted. |
| `allow` | Permit explicitly selected PQ inputs, including a mixture with explicitly selected classical inputs. It does not make an ordinary uncontrolled send mix PQ inputs accidentally. |

Any transaction with at least one PQ input is **entirely PQ-classed**. There is
no classical discount for classical inputs in a mixed transaction: total weight,
minimum fees, mempool accounting, replacement and block assembly use the PQ
lane. A transaction with only classical inputs that creates a PQ output remains
classical; this is the shape used by guided migration.

PQ spends can select multiple inputs. Size estimation uses the exact PQ dummy
witness `[profile, pubkey, signature]`, so estimated and final virtual sizes
agree for the supported native wallet spends, including mixed inputs. Both
profiles are covered for 1, 2, 4 and 8 inputs.

Unless it is a fee bump retaining the existing wallet PQ change, a PQ-classed
spend creates a fresh wallet-owned PQ change address. Classical change, a
user-supplied change address and reused source change are refused. Creating
change requires a full unlock and produces a new non-HD key, so back up the
wallet again. `bumpfee` uses the PQ lane for a PQ transaction and keeps PQ
change as PQ.

### Send results

A classical-only `sendtoaddress` or `sendmany` that creates no PQ change keeps
its historical txid-string result. A PQ-classed send, or one that creates PQ
change, returns an object with:

- `txid`, `fee`, `estimated_vsize`;
- `fee_lane`: `pq` or `classical`, based on the actual inputs;
- `pq_class`: whether any input is PQ;
- `fee_reason`: the wallet fee calculation reason;
- `backup_required`: whether a new PQ change key was created;
- `warning`, when `backup_required` is true: `PQ keys are not derived from the
  HD seed; a new wallet backup is required.`

The `backup_required`/`pq_class` distinction belongs to migration results:
`migratetopq` entries have classical inputs and therefore `pq_class=false`,
while creating a fresh PQ destination sets `backup_required=true`. In
`sendtoaddress`, `sendmany`, `fundrawtransaction` and
`walletcreatefundedpsbt`, `backup_required=true` implies `pq_class=true`
because PQ change is generated only for a PQ spend.

`fundrawtransaction` returns its usual `hex`, `fee` and `changepos`, plus
`fee_reason`, `fee_lane`, `pq_class`, `estimated_vsize`, `backup_required` and
the conditional backup `warning`. `walletcreatefundedpsbt` returns the same
additional fields beside `psbt`, `fee` and `changepos`.

`signrawtransactionwithwallet` signs PQ inputs. `walletprocesspsbt` updates and
signs/finalizes them when their PSBT input carries `witness_utxo`. Their result
shapes remain `hex`/`complete`/`errors` and `psbt`/`complete`, respectively.
Both require a full unlock for signing and enforce the pre-ACTIVE output and
signature refusals. For a PQ input, the wallet authenticates the prevout before
signing. If `mapWallet` contains the funding transaction, its amount and script
are authoritative and any PSBT `witness_utxo` or `non_witness_utxo` must agree;
the full transaction must also hash to the input outpoint. Without a wallet
copy, a hash-matching `non_witness_utxo` is mandatory and a witness-only PSBT is
refused. A mismatch returns a descriptive RPC error and no PQ signature. Each
new ML-DSA signature is verified against the actual PQ sighash with the same
profile verification function used by consensus before it is added to the
witness.

### PQ lane fees and fallback

The wallet selects the PQ fee estimator before coin selection whenever the
transaction is PQ-classed. It applies exact PQ input sizes, the PQ discard rate
for the future cost of PQ change, the static PQ relay minimum and the rolling
PQ mempool minimum. An explicit `feeRate` does not bypass those PQ minima.
Classical fee override behavior is unchanged.

Query the independent estimator with:

```bash
scootercoin-cli -regtest estimatesmartfee 6 CONSERVATIVE pq
scootercoin-cli -regtest estimaterawfee 6 0.95 pq
```

The optional third `lane` argument defaults to `classical`; the other value is
`pq`. An invalid value returns `Invalid lane parameter; expected "classical"
or "pq"`. `estimatesmartfee` returns its usual `feerate` (when available),
`errors` and `blocks`; for the PQ lane it also returns `pq.queueweight` and
`pq.oldestentryage`. `estimaterawfee` adds the same lane selector to its unstable
bucket/horizon result documented in [PQ lanes](pq-lanes.md). An estimate is not a
confirmation guarantee.

When an estimate is unavailable, the wallet uses `-fallbackfee` if enabled. If
the fallback is zero, PQ minimum rates are still calculated, but transaction
creation fails closed with:

```text
Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.
```

Migration deliberately uses the classical lane because all its inputs are
classical. Its plan and transaction results therefore report
`fee_lane="classical"`, `mempool_class="classical"` and `pq_class=false`.

### Deprecated single-input wrapper

`spendpqoutput <txid> <vout> <address> <fee>` remains as a deprecated
compatibility wrapper over the ordinary send path. It spends one confirmed,
unlocked wallet PQ input to a legacy destination with an exact absolute fee and
returns the txid string. New integrations should use the multi-input interfaces
above.

## 5. Guided migration

Migration groups every UTXO associated with one classical key, across script
forms, and moves a selected group completely. It never leaves classical change
on an exposed key. Groups are ordered by the planning study's priority:

1. P2PK and wholly owned bare multisig, with historical coinbase/coinstake
   outputs first inside the highest-priority class;
2. already revealed keys, including reused/sibling-revealed and message-signed
   keys;
3. active classical stake keys, only after explicit opt-in;
4. still hidden P2PKH/P2WPKH/P2SH/P2WSH and other classical groups;
5. finally, verify backup and restore again. Already-PQ outputs are skipped and
   are never automatically moved back to classical.

A group that is immature, locked, below `minconf`, unsolvable or otherwise not
fully spendable is skipped as a whole; no attractive subset is migrated. Large
groups are split recursively into standard-weight, key-complete batches. All
batches for all selected groups are built and signed before any is committed.

A bare-multisig output shared by several key groups appears in each participant
and in `shared_outputs`. It moves only when every participant group is selected
and currently migratable; otherwise it is deferred in every participant and the
affected groups have `key_complete=false`. A migratable shared output is spent
once, by the first selected group.

Active stake is an explicit choice: **keep staking and stay exposed, or migrate
and stop staking until PQ-PoS exists**. Selecting stake migration requires both
`include_stake=true` and `confirm_stake=true`.

### `planpqmigration`

```text
planpqmigration [options]
```

The optional object supports `minconf=1`, `include_stake=false`, `conf_target`
(wallet default), `estimate_mode=UNSET` and `feeRate` (wallet default). Fees are
in SCOOT/kB and use the classical estimator. `feeRate` cannot be combined with
`conf_target` or `estimate_mode`.

The read-only result contains:

- `pq_active`, `pq_protection`, `include_stake`, `stake_choice`;
- `fee_lane="classical"`, `fee_reason`, and `side_effect_free=true`;
- `groups[]`: `group_id`/`key_id`, `class`, `classes`, `value`, `utxo_count`,
  `estimated_fee`, `estimated_weight`, `estimated_vsize`, `fee_lane`,
  `selected`, `requires_stake_opt_in`, `historical_priority`, `reason`,
  `batch_count`, `key_complete`, `shared_utxo_count`, `deferred_utxo_count`,
  `deferred[]` and `batches[]`;
- each batch: `utxo_count`, `input_amount`, `estimated_fee`,
  `estimated_weight`, `estimated_vsize` and `outputs[]`;
- `skipped[]`: optional `group_id`, `classes`, `value`, `utxo_count`, `reason`
  and `outputs[]`;
- `shared_outputs[]`: the common output fields plus `group_ids`, `migratable`
  and `reason`.

Output objects use the exposure shape: `txid`, `vout`, optional `address`,
`amount`, `confirmations`, `spendable`, `solvable`, `immature`, `locked`,
`classes`, optional `pq_protection` and optional `revealed_by`.

Planning consumes no keypool entry or PQ key, writes no wallet record and does
not change the mempool. Its fee reason is `Only PQ outputs are created;
classical inputs make this a classical mempool transaction.`

### `migratetopq`

```text
migratetopq [options]
```

In addition to the planning options, the object accepts:

- `group_ids`: ordered identifiers from the plan; omitted means every group
  marked `selected` by the plan, and an empty array is invalid;
- `include_stake=false`;
- `confirm_stake=false`;
- `dry_run=false`.

A dry run returns unsigned templates with a discarded same-sized PQ destination
placeholder. It creates no address or key, signs nothing and broadcasts nothing.
A real run creates one fresh wallet PQ destination per batch and no classical
change.

Each `transactions[]` entry contains `group_id`, `class`, `batch_index`,
`batch_count`, `key_complete`, `txid`, `hex`, `inputs[]` (`txid`, `vout`,
`amount`), `input_amount`, `output_amount`, `fee`, `fee_lane`, `mempool_class`,
`pq_class`, `estimated_weight`, `estimated_vsize`, `classical_change=false`,
`broadcast`, `backup_required` and `signed`. Real entries also contain
`destination` and `status` (`committed` or `pending`); dry-run entries contain
`destination_placeholder=true` instead.

A complete result contains `complete=true`, `dry_run`, `transactions`,
`transaction_count`, `covered_groups`, `new_addresses`,
`backup_required=true`, `warning`, `fee_lane="classical"`, `stake_migrated` and
`stake_choice`. Back up after migration. Never automatically move confirmed PQ
outputs back to classical.

If commitment fails after earlier batches were broadcast, the RPC returns a
structured result rather than hiding the partial state: `complete=false`,
`committed_count`, `pending_count`, the transaction list, `new_addresses`,
`backup_required=true` and an `error` object with `message`, `committed[]` and
`pending[]`. The message begins
`Migration commit failed after N of M transactions:`. Inspect pending entries,
back up the new keys and resolve the partial migration explicitly.

## 6. GUI behaviour and what is still RPC-only

The GUI now shows and refuses the following; everything else about PQ is
RPC-only.

**What the GUI shows**

- *Create Wallet* dialog: the unchecked-by-default *Enable PQ (post-quantum)
  functions* checkbox with the consequence warning (see
  [PQ is opt-in per wallet](#pq-is-opt-in-per-wallet)). It is unavailable on
  chains other than regtest and for wallets with private keys disabled.
- *Overview* page: when the wallet enabled PQ or holds any PQ output, a *PQ
  (post-quantum) balances* box shows three labelled figures: *Classical*, *PQ,
  protected by active consensus rules* and *PQ, NOT protected
  (anyone-can-spend)*, together with the deployment state. While the deployment
  is not ACTIVE, or whenever the unprotected figure is nonzero, the
  anyone-can-spend warning is shown next to the figures. A wallet without PQ
  shows no PQ box.
- The ordinary *Available*, *Pending*, *Immature* and *Total* figures use the
  same wallet balance as `getbalances.mine`. They contain classical and
  protected PQ funds only and **never** PQ outputs that are not protected by
  active PQ consensus rules. This fixes the folding that earlier builds had: the
  generic Qt total used to include such outputs.

**What the GUI refuses**

- *Send* dialog: a PQ recipient address while the PQ deployment is not ACTIVE
  is refused before any transaction is built, with the message *Refused: the
  recipient is a PQ (post-quantum) address, but the PQ deployment is not ACTIVE
  on this chain (state: ...). ... Nothing was sent.* No transaction is created,
  stored or broadcast.
- The GUI send path always uses classical coin selection (`pq_inputs` is
  `exclude`). It never spends PQ inputs and therefore never falls back from PQ
  to classical signing.

**Still RPC-only**

Enabling PQ on an existing wallet (`enablepqwallet`), creating PQ addresses,
receiving to PQ addresses, PQ input selection and PQ-only sends (`pq_inputs`),
PQ-lane fee display, PQ change and backup prompts, guided migration
(`planpqmigration`, `migratetopq`) and PQ key backup or restore checks. The GUI
has no PQ send, receive or migration controls, and its transaction list has no
PQ protection column. Use `listunspent`, `getbalances` and `listexposure` to
inspect PQ outputs.

All texts are in English with Swedish translations. They describe PQ outputs as
*protected by active consensus rules* or *not protected*; no text claims that
the chain, the wallet or older holdings resist quantum attacks.

## 7. Error reference

The following PQ-specific errors are part of the current interface. Standard
address, amount, funding and RPC type errors still apply.

| Area | Error text |
|---|---|
| PQ disabled for the wallet | `PQ is not enabled for this wallet. PQ is opt-in per wallet and off by default: enable it explicitly with enablepqwallet ... Nothing was created or sent.` |
| Wrong enable confirmation | `PQ was not enabled. To enable it, confirm explicitly with enablepqwallet "enable-pq-wallet". ...` |
| PQ opt-in on another chain | `PQ wallet functions are only available on regtest in this beta` |
| PQ opt-in without private keys | `PQ cannot be enabled for a wallet with private keys disabled` |
| PQ-only spend cannot be funded | `Insufficient spendable PQ funds for a PQ-only spend (pq_inputs=only). Classical inputs are never used as a fallback, ... Nothing was sent.` |
| Input option | `Invalid pq_inputs parameter: must be exclude, only or allow` |
| Explicit PQ input while excluded | `Explicit PQ inputs require pq_inputs=only or pq_inputs=allow` |
| Classical input in PQ-only mode | `pq_inputs=only does not permit classical inputs` |
| Legacy PQ spend before ACTIVE | `PQ wallet payments require ACTIVE` |
| PQ change | `PQ change must be a fresh wallet-generated PQ address` |
| Locked PQ change | `PQ change requires a fully unlocked wallet` |
| PQ change generation | `Could not generate a fresh PQ change address` |
| Key creation on an invalid wallet | `PQ keys require a private-key regtest wallet` |
| Key creation failure | `Could not create and save a key for the enabled PQ profile` |
| Unknown stored profile | `Saved PQ key has no known profile` |
| Dump with unknown profile | `Cannot dump PQ key with unknown profile` |
| Missing key | `No usable key for this PQ output` |
| Missing internal key | `No PQ key for this output` |
| Locked secret operation | `PQ private keys require a full wallet unlock` |
| Invalid plaintext state | `Invalid plaintext PQ key state` |
| Secret decryption | `Could not decrypt the PQ private key` (or `Cannot decrypt PQ key` from `dumpwallet`) |
| Secret/public-key mismatch | `Decrypted PQ private key does not match its public key` |
| Signing input index | `PQ input index is out of range` |
| Signature creation | `Could not create the PQ signature` |
| Signature self-check | `Created PQ signature failed verification` |
| PSBT prevout mismatch | `PQ input witness_utxo disagrees with the wallet's prevout`, `PQ input non_witness_utxo disagrees with the wallet's prevout`, or `PQ input non_witness_utxo does not match its outpoint hash` |
| Unauthenticated PSBT prevout | `PQ input requires a non_witness_utxo when the wallet has no prevout` |
| Disabled key profile | `PQ key profile <profile> is not enabled on this chain` |
| Dump format | `Invalid legacy PQ key in wallet dump`, `Invalid PQ key in wallet dump`, or `Unknown PQ profile in wallet dump` |
| Dump import | `Could not import <profile> PQ wallet key` |
| Wrapper broadcast setting | `PQ spending requires a regtest wallet with broadcasting enabled` |
| Wrapper output index | `Invalid funding output index` |
| Wrapper destination | `A legacy destination is required` |
| Wrapper source | `Funding output is missing, unconfirmed, locked or spent` |
| Wrapper fee | `Invalid PQ transaction fee` |
| Wrapper size estimation | `Could not estimate the PQ transaction size` |
| Wrapper exact fee | `Absolute PQ fee cannot be represented at this transaction size` |
| Wrapper lane minimum | `Requested PQ fee differs from the required PQ lane fee` |
| Migration wallet | `PQ migration requires a private-key regtest wallet` |
| Migration broadcast | `PQ migration requires a regtest wallet with broadcasting enabled` |
| Stake selection | `Stake-key migration requires include_stake=true and confirm_stake=true` |
| Empty migration selection | `No migration groups selected` |
| Empty explicit IDs | `group_ids must not be empty` |
| Unknown/unavailable ID | `A requested group_id is missing, already migrated, or currently not spendable` |
| Migration destination generation | `Could not generate a fresh PQ migration destination` |
| Migration destination ownership | `Migration destination is not a wallet PQ output` |
| Migration planning wrapper | `Migration planning failed for <group_id>: <reason>` |
| Migration creation wrapper | `Migration transaction creation failed: <reason>` |
| Migration with no inputs | `A migration transaction requires at least one input` |
| Migration back to classical | `Confirmed PQ outputs are never migrated back to classical` |
| Migration selected-input mismatch | `Migration transaction did not include every selected UTXO exactly once` |
| Migration shape | `Migration must have exactly one PQ destination and no classical change` |
| Oversized migration batch | `Migration transaction exceeds maximum signed standard weight` |
| Migration batch fallback | `Could not build a standard-weight key-complete migration` |
| Migration commit fallback | `Migration transaction could not be committed` |
| Invalid lane | `Invalid lane parameter; expected "classical" or "pq"` |

Planning can also report `Every output of this key is shared with a key group
that is not selected or not currently migratable.` and prefix an unbuildable
key with `Key-complete migration is below dust after fee or cannot be built; no
subset is migrated.` Fee options reject `Cannot specify both conf_target and
feeRate`, `Cannot specify both estimate_mode and feeRate`, and invalid modes
with `Invalid estimate_mode parameter`; negative confirmation minima use
`minconf cannot be negative`.

The shared pre-ACTIVE refusal and its error codes are specified in section 1.

## 8. Validation

Build P with wallet tests enabled and the pinned liboqs prefix as described in
`pq-regtest-build.md`. The campaign's wallet and policy unit suites are:

```bash
src/test/test_bitcoin --run_test=pq_wallet_crypto_tests
src/test/test_bitcoin --run_test=pq_wallet_spend_tests
src/test/test_bitcoin --run_test=pq_migration_tests
src/test/test_bitcoin --run_test=pq_preactive_tests
```

Run the new node-level group separately for both profiles, with fresh workdirs:

```bash
test/pq/run.sh --u U/scootercoind --p P/scootercoind \
  --suite pqwallet --profile mldsa65 --build-dir HARNESS --workdir FRESH-65
test/pq/run.sh --u U/scootercoind --p P/scootercoind \
  --suite pqwallet --profile mldsa44 --build-dir HARNESS --workdir FRESH-44
```

The group runs, in order, `pq_wallet_keystore_test.py` (112 baseline checks plus
one BDB-log-scan check and one residue check per BDB log file),
`pq_preactive_test.py` (176 checks), `pq_wallet_spend_test.py` (497 checks) and
`pq_migration_test.py` (364 checks) per profile. `--suite all` includes this
group after consensus, cap, lanes, wallet and phase 0. Every file also accepts
`run-01 --profile mldsa65|mldsa44` directly with the environment exported by
`run.sh`.

The opt-in, balance and send behaviour is covered by `src/test/test_bitcoin
--run_test=pq_optin_tests`, the Qt test class `PqOptInTests` in
`src/qt/test/test_bitcoin-qt` (run headless with `QT_QPA_PLATFORM=offscreen`)
and four node-level files run with the same environment as `run.sh`:
`pq_optin_wallet.py` (opt-in and no fund movement), `pq_optin_send.py`
(pre-ACTIVE PQ destination refusal and no silent classical fallback),
`pq_optin_balances.py` (three balances) and `pq_optin_gui.py` (texts,
translations and, with `PQ_QT_TEST`, the Qt behaviour). A suite that creates PQ
keys must first enable PQ for every wallet it uses.

Successful completion requires every check, RPC shutdown, loopback-only
interface checks and zero leftover `scootercoind` processes. Logs and node
excerpts are below the fresh suite workdir. See `test/pq/README.md` for the full
matrix and timeout behavior.
