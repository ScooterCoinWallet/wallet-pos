# Phase 0 wallet exposure controls

Phase 0 reduces avoidable classical public-key exposure using wallet behavior,
RPC policy and documentation only. It makes no consensus, block-validation,
relay, mempool-policy or proof-of-stake rule change. The detailed package notes
are:

- [Wallet defaults and output policy](pq-phase0-defaults.md)
- [Exposure inventory, same-key sweep and receive warnings](pq-phase0-exposure.md)
- [Message signing and staking-only limitations](pq-phase0-signing-and-staking.md)

The next wallet stages—encrypted PQ keys, backup/restore, multi-input PQ
spending, pre-ACTIVE protection and guided migration—are documented in
[PQ wallet on isolated regtest](pq-wallet.md).

The isolated suites use synthetic regtest keys and values only. They do not
perform a mainnet inventory or connect to real nodes.

## Plan items 1–6

| Plan item | What the wallet now does | Carrying regtest checks |
|---|---|---|
| 1. Inventory exposure | `listexposure` inventories only this wallet's unspent outputs and reports count, amount and output details for `p2pk`, `bare_multisig`, `revealed_key`, `message_signed`, `stake_key`, `hidden` and `pq`. Classes can overlap. Unspent P2PK/bare-multisig outputs reveal sibling outputs on the same key; message signatures reveal the signing key across script forms. Exported xpubs/descriptors remain outside the inventory's evidence. | `fas0_exposure_test.py`: every class, cross-form reveal, read-only behavior and aggregation. `fas0_integration_test.py`: message-signed class and P2PK/bare-multisig sibling reveals. `fas0_cache_test.py`: import invalidation, child-before-parent insertion and partial/watch-only multisig reveals. |
| 2. Avoid reuse and partial spends; keep fresh change | New wallets default to `avoid_reuse`; `-avoidpartialspends` defaults on; explicit old-wallet opt-out and load behavior remain compatible. Normal change uses a fresh internal key. Explicit reused change is refused unless `allow_reused_change=true`. Staking balance and weight deliberately ignore the reuse filter because PoS inherently reuses its key. | `fas0_policy_test.py`: defaults, opt-outs, grouped spending and change policy. `fas0_integration_test.py`: used-output sweep and two stakes on one coinstake key. |
| 3. Stop creating new P2PK/bare-multisig recipients | `CreateTransaction` refuses those recipient scripts unless `allow_pubkey_outputs=true`; wrapped multisig remains available. Raw-transaction construction is outside wallet recipient policy. The existing coinstake P2PK output is an intentional exception. | `fas0_policy_test.py`: P2PK/bare-multisig refusal, opt-in and wrapped multisig. `fas0_integration_test.py`: sweeps produce no such output. |
| 4. Guard message signing and sensitive exports | `signmessage` refuses a key with any owned unspent output in P2PK, P2PKH, P2WPKH or known P2SH-P2WPKH form, including immature and zero-conf outputs, unless `allow_funded_key=true`. Successful signing persists `message_signed`; `getaddressinfo` exposes the marker. Help warns about public keys, descriptors, PSBT derivation data and dumps. | `fas0_signing_test.py`: funded/unfunded signing, opt-in, persistence and help. `fas0_integration_test.py`: bech32/nested-only funding cannot bypass the legacy-address guard; signed keys are revealed in inventory, destination refusal and receive warnings. `fas0_cache_test.py`: an unfunded signed identity is still refused as a sweep destination. |
| 5. Separate the staking environment | Documentation and RPC help explain that `staking only` is not cold staking or delegation. It blocks spends but decrypts keys in the same wallet; each PoS block reveals the stake key and uses the existing P2PK coinstake output. | `fas0_signing_test.py`: staking-only spends/signing stay refused while a real PoS block is produced. `fas0_integration_test.py`: phase-0 defaults preserve multi-stake operation. |
| 6. Warn and sweep exposed keys | Receives to P2PK or otherwise revealed keys, including message-signed keys, produce one txid:vout log warning and per-entry RPC warnings without blocking receipt. `sweepkeyoutputs` moves all mature classical single-key forms on one key, including `used` outputs, to a fresh destination. It refuses revealed/used destinations, public-key scripts, unsafe/immature/locked/watch-only/PQ sources and staking-only authorization. Signed dry runs do not alter the wallet, mempool or keypool. | `fas0_exposure_test.py`: all sweep forms, guards, warnings and dry-run/broadcast behavior. `fas0_integration_test.py`: defaults interaction, message-signed destination/warning and repeated keypool-invariant dry runs. `fas0_cache_test.py`: watch-only bare-multisig warnings and revealed destinations after cache-invalidating imports. |

## Deliberate limits

- **No fork and no consensus change.** Phase 0 does not alter script validation,
  deployment parameters, block weight, mempool acceptance or relay.
- **PoS still exposes its key.** Coinstake construction, kernel operation and
  block signing remain unchanged; P2PKH stake inputs still become P2PK
  coinstake outputs. No cold-staking or delegation protocol is added.
- **Publication is irreversible.** An already revealed classical public key can
  never become hidden again. Sweeping protects remaining UTXOs only by moving
  them; it does not erase prior blocks, transactions or message signatures.
- **Wallet-local evidence only.** The inventory cannot know every external
  disclosure, xpub/descriptor export or signature made by other software.
- **No mainnet inventory or migration is performed here.** Operators must plan
  and authorize any real migration separately.

## Running the matrix

After the offline P/U and harness builds described in `pq-regtest-build.md` and
`test/pq/README.md`, run each selected profile in a fresh workdir:

```bash
test/pq/run.sh --u U/scootercoind --p P/scootercoind \
  --suite all --profile mldsa65 --build-dir HARNESS --workdir FRESH-65
test/pq/run.sh --u U/scootercoind --p P/scootercoind \
  --suite all --profile mldsa44 --build-dir HARNESS --workdir FRESH-44
```

`--suite fas0` runs only the six phase-0 files. `--suite all` runs those files
in addition to the existing consensus, wallet and PQ-wallet matrices. Every
phase-0 script accepts `run-01 --profile mldsa65|mldsa44` for direct isolated
execution.
