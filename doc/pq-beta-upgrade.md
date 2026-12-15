# Upgrading to 0.21.0 beta 1 and returning to 0.20.1

This document describes wallet/data compatibility only. It does not make the
beta stable software, activate PQ on mainnet or testnet, or make existing funds
quantum safe. The receipts use synthetic regtest keys and values only.

## Before upgrading

1. Shut down 0.20.1 completely. Do not run two versions on the same data
   directory at the same time.
2. Back up every wallet with `backupwallet` and retain that backup somewhere
   outside the data directory. For an encrypted wallet, `dumpwallet` is also
   supported after a full unlock, but the dump contains plaintext secrets and
   must be protected accordingly.
3. Verify the beta package and its exact filename against the supplied
   `SHA256SUMS`. On Linux, run `sha256sum -c SHA256SUMS` in the package
   directory. On Windows, run `Get-FileHash -Algorithm SHA256 <filename>` and
   compare all 64 hexadecimal characters with the matching line. Do not install
   or run a file whose digest is missing or different.
4. Start the beta on the intended data directory. PQ is **off by default** for
   every existing and new wallet. Starting the beta neither creates a PQ key nor
   moves funds.

For a daemon with an explicitly selected directory and wallet, the backup RPC is
of this form (use the normal RPC endpoint or CLI configuration for the node):

```bash
scootercoin-cli -regtest -datadir=/explicit/synthetic/directory backupwallet /explicit/backup/wallet.dat
```

The regtest option above belongs to the synthetic test rows. It is not an
instruction to use regtest for real funds.

## PQ is a one-way data-format decision

Enabling PQ requires the exact confirmation:

```bash
scootercoin-cli enablepqwallet "enable-pq-wallet"
```

Back up before enabling it and again after every PQ key, PQ change output or
migration. PQ keys are not recovered from the classical HD seed alone.

**Going back to 0.20.1 or another stable version is NOT safe for funds already
moved to the new PQ format.** The PQ-enabled wallet flag is mandatory: 0.20.1
refuses that wallet rather than ignoring its new records. Even without that
refusal, an older version cannot understand, see or spend PQ keys and outputs.
Do not experiment with the only copy of a wallet. Keep PQ wallets and their
backups on a version that explicitly supports them.

A wallet that has never enabled PQ and has never contained PQ keys or outputs is
the ordinary-wallet downgrade case below. Block/regtest consensus differences
are separate from wallet-record compatibility and must also be respected.

## Synthetic regtest receipts

The executable tests and exact invocation order are in
[`test/pq/beta_README.md`](../test/pq/beta_README.md). Each phase writes a JSON
receipt with its binary identity, observations and check count.

### R1 — 0.20.1 wallet opened by the beta, PQ off

A released 0.20.1 Windows daemon creates a fresh wallet, mines synthetic coins,
and confirms a classical send/receive. The beta opens a copy of the same wallet
and chain data. The test projects the beta result onto every field reported by
0.20.1 and compares balances, `listunspent` and transaction history. It then
checks that no PQ key/address/output appeared, sends and receives classically,
and produces a real beta PoS block with the wallet staker.

The released stock-regtest binary has different PoW/PoS parameters from this
branch. Its bounded native-staker observation is recorded separately and is not
presented as successful staking on the beta chain.

Measured result: **PASS — 29/29 phase checks** (9/9 released-wallet creation and
20/20 beta-open). The old wallet was at height 106 with seven listed UTXOs; every
0.20.1-reported balance, UTXO and history entry matched in the beta. The beta
confirmed a classical send and produced a real PoS block at height 111 while PQ
stayed disabled and both PQ figures stayed zero. The released binary's bounded
native-staker attempt produced no block at height 106; that is recorded as an
observed stock-regtest limitation, not as successful 0.20.1 staking.

### R2 — ordinary-wallet return to 0.20.1

The beta-touched wallet from R1, with PQ never enabled, is copied to a separate
downgrade directory and opened by the released daemon. The test records wallet
loading, balances, receive-address creation, sending and confirmation under the
released binary's own stock-regtest rules. A final beta reopen checks that the
old binary's wallet writes did not destroy the ordinary wallet.

This row does not claim that 0.20.1 can follow new beta PoS blocks after height
110: its stock regtest rules differ. It loaded the copied block index containing
the beta's height-111 PoS tip, but its own height-112 extension was PoW and is
not a beta-compatible continuation. That pre-existing regtest consensus mismatch
is separate from wallet-record compatibility and is not hidden by the receipt.

Measured result: **PASS — 15/15 phase checks** (8/8 old-binary downgrade and 7/7
beta reopen). 0.20.1 loaded the ordinary wallet without a wallet-load error,
created a receive address, sent, and confirmed that send under its own rules.
The beta then reopened the old-written wallet with PQ still off and a classical
balance intact. The old node's diagnostics contained the expected recommendation
to enable `avoid_reuse` on this existing wallet, an ignored up-version fee
estimate file, and `Unknown transaction type` for the beta coinstake. No PQ
warning appeared because PQ had never been enabled.

### R3 — encrypted PQ backup and restore

The beta creates wallet-owned native PQ outputs in raw blocks before ACTIVE and
records their explicit `unprotected` status and anyone-can-spend warning. After
activation, the same outputs become protected. The wallet is encrypted and both
`backupwallet` and `dumpwallet` are exercised after a full unlock.

Restore coverage includes:

- a BDB backup restored as another wallet on the same node after unloading the
  original wallet;
- the BDB backup restored into a fresh beta datadir and synchronized from
  genesis over loopback;
- the dump imported into a separately encrypted wallet in another fresh beta
  datadir;
- the same encrypted-source dump imported into a fresh Windows beta datadir,
  where the restored Windows node signs and broadcasts its own PQ spend.

All three balances are compared immediately after restore. The fresh Linux
BDB-restored node then signs and broadcasts a PQ spend with a three-item witness,
and the spend is confirmed. The fresh Windows beta independently restores the
dump with the same three balances and signs/broadcasts a further PQ spend.

Measured result: **PASS — 84/84 checks** (74/74 Linux activation/BDB/dump matrix
and 10/10 fresh Windows beta restore). Two pre-ACTIVE wallet outputs totaling
5 synthetic coins were marked unprotected and became protected at activation.
Before restore, trusted classical/protected-PQ/unprotected-PQ balances were
4000750/5/0; the same-node BDB restore, fresh-datadir BDB restore and fresh
encrypted dump restore each matched all three figures. The fresh Linux
BDB-restored node's PQ spend confirmed, and the fresh Windows beta restore also
matched the balances and signed/broadcast a three-item PQ spend. Afterwards those
trusted figures were
4000751.999/3/0, reflecting the spend and its classical destination/change.

### R4 — old-wallet backup restored into a fresh beta datadir

The `backupwallet` file from R1 is placed in a fresh beta datadir. That node
synchronizes the R1 chain only from a loopback beta peer. The old balances,
UTXOs and history must match, PQ must remain off, and a restored-wallet spend
must confirm.

Measured result: **PASS — 20/20 checks**. The fresh restore matched every old
balance, UTXO and history field, stayed PQ-disabled, relayed its spend to the
loopback source, and confirmed that spend in the next block.

### R5 — attempted PQ downgrade

The released daemon is pointed at a copy of the fresh restored R3 wallet. The
expected safe behavior is a startup/wallet-load refusal naming the mandatory
wallet flag/newer-version requirement. The beta then reopens those exact files,
checks balances, UTXOs, history and PQ-key ownership, and signs another PQ spend.

Measured result: **PASS — 14/14 phase checks** (2/2 old-binary refusal and 12/12
beta reopen/warnings/spend). 0.20.1 exited 1 after logging `Unknown non-tolerable
wallet flags found` and `Wallet requires newer version of Scootercoin Core`; it
did not open the wallet for writing. The beta reopened with identical balances,
UTXOs and history, retained the PQ key, and signed/broadcast another PQ spend.
The live RPC help, static create-wallet GUI text and this guide all contain the
required warning that returning to 0.20.1 is not safe for PQ funds.

### R6 — two consecutive classical sends

With PQ off and phase-0 defaults enabled, send 1 spends every coin grouped on
the reused source address. Send 2 therefore spends send 1's unconfirmed change.
Both are present in the mempool and confirm in the next block. `bumpfee` on send
1 is refused while send 2 spends that change. The identical test with
`-spendzeroconfchange=0` is the required negative control and fails at send 2.

Measured result: **PASS — 19/19 green checks**. Both sends entered the mempool,
send 2 spent send 1's change, `bumpfee` returned RPC -8 (`Transaction has
descendants in the wallet`), and both transactions mined together. The identical
test with `-spendzeroconfchange=0` exited 1: send 2 returned RPC -6
(`Insufficient funds`) and the both-sends assertion went red. A fresh default
run after that mutation passed again.

## Installer rows

### Installer: fresh install

Measured result: **PASS — 36/36 checks**. The verified beta installer was
extracted with 7-Zip into a new empty scratch install directory, never executed.
All 65 portable payload files were byte-identical to the verified beta ZIP. The
five shipped executables were AMD64 (`0x8664`) and `LARGE_ADDRESS_AWARE`; the
installer payload contained no runtime DLLs and included its license/readme files
and generated uninstaller stub. The uninstaller and GUI were not executed.

The extracted daemon and CLI payload created a fresh explicit synthetic regtest
data directory with listening, outbound connections, discovery and UPnP disabled
and RPC bound to loopback. It mined synthetic coins, confirmed a classical
send/receive and produced a real wallet PoS block at height 111. PQ remained off,
both PQ balance figures remained zero, no PQ output appeared and `getpeerinfo`
was empty at the start and end. Every daemon was stopped over RPC.

### Installer: upgrade over 0.20.1

Measured result: **PASS — 39/39 checks**. The published 0.20.1 installer payload,
verified against its published SHA-256, was extracted into a separate scratch
install directory. The released daemon created a wallet and chain in an explicit
fresh synthetic regtest data directory, confirmed a classical send/receive and
stopped. Its bounded native-staker attempt produced no block at height 106, the
same stock-regtest limitation recorded in R1.

The beta payload was then overlaid exactly by filename: **56 files replaced, 10
added and 0 left behind**. The beta daemon opened the **same data directory**,
retaining the exact height-106 tip, every 0.20.1-reported balance, all seven
UTXOs and every history entry. It confirmed another classical send/receive and
produced a real beta PoS block at height 111. PQ remained off, both PQ figures
remained zero and no PQ output appeared. Peers were empty at every start/end
check and all daemons stopped over RPC.

A separate static NSIS row passed **5/5 checks**. The 0.20.1 and RC templates are
byte-identical, and the generated RC script retains the same install directory,
install-path registry key and uninstall registry key. Neither script references
the wallet data directory. Generated package metadata remains numeric `0.21.0`,
as documented by the reproducible build.

These rows simulate the installer's file replacement only. The interactive
installer UI and its registry/Start-menu writes were **not executed or tested**;
no existing installation or default data directory was used. This is the same
limitation recorded for the 0.20.1 installer acceptance. The executable runner
is [`test/pq/beta_installer_rows.ps1`](../test/pq/beta_installer_rows.ps1).
