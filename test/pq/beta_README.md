# Beta data-compatibility tests

These tests exercise the exact 0.21.0 beta 1 data formats against the released
0.20.1 daemon. They use only synthetic regtest keys and values. They are not
mainnet or testnet runners and are deliberately **not** registered in `run.sh`.

## Safety and inputs

- Verify `scootercoin-0.20.1-win64.zip` against the published `SHA256SUMS`.
  The expected ZIP digest is
  `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9`.
- Use only `scootercoind.exe` and, if desired, `scootercoin-cli.exe` from that
  verified archive. Do not start the released GUI for these rows.
- Every command requires an explicit, fresh synthetic `--workdir`; the node
  harness always passes `-datadir` and rejects the default data-directory names.
- Windows released nodes use `-listen=0 -connect=0 -dnsseed=0 -discover=0
  -upnp=0 -listenonion=0`, loopback-only RPC and no peers. The released binary
  does not support `-natpmp`; these daemon builds reject it as well, so the
  tests omit it. Listening, discovery and UPnP are explicitly disabled.
- Run every Linux phase inside `unshare -Urn` (or the stronger harness namespace)
  with `lo` as its only interface. Raise `lo` before starting the test. Nodes are
  stopped over RPC. Require `pgrep -xc scootercoind` to print `0` afterwards.
- R3 needs the provenance-matched unpatched U daemon only as a block-building
  and validation peer. Set `PQ_U_DAEMON`, `PQ_P_DAEMON`, `PQ_U_CLI` and
  `PQ_P_CLI` before invoking it. The tested wallet/binary is the beta P build.

Set shell variables to paths appropriate for the local run; no default wallet
or installed system daemon is inferred:

```bash
export BETA=/path/to/beta/scootercoind
export U=/path/to/provenance-matched-u/scootercoind
export PQ_P_DAEMON="$BETA" PQ_U_DAEMON="$U"
export PQ_P_CLI=/path/to/beta/scootercoin-cli
export PQ_U_CLI=/path/to/provenance-matched-u/scootercoin-cli
export ROWS=/path/to/private/evidence/rows
```

## Rows and phase order

R1/R2 have separate Windows and Linux phases because the wallet and chain data
move between the released host binary and the isolated beta binary. Run them in
this order, using a fresh row directory for each complete attempt:

```text
python test/pq/beta_upgrade_test.py create-old \
  --workdir ROWS/R1 --old-daemon OLD_DAEMON --asset VERIFIED_ZIP

unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_upgrade_test.py beta-open \
  --workdir ROWS/R1 --beta-daemon "$BETA"'

python test/pq/beta_upgrade_test.py downgrade-old \
  --workdir ROWS/R1 --old-daemon OLD_DAEMON

unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_upgrade_test.py beta-reopen \
  --workdir ROWS/R1 --beta-daemon "$BETA"'
```

On Windows, `beta_win_rows.ps1` provides the same released-node phases without
starting a GUI. Replace the placeholder Linux paths with their WSL forms when
running the Linux phases. The scripts print each command with the datadir
redacted and write a JSON receipt per phase.

R4 restores the R1 `backupwallet` file into a fresh beta datadir and synchronizes
from a loopback-only beta source node:

```bash
unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_backup_restore_test.py r4 \
  --workdir "$ROWS/R4" --r1-workdir "$ROWS/R1" --beta-daemon "$BETA"'
```

R3 creates wallet-owned native PQ outputs in raw blocks before ACTIVE, activates
the deployment, encrypts the wallet, and tests encrypted BDB and dump backups.
Use a workdir on a native Linux filesystem for this block-builder fixture; the
shared PQ P2P debug-log reader is not intended for actively written logs on a
Windows-mounted filesystem. Copy the completed JSON receipts to the evidence
directory afterwards.
It restores on the same node and on two fresh beta datadirs. The fresh BDB
restore, not the original wallet, signs and broadcasts a confirmed PQ spend.

```bash
unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_backup_restore_test.py r3 \
  --workdir "$ROWS/R3" --beta-daemon "$BETA"'
```

After copying the completed R3 row to the Windows-accessible evidence directory,
run the independent Windows beta view. It starts with a fresh datadir/no source
wallet, imports the encrypted-source dump into a newly encrypted wallet, compares
all three balances, and signs/broadcasts a restored-node PQ spend:

```text
python test/pq/beta_backup_restore_test.py r3-windows \
  --workdir ROWS/R3-windows --r3-workdir ROWS/R3 --beta-daemon WINDOWS_BETA_DAEMON
```

R5 first attempts the PQ-wallet downgrade with 0.20.1 on Windows, then reopens
the same files with the beta on Linux and performs another PQ spend:

```text
python test/pq/beta_downgrade_test.py old-attempt \
  --workdir ROWS/R3 --old-daemon OLD_DAEMON

unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_downgrade_test.py beta-reopen \
  --workdir ROWS/R3 --beta-daemon "$BETA"'
```

R6 is a self-contained beta run with PQ off. The green control and required red
option mutation use separate fresh workdirs:

```bash
unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_two_sends.py \
  --workdir "$ROWS/R6-green" --beta-daemon "$BETA"'
unshare -Urn bash -lc 'ip link set lo up; python3 -B -u test/pq/beta_two_sends.py \
  --workdir "$ROWS/R6-red" --beta-daemon "$BETA" --daemon-arg=-spendzeroconfchange=0'
```

The second R6 command is expected to exit nonzero at send 2. The green run also
proves that `bumpfee` refuses send 1 while send 2 spends its change, and that
both transactions confirm together.

## Red controls

The compatibility assertions have data/option mutations; no mutation is ever
committed:

| Behavior | Mutation | Required result |
|---|---|---|
| R1 compares all old balances, UTXOs and history | `beta-open --mutation comparison` removes one opened UTXO before comparison | RED |
| R3/R4 restore the required keys | `--mutation-backup` selects a synthetic backup from the other row | RED on ownership or state |
| R5 stable downgrade refuses the PQ mandatory flag | `old-attempt --source-datadir` selects the classical R1 datadir | RED because 0.20.1 loads it |
| R6 chains unconfirmed change | `--daemon-arg=-spendzeroconfchange=0` | RED at send 2 |

Run a green control immediately before each mutation and a fresh green control
afterwards. Option/data mutations do not change compiled objects. For any source
mutation used during diagnosis, touch and rebuild the affected target before the
red run, then restore, rebuild and rerun green; never commit the mutation.

Each receipt contains its row, phase, command-independent binary identity,
before/after observations and check counts. Logs and receipts belong in the
private evidence directory, not in the public repository.
