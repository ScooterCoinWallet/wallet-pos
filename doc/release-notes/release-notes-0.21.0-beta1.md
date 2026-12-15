ScooterCoin Core 0.21.0 beta 1
==============================

This is **BETA TEST SOFTWARE**, not a stable release. It is the first beta of
the post-quantum (PQ) wallet development line. Use it to evaluate the beta test
plan with backups and test data before considering any real funds.

Post-quantum features are explicitly opt-in and are **OFF by default**. The PQ
deployment is unscheduled on mainnet, so PQ consensus rules are inactive there.
Installing this beta does not make an existing wallet, address, output, or
transaction quantum safe. Do not interpret the beta label or the presence of PQ
code as a mainnet activation or a security guarantee.

Supported platforms
-------------------

This beta supports only:

- Windows 64-bit: GUI installer and zip package;
- Linux x86_64: daemon and CLI.

Windows 32-bit and macOS are **not supported** in this beta. No installer or
binary for either platform should be presented as part of beta 1.

Consecutive sends and fee bumping
---------------------------------

The phase-0 hardening enables `-avoidpartialspends` by default. A send therefore
spends every selected coin on an address, and a following send may need to spend
the first send's unconfirmed change. The two transactions then confirm or wait
together: if the first stalls, the second waits with it, and `bumpfee` on the
first is refused while the second spends its change. The isolated regtest receipt
`test/pq/beta_two_sends.py` proves this behavior with PQ off; the identical test
with `-spendzeroconfchange=0` fails at the second send.

Data-directory and downgrade compatibility
------------------------------------------

The beta uses the same default data directory as 0.20.1. Back up the wallet and
shut down the old version completely before upgrading. Block and chainstate data
remain compatible between 0.20.1 and this beta.

An ordinary wallet that has never enabled PQ or contained PQ keys or funds was
opened by the beta and then opened again by 0.20.1 after a clean shutdown in the
synthetic R1/R2 rows. Balances, UTXOs and history matched when the beta first
opened the old wallet; 0.20.1 subsequently loaded, received and sent, and the
beta reopened the ordinary wallet after those old-version writes. This does not
make the two versions' stock regtest chains compatible after height 110.

WP5a receipts: R1 passed 29/29 phase checks, R2 15/15, R3 84/84, R4 20/20,
R5 14/14 and R6 19/19. R3/R4 verified encrypted and classical backup/restore;
R5 verified that 0.20.1 refuses PQ mandatory wallet flags and that the beta
reopens the refused files intact; R6 verified two chained sends and its red
`-spendzeroconfchange=0` control. Exact commands, diagnostics, limitations and
receipt references are in `doc/pq-beta-upgrade.md` and
`test/pq/beta_README.md`. Installer rows I1 fresh-install, I2 upgrade-over-0.20.1
and I3 static NSIS identity passed 36/36, 39/39 and 5/5 checks respectively; see
`doc/pq-beta-upgrade.md` for the extracted-payload method and the explicit
limitation that neither interactive installer was executed.

**A wallet containing PQ keys or PQ funds in the new format must NOT be taken
back to 0.20.1 or another stable version.** Keep such a wallet and its backups
on a version that explicitly supports those records. Do not test downgrades with
the only copy of a wallet.

Unsigned beta binaries and integrity verification
-------------------------------------------------

Beta binaries are unsigned. An unsigned binary is not authenticated by a
publisher signature, so verify its SHA-256 digest against the `SHA256SUMS` file
supplied with the corresponding beta packages. Obtain the binaries and checksum
file through the same trusted distribution route and compare the complete file
name and all 64 hexadecimal digest characters.

On Linux, place the downloaded package and `SHA256SUMS` in the same directory
and run:

```bash
sha256sum -c SHA256SUMS
```

Every selected package must report `OK`. On Windows, calculate the digest with
`Get-FileHash -Algorithm SHA256 <filename>` and compare it manually with the
entry for that exact file in `SHA256SUMS`. Do not run or install a package whose
digest is absent or different. This beta document deliberately contains no
checksums; the package build supplies them separately.
