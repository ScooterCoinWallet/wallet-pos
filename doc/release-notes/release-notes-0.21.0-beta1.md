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

Data-directory and downgrade compatibility
------------------------------------------

The beta uses the same default data directory as 0.20.1. Back up the wallet and
shut down the old version completely before upgrading. Block and chainstate data
remain compatible between 0.20.1 and this beta.

An ordinary wallet that has never enabled PQ or contained PQ keys or funds is
expected to open in 0.20.1 again after a clean shutdown. This expectation must
be verified by the beta test receipts before it is relied upon.

TODO-WP5: Insert the exact beta test receipt references and observed
install/upgrade/downgrade/backup results here, including the ordinary-wallet
return to 0.20.1. Until then, this compatibility statement is expected, not
verified by those receipts.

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
