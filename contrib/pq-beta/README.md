# PQ beta build helpers

These helpers build **unsigned** 0.21.0 beta 1 artefacts from a pinned commit and
verified local inputs. They do not create a tag, upload an asset, or publish a
release.

- `build-win64.sh RC_COMMIT WORK_DIR DEPENDS_SOURCES_DIR` builds the Windows
  64-bit GUI installer and portable ZIP. It uses the POSIX MinGW toolchain, a
  fresh depends cache, an offline namespace, and deterministic PE/ZIP settings.
- `build-linux-x86_64.sh RC_COMMIT WORK_DIR DEPENDS_SOURCES_DIR` builds the Linux
  x86_64 daemon and tools in the locked Ubuntu 20.04 rootfs.

Set `PQ_SOURCE_REPO` to a clean checkout whose `HEAD` is exactly `RC_COMMIT`.
`WORK_DIR` must be absent or empty. Use separate clean clones and work directories
for reproducibility runs; never reuse a depends cache between them.

## Release builds

Never set `PQ_WIN64_OFFLINE=1` or `PQ_LINUX_ROOTFS_SOURCE` when producing or
verifying release artefacts. They are internal/convenience paths that skip or
shortcut input verification. The published hashes were reproduced without them.

See [doc/pq-beta-build.md](../../doc/pq-beta-build.md) for prerequisites, pinned
source hashes, complete commands, release guards, and verification steps. Windows
32-bit and macOS are not supported in this beta. PQ remains an explicit per-wallet
opt-in on isolated regtest; these packages schedule no mainnet or testnet fork.
