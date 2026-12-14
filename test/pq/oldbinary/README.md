# Released v0.20.1 node role (R)

This directory adds the **released Windows v0.20.1 daemon** to the isolated PQ
regtest harness as node role **R**. It uses only synthetic keys and values. The
release assets are untrusted inputs until their hashes match the values below.
No installer, script or other executable from the extracted release tree is run;
only `bin/scootercoind.exe` and, optionally, `bin/scootercoin-cli.exe` are
launched through the wrapper.

## Fetch and verification

Use a fresh private workspace outside `/mnt`, hereafter `$PQ_WORK`. Network
access is permitted for these public downloads before entering `unshare`:

```bash
install -d -m 700 "$PQ_WORK/release"
cd "$PQ_WORK/release"
base=https://github.com/ScooterCoinWallet/wallet-pos/releases/download/v0.20.1
curl --fail --location --output scootercoin-0.20.1-win64.zip \
    "$base/scootercoin-0.20.1-win64.zip"
curl --fail --location --output scootercoin-0.20.1-source.tar.gz \
    "$base/scootercoin-0.20.1-source.tar.gz"
printf '%s  %s\n' \
    266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9 \
    scootercoin-0.20.1-win64.zip \
    36b4084577630271ca4cdc54c80699d0ebc11d5c5b619acc6ee8f561e430d8d0 \
    scootercoin-0.20.1-source.tar.gz | sha256sum -c
```

Extract the ZIP with a non-executing archive reader such as Python `zipfile`.
Set `PQ_OLD_RELEASE_ROOT` to its `scootercoin-0.20.1/bin` directory. The expected
EXE hashes are:

```text
7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc  scootercoind.exe
e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344  scootercoin-cli.exe
```

## User-space Wine

No root privileges or system installation are used. On the pinned Ubuntu
archive configuration, download and extract the packages, then select the
64-bit server directly because the package's alternatives dispatcher otherwise
looks at system-wide paths:

```bash
install -d -m 700 "$PQ_WORK/wine/packages" "$PQ_WORK/wine/root"
cd "$PQ_WORK/wine/packages"
apt-get download wine wine64 libwine
sha256sum ./*.deb
for package in ./*.deb; do dpkg -x "$package" "$PQ_WORK/wine/root"; done
ln -sfn wineserver64 "$PQ_WORK/wine/root/usr/lib/wine/wineserver"
export PQ_OLD_WINE_ROOT="$PQ_WORK/wine/root"
export PQ_OLD_WINEPREFIX="$PQ_WORK/wine/prefix"
export PQ_OLD_ASSET_SHA256=266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9
```

Record every package SHA-256 in the run evidence. The reference rig used Wine
`6.0.3 (Ubuntu 6.0.3~repack-1)`. Initialise each prefix inside `unshare -Urn` by
running `oldbinary/scootercoind --version`. The wrapper unsets
`DISPLAY`/`WAYLAND_DISPLAY`, disables mshtml, mscoree and menu integration, and
sets `WINEDEBUG=-all`. A template prefix may be copied with `cp -a` for a later
job, but **never share one live prefix between jobs or concurrent nodes**.
Translate node paths only through the wrapper; it calls `winepath` for
`-datadir`, `-conf`, `-pid` and `-debuglogfile`.

`scootercoind` is the R daemon wrapper. `scootercoin-cli` is optional: the mixed
suites use the existing direct HTTP RPC client and stop R with RPC `stop`.
Without `--old-cli`, the Linux P CLI is retained only as a generic CLI handle;
it is not claimed to be the released CLI.

## Run and receipts

The mixed suites additionally require the full P source commit for receipts:

```bash
export PQ_P_SOURCE_COMMIT=<full-40-hex-p-source-commit>
timeout 540 test/pq/run.sh \
    --u "$PQ_WORK/bin/U/scootercoind" --p "$PQ_WORK/bin/P/scootercoind" \
    --old test/pq/oldbinary/scootercoind \
    --old-cli test/pq/oldbinary/scootercoin-cli \
    --suite mixed --profile mldsa65 --build-dir "$PQ_WORK/harness" \
    --workdir "$PQ_WORK/run-mixed-65"
```

`mixed-pre` runs every `test/pq/mixed_pre_*_test.py`; `mixed-post` runs every
`mixed_post_*_test.py`; `mixed` runs `release_smoke_test.py` followed by both
sets. An absent pre/post set is reported and is not an error. These suites are
not part of `all` because they need `--old`. Profile, cap and common binary
settings use the same runner interface as the existing suites. Each R receipt
contains the ZIP hash, daemon and CLI EXE hashes, source commit and Wine version;
P/U receipts contain the ELF hash and source commit.

## Stock-regtest cutoff and U fallback

Released v0.20.1 (`82ff8754c25d549ad866a3bcbe9116f93919ea76`) has regtest
`nLastPOWBlock = 0x7fffffff`. P and U deliberately use the isolated-regtest
value `110`. R can therefore produce and validate PoW blocks through height 110,
but it rejects the first PoS block at height 111. It also keeps producing PoW
after 110, which P rejects. These are different regtest chain parameters, not a
PQ signature or cap failure.

`release_smoke_test.py` proves R/P PoW interoperability, confirmed classical
payments in both directions, and both cutoff rejections. It then activates PQ
with P nodes and confirms a native PQ spend. Its summary sets
`r_pos_sync_after_110=false`; it does **not** claim that released R synchronized
the active PQ chain. Use R only for pre-cutoff release-binary rows. Use U for
post-cutoff old-node rows, supported by the WP1 source/archive/object provenance
evidence. Do not change either cutoff to force compatibility.

The reference provenance build compares 1,309 `src/` files from the release tar
with `git archive` of the tag: all hashes match. Of 223 loose objects and static
archives, only chainparams, validation and clientversion members differ. They
are respectively the regtest cutoff, two-line include-guard line metadata
(including `assert` line immediates), and `git archive` commit/date substitution.
A disposable U build with `#line 51` after the include guard produced a
`validation.o` byte-identical to R-src; restoring the source reproduced the
original U object. Reference daemon hashes are:

```text
3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935  R-src (82ff8754)
36e10dfe3f60cb66d1d79b1131b0faf6fdcbdb1bc82ece61c80e01e814603038  U (72f66387)
```

R-src retains the released regtest cutoff and is not a post-cutoff substitute.
The U build above also passed the existing 873-check ML-DSA-65 consensus suite.

For a mutation check, run the green smoke first, then repeat from a fresh
workdir with `PQ_SMOKE_MUTATION=1`. Immediately before the shared-height-110 tip
check, R invalidates block 1; the bestblockhash equality assertion must fail.
Restore by rerunning without the variable in another fresh workdir.
