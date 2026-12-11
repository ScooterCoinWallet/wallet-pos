# PQ transaction size, weight and verification measurements

This document records isolated-regtest measurements for the explicit three-item
witness `[profile, pubkey, signature]`. All keys and values are synthetic. The
runner uses one patched node at a time, with no wallet and no persistent peers;
it activates the deployment, submits every accepted spend with
`testmempoolaccept` and `sendrawtransaction`, and confirms it in a synthetic PoS
block. It does not import the consensus or wallet harnesses.

For the measured weight-cap versus count-plus-window comparison, including cold maximal-standard multi-input blocks, see [CAP-COMPARE.md](CAP-COMPARE.md).

## Serialization expectation before measuring

`SerializeTransaction` writes one witness stack per input. Each stack has a
CompactSize item count followed by a CompactSize length and bytes for each item.
Compared with the old two-item witness, the one-byte profile therefore adds
exactly **one length byte plus one data byte per input**. The stack-count byte is
unchanged and remains one byte for three items. Witness bytes have weight one,
so the expected change is **+2 WU per input**, not a change to the transaction's
non-witness base size.

The planning study's formula refers to a native spend with one compressed-key
**P2PK output**. A P2WPKH output is 13 non-witness bytes smaller (44 versus 31
bytes including value and script length), hence 52 WU lighter. The wrapped k=1
spend is measured separately below.

## Reproduce

Build the patched daemon, the liboqs ctypes harness and `pq-verify-bench` as in
`README.md`. Set `PQ_SOURCE` and `PQ_WORK` to the private exported source and
workspace, then use a fresh workdir for each run:

```bash
timeout 240 unshare -Urn python3 -B -u "$PQ_SOURCE/test/pq/pq_measure.py" \
    --p-daemon "$PQ_WORK/bin/P/scootercoind" \
    --oqs-harness "$PQ_WORK/harness/oqs-harness.so" \
    --verify-bench "$PQ_WORK/harness/pq-verify-bench" \
    --workdir "$PQ_WORK/measure-01"
```

The script prints `MEASURE` JSON rows, fitted `FORMULA` lines and a final
`SUMMARY`. It exits nonzero on any failed check, including disagreement between
RPC and its independent raw-byte parser. `measurements.json` contains the stable
measurements and `bench-inputs.json` contains native single-input PQ and
classical P2WPKH fixtures for the benchmark.

Two fresh runs both exited 0 with **1001/1001 checks**. Their
`measurements.json` files were byte-identical (`cmp` exit 0).

## Native one-P2PK-output spends

RPC `decoderawtransaction(..., true)` and the independent parser agreed on every
`size`, `weight` and `vsize`. The independent parser removes marker, flag and all
witness stacks, then computes `weight = 3 * base_size + total_size` and
`vsize = ceil(weight / 4)`.

| Profile | Inputs | Total bytes | Base bytes | Old formula WU | Measured WU | Delta WU | vsize |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1 | 3,838 | 95 | 4,121 | **4,123** | +2 | 1,031 |
| ML-DSA-44 | 2 | 7,620 | 136 | 8,024 | **8,028** | +4 | 2,007 |
| ML-DSA-44 | 4 | 15,184 | 218 | 15,830 | **15,838** | +8 | 3,960 |
| ML-DSA-44 | 8 | 30,312 | 382 | 31,442 | **31,458** | +16 | 7,865 |
| ML-DSA-65 | 1 | 5,367 | 95 | 5,650 | **5,652** | +2 | 1,413 |
| ML-DSA-65 | 2 | 10,678 | 136 | 11,082 | **11,086** | +4 | 2,772 |
| ML-DSA-65 | 4 | 21,300 | 218 | 21,946 | **21,954** | +8 | 5,489 |
| ML-DSA-65 | 8 | 42,544 | 382 | 43,674 | **43,690** | +16 | 10,923 |

Fitting `base + (k - 1) * extra` to the one- and two-input measurements
reproduces every 1/2/4/8-input point and the maximum-standard point exactly:

```text
ML-DSA-44, native, one P2PK output: W(k) = 4,123 + (k - 1) * 3,905
ML-DSA-65, native, one P2PK output: W(k) = 5,652 + (k - 1) * 5,434
```

For a native spend to one P2WPKH output instead:

```text
ML-DSA-44: W(k) = 4,071 + (k - 1) * 3,905
ML-DSA-65: W(k) = 5,600 + (k - 1) * 5,434
```

### Output and wrapping variants

| Profile | Shape | Total bytes | Base bytes | Weight WU | vsize |
|---|---|---:|---:|---:|---:|
| ML-DSA-44 | native, one P2WPKH output | 3,825 | 82 | 4,071 | 1,018 |
| ML-DSA-44 | P2SH-wrapped, one P2PK output | 3,873 | 130 | 4,263 | 1,066 |
| ML-DSA-65 | native, one P2WPKH output | 5,354 | 82 | 5,600 | 1,400 |
| ML-DSA-65 | P2SH-wrapped, one P2PK output | 5,402 | 130 | 5,792 | 1,448 |

The measured wrapped delta over the corresponding native one-input P2PK spend
is 140 WU. Only k=1 wrapped was required and measured; additional native inputs
establish the per-input increment, while each additional wrapped input also has
the same scriptSig form.

### Largest standard native transaction

The runner constructed and signed the predicted maximum and the next input
count. The maximum was accepted and mined; the next count was rejected by
`testmempoolaccept` with `tx-size`.

| Profile | Inputs | Weight WU | vsize | Result |
|---|---:|---:|---:|---|
| ML-DSA-44 | 102 | 398,528 | 99,632 | accepted and mined |
| ML-DSA-44 | 103 | 402,433 | 100,609 | rejected: `tx-size` |
| ML-DSA-65 | 73 | 396,900 | 99,225 | accepted and mined |
| ML-DSA-65 | 74 | 402,334 | 100,584 | rejected: `tx-size` |

These are standardness measurements against `MAX_STANDARD_TX_WEIGHT = 400000`,
not a new consensus limit or a recommendation to create transactions this large.

## VerifyScript benchmark

`pq-verify-bench` retains its original four-argument invocation, input zero and
201 iterations. Two additional optional arguments select input index and
iteration count. Its output still begins with `median_ns=... verifications=...`
and adds `min_ns`, nearest-rank `p95_ns`/`p99_ns`, `max_ns` and `input`.

```bash
taskset -c 0 pq-verify-bench TX_HEX SPENT_SCRIPT_HEX AMOUNT FLAGS INPUT_INDEX 2001
```

The measured fixtures use production block flags: P2SH, DERSIG, WITNESS,
PQ_MLDSA and the enabled profile flag. Each case uses a valid, confirmed,
single-input native spend. The classical reference is a valid P2WPKH ECDSA
input. Benchmark results are recorded below after the pinned, repeated runs.

Machine and build for the final results:

- AMD Ryzen Threadripper 1920X, x86_64, 8 logical CPUs exposed to WSL;
- kernel `6.18.58.1-microsoft-standard-WSL2`;
- `g++ -std=c++17 -O1 -g0 -DHAVE_CONFIG_H`, statically linked against the same
  liboqs and consensus/util libraries as the rebuilt P node;
- `taskset -c 0`, 2001 iterations per run, three runs per case;
- `/proc/loadavg` was `1.89 3.66 4.18` immediately before and after every
  accepted run. The runner first waited through the higher load left by other
  jobs, and would discard and retry any run whose following 1-minute load was
  above 2.

All values below are nanoseconds; p95/p99 use the nearest-rank percentile.

| Case | Run | Median | p95 | p99 | Min | Max |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 native k=1 | 1 | 108,283 | 168,648 | 197,458 | 102,208 | 341,019 |
| ML-DSA-44 native k=1 | 2 | 108,186 | 171,980 | 199,026 | 102,306 | 307,800 |
| ML-DSA-44 native k=1 | 3 | 104,952 | 172,470 | 200,496 | 102,306 | 409,027 |
| ML-DSA-65 native k=1 | 1 | 168,158 | 229,502 | 283,987 | 159,044 | 585,124 |
| ML-DSA-65 native k=1 | 2 | 160,809 | 241,653 | 278,500 | 158,946 | 398,934 |
| ML-DSA-65 native k=1 | 3 | 167,570 | 235,676 | 274,874 | 159,142 | 379,433 |
| P2WPKH ECDSA reference | 1 | 90,253 | 133,272 | 182,367 | 87,214 | 507,021 |
| P2WPKH ECDSA reference | 2 | 91,330 | 135,623 | 176,193 | 87,312 | 261,253 |
| P2WPKH ECDSA reference | 3 | 90,155 | 130,920 | 165,218 | 87,214 | 282,517 |

The median ranges are 0.105–0.108 ms for ML-DSA-44, 0.161–0.168 ms for
ML-DSA-65 and 0.090–0.091 ms for the classical reference on this machine.

Only one CPU architecture is available for this campaign. The planning study's
requirement for confirmation on two architectures therefore remains open.
These microbenchmarks are not full-block, IBD or sync measurements.

## Isolation and cleanup

Both successful runs reported loopback as the only interface, loopback UP,
empty `getpeerinfo` at the start and end of each profile, RPC shutdown with exit
0, and zero remaining `scootercoind` processes. No DNS seeding, discovery,
non-loopback binding or external node connection is used.

## Mutation proof

The independent-weight rule was mutated in the exported test copy from
`3 * base + total` to `2 * base + total`. The first transaction then failed the
RPC/independent equality check and the harness exited nonzero. The mutation was
restored immediately and was never committed.
