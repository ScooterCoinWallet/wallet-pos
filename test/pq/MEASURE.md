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
These microbenchmarks are not full-block, IBD or sync measurements; see
[Block validation, sync and code-path measurements](#block-validation-sync-and-code-path-measurements)
for those, and for a second code path on the same CPU.

## Block validation, sync and code-path measurements

`pq_block_measure.py` adds the measurements that the single-input benchmark
above cannot give: a 10,001-iteration VerifyScript benchmark on two liboqs code
paths, liboqs-only timings for other signature families, cold ConnectBlock
times for blocks filled to the PQ cap, and fresh loopback sync of 100 such
blocks by patched (P) and unpatched (U) nodes. It reuses the helpers in
`pq_measure.py` and `pq_cap_measure.py`. It asserts correctness invariants
only and never asserts a timing threshold:

- every assembled block stays within 400,000 PQ WU, recomputed independently
  from the transactions, while the assembler is always offered one spend more
  than fits;
- each PQ block fills the cap exactly (one more k=1 spend would not fit);
- a directly built block one spend over the cap is rejected with
  `bad-pqcap-weight`, and the same construction one spend shorter connects;
- every fresh P and U node reaches the same tip hash and height, with
  loopback-only peers and an empty mempool;
- every verify-bench iteration and every liboqs verification succeeds, and a
  tampered signature is rejected.

### Reproduce

Use the daemons and harness from `README.md` and a fresh workdir per run. Each
phase prints `SUMMARY-JSON` and writes `block-measurements.json`:

```bash
m="timeout 900 unshare -Urn python3 -B -u $PQ_SOURCE/test/pq/pq_block_measure.py \
    --p-daemon $PQ_WORK/bin/P/scootercoind --u-daemon $PQ_WORK/bin/U/scootercoind \
    --oqs-harness $PQ_WORK/harness/oqs-harness.so \
    --verify-bench $PQ_WORK/harness/pq-verify-bench"
$m --workdir $PQ_WORK/runs/probe --phase cap-probe --profile mldsa65
$m --workdir $PQ_WORK/runs/chain65 --phase chain-pq --profile mldsa65 --blocks 100 --sync-runs 3
$m --workdir $PQ_WORK/runs/chain44 --phase chain-pq --profile mldsa44 --blocks 100 --sync-runs 3
$m --workdir $PQ_WORK/runs/classical --phase chain-classical --blocks 100 --sync-runs 3
$m --workdir $PQ_WORK/runs/vb --phase verify-bench --bench-iterations 10001 --bench-runs 3 \
    --extra-verify-bench avx2=$PQ_WORK/harness-avx2/pq-verify-bench
$m --workdir $PQ_WORK/runs/lb --phase library-bench --bench-iterations 10001 \
    --oqs-library generic=$PQ_WORK/oqs/install-generic/liboqs-all.so \
    --oqs-library avx2=$PQ_WORK/oqs/install-auto/liboqs-all.so
```

The second liboqs builds come from the same pinned `liboqs-0.14.0.zip` (verify
its SHA-256 first). Build them offline, once with `OQS_OPT_TARGET=generic` and
once with `OQS_OPT_TARGET=auto`:

```bash
cmake -S liboqs-0.14.0 -B build-$t -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DOQS_MINIMAL_BUILD="SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_falcon_512;SIG_falcon_1024;SIG_sphincs_sha2_128s_simple;SIG_sphincs_sha2_128f_simple" \
    -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=$t -DOQS_USE_OPENSSL=OFF \
    -DOQS_BUILD_ONLY_LIB=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_INSTALL_PREFIX=install-$t
ninja -C build-$t -j2 oqs speed_sig && cmake --install build-$t
cc -shared -o install-$t/liboqs-all.so -Wl,--whole-archive install-$t/lib/liboqs.a -Wl,--no-whole-archive
```

Then run `build-harness.sh --liboqs-prefix install-auto --output harness-avx2`
against the configured P source. `--sync-runs`, `--blocks`, `--bench-runs` and
`--bench-iterations` default to 3, 100, 3 and 10,001.

### Machine and conditions (2026-12-13)

- AMD Ryzen Threadripper 1920X (Zen 1), x86_64, WSL2 kernel
  `6.18.58.1-microsoft-standard-WSL2`, 8 logical CPUs exposed. Relevant flags:
  `avx avx2 bmi1 bmi2 adx aes sha_ni pclmulqdq popcnt sse4_2`; no AVX-512.
- P built from `050c803` (identical to the branch head for all non-documentation
  files), U from `72f66387`, both `-par=1`, `-debug=bench`.
- No other node or build ran in WSL. The WSL one-minute load was 0.4–1.8,
  mostly a nightly `updatedb` scan waiting on I/O. **The Windows host was not
  idle:** a database service used about two to six of the twelve cores, and
  total host CPU was 27–80 % during the runs. WSL `loadavg` cannot see this.
  Medians and tails below are therefore contended numbers. The minimums
  agree with the earlier uncontended medians to within a few percent and are
  the better estimate of the uncontended cost.

### Code paths: the shipped build is the portable path

The P build links the verified liboqs install, which has
`OQS_OPT_TARGET="generic"`, `OQS_DIST_BUILD` off and **no** AVX2
implementation enabled. **The shipped P therefore already runs the portable
reference ML-DSA code.** The second code path on the same CPU is a liboqs
build from the same zip with `OQS_OPT_TARGET=auto`. That build defines
`OQS_USE_AVX2_INSTRUCTIONS` and enables the AVX2 ML-DSA, Falcon and SPHINCS+
implementations. A third bench, `generic-rebuilt`, links a fresh generic build
from the same zip and reproduces the shipped numbers. This is **same CPU, two
code paths**, not a second CPU architecture.

### VerifyScript, 10,001 iterations

`taskset -c 0`, production flags, valid confirmed single-input spends, three
runs per case. Values are nanoseconds; ranges span the three runs.

| Bench (liboqs path) | Case | n per run | Median | p95 | p99 | Min |
|---|---|---:|---:|---:|---:|---:|
| shipped P harness (generic) | P2WPKH ECDSA | 10,001 | 112,823–117,698 | 184,601–192,309 | 232,431–256,347 | 88,545 |
| shipped P harness (generic) | ML-DSA-44 | 10,001 | 135,981–147,542 | 212,963–241,325 | 280,658–318,309 | 105,147 |
| shipped P harness (generic) | ML-DSA-65 | 10,001 | 211,518–222,562 | 325,564–364,632 | 427,475–470,687 | 165,939 |
| generic-rebuilt | P2WPKH ECDSA | 10,001 | 105,390–120,066 | 176,163–196,988 | 231,444–255,177 | 84,615 |
| generic-rebuilt | ML-DSA-44 | 10,001 | 118,787–132,919 | 231,447–247,358 | 302,207–324,837 | 104,952 |
| generic-rebuilt | ML-DSA-65 | 10,001 | 208,421–216,916 | 328,355–329,772 | 406,926–426,568 | 158,842 |
| AVX2 (same CPU) | P2WPKH ECDSA | 10,001 | 94,546–118,290 | 174,263–209,701 | 228,204–287,673 | 88,544 |
| AVX2 (same CPU) | ML-DSA-44 | 10,001 | 58,306–69,868 | 119,773–147,443 | 167,208–241,127 | 50,696 |
| AVX2 (same CPU) | ML-DSA-65 | 10,001 | 101,318–107,166 | 178,742–182,723 | 228,974–241,407 | 84,337 |

On this CPU the AVX2 path roughly halves ML-DSA verification: 2.0–2.2× for
ML-DSA-65 and 1.9–2.5× for ML-DSA-44 by median, and 2.0–2.1× by minimum.
P2WPKH is unaffected, as expected. An earlier series under heavier host load
(total host CPU 50–80 %) had shipped-path ML-DSA-65 medians of 303–318 µs and
p99 up to 11 ms with unchanged minimums. That shows how strongly the tails
depend on the host, not on the code.

### liboqs-only verification timings

**These are library timings of `OQS_SIG_verify` outside ScooterCoin's
VerifyScript.** No script interpreter, sighash or witness parsing is included.
They are measured through Python `ctypes` on CPU 0 over a 32-byte message;
the median ctypes call overhead was 0.3–0.5 µs. SPHINCS+ in liboqs 0.14.0 is
the round-3 `SPHINCS+-SHA2-*-simple` parameter set (the library's SLH-DSA
precursor; liboqs 0.14.0 has no `SLH-DSA` algorithm name). Its verification
cost and sizes are representative of SLH-DSA-SHA2-128s/f but not
byte-identical to FIPS 205. Falcon is the round-3 Falcon (`20211101`), not a
final FIPS 206 FN-DSA.

| Algorithm | NIST level | Public key B | Signature B | Path | n | Median ns | p95 ns | p99 ns |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| ML-DSA-44 | 2 | 1,312 | 2,420 | generic | 10,001 | 120,212 | 209,217 | 294,355 |
| ML-DSA-44 | 2 | 1,312 | 2,420 | AVX2 | 10,001 | 56,735 | 131,560 | 179,894 |
| ML-DSA-65 | 3 | 1,952 | 3,309 | generic | 10,001 | 236,187 | 509,532 | 1,381,448 |
| ML-DSA-65 | 3 | 1,952 | 3,309 | AVX2 | 10,001 | 105,070 | 195,610 | 284,766 |
| Falcon-512 | 1 | 897 | ≤752 (652–656 seen) | generic | 10,001 | 74,117 | 207,133 | 1,171,152 |
| Falcon-512 | 1 | 897 | ≤752 | AVX2 | 10,001 | 64,051 | 153,997 | 229,513 |
| Falcon-1024 | 5 | 1,793 | ≤1,462 (1,269–1,273 seen) | generic | 10,001 | 162,536 | 422,120 | 1,153,858 |
| Falcon-1024 | 5 | 1,793 | ≤1,462 | AVX2 | 10,001 | 132,844 | 240,880 | 379,062 |
| SPHINCS+-SHA2-128s-simple | 1 | 32 | 7,856 | generic | 10,001 | 948,488 | 1,668,066 | 2,293,060 |
| SPHINCS+-SHA2-128s-simple | 1 | 32 | 7,856 | AVX2 | 10,001 | 515,772 | 746,472 | 898,877 |
| SPHINCS+-SHA2-128f-simple | 1 | 32 | 17,088 | generic | 10,001 | 2,740,899 | 4,445,792 | 5,145,011 |
| SPHINCS+-SHA2-128f-simple | 1 | 32 | 17,088 | AVX2 | 10,001 | 1,346,515 | 1,769,781 | 1,972,916 |

As a cross-check, liboqs' own `speed_sig --duration 2` (mean µs, generic/AVX2)
gave ML-DSA-44 142.0/58.1, ML-DSA-65 198.1/100.2, Falcon-512 53.0/63.2,
Falcon-1024 107.6/126.8, SPHINCS+-128s 908.3/539.6 and
SPHINCS+-128f 2,633.1/1,220.5. Falcon gains little or nothing from AVX2 here.
SPHINCS+-128f verification costs about 12–13 ML-DSA-65 verifications, and its
signature is about five times as large.

### Cold full-block validation

Each chain has 110 PoW blocks, the nine-block activation history, six funding
blocks and **100 measured blocks**, 225 blocks in total. Every measured PQ
block was assembled by the real block assembler from a mempool holding one
spend more than fits. Classical blocks carry the same transaction-weight
budget, about 400,000 WU, as single-input P2WPKH spends, so they compare
equal weight, not equal input count. Samples are the `- Verify N txins` and
`- Connect block` bench lines of fresh nodes that validate each block for the
first time with an empty mempool. Per-input time is `Verify ms / inputs`
(the coinstake input is in the numerator only). Ranges span three fresh nodes;
each node contributes 100 samples.

| Chain | Inputs/block | Block WU | Node | n per run | ConnectBlock median ms | p95 ms | p99 ms | Verify median ms | Verify µs/input median | p95 |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-65 at cap | 70 | 397,616–397,624 | P | 100 | 13.66–14.57 | 15.37–20.34 | 17.51–24.58 | 12.82–13.64 | 183.1–194.8 | 207.0–272.4 |
| ML-DSA-44 at cap | 97 | 401,907–401,915 | P | 100 | 14.71–17.53 | 19.81–25.05 | 22.07–31.04 | 13.54–16.02 | 139.6–165.2 | 189.6–236.5 |
| Classical, same weight | 909 | 399,625–399,710 | P | 100 | 113.55–125.12 | 138.70–205.15 | 148.37–255.47 | 109.19–119.90 | 120.1–131.9 | 146.5–216.1 |
| ML-DSA-65 at cap | 70 | as above | U | 100 | 0.87–0.95 | 1.11–1.33 | 1.32–1.49 | 0.38–0.42 | 5.4–6.0 | 7.0–8.4 |
| ML-DSA-44 at cap | 97 | as above | U | 100 | 1.65–1.90 | 2.73–3.27 | 3.47–4.82 | 0.76–0.79 | 7.8–8.1 | 14.2–14.5 |
| Classical, same weight | 909 | as above | U | 100 | 115.22–251.12 | 196.23–400.06 | 249.22–420.23 | 112.27–243.88 | 123.5–268.3 | 209.6–420.8 |

The ML-DSA block numbers are 1.2–2.4 times lower than the cold weight-cap
rows in `CAP-COMPARE.md` (33.16 and 20.98 ms). Those rows were measured on an
earlier candidate under a different load. The present numbers are the
reference for the final branch build.

At equal block weight, a cap-full PQ block is **about eight times cheaper to
validate** than a classical block. ML-DSA-65 costs about 1.5 times as much
CPU per input as P2WPKH inside ConnectBlock, but ML-DSA-65 inputs are 13 times
heavier. U treats native v1/32 spends as anyone-can-spend witness programs
and does not run ML-DSA at all. That explains its sub-millisecond PQ blocks.
It is not a performance property of PQ verification. U's third classical run
was visibly disturbed by host load (all its timings about double the other
runs) and is reported unchanged.

### Fresh loopback sync of 225 blocks

The source node is restarted with `-persistmempool=0` after building, so it
relays no transaction that could warm a fresh validator. Wall time runs from
process start to the fresh node reporting the source tip, so it includes
about 2.4–4.7 s of startup. "After RPC ready" excludes that startup. Peak RSS
is `VmHWM`.

| Chain (100 measured blocks) | Node | Runs | Wall s | After RPC ready s | Blocks/s (225 / wall) | Peak RSS MiB | CPU s | Datadir MiB | Same tip |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-65 at cap | P | 3 | 4.44–4.81 | 1.86–2.12 | 46.8–50.7 | 70.8–71.5 | 3.24–3.61 | 51.8 | yes |
| ML-DSA-65 at cap | U | 3 | 3.10–3.40 | 0.66 | 66.1–72.7 | 68.7–69.3 | 1.99–2.06 | 51.6 | yes |
| ML-DSA-44 at cap | P | 3 | 5.30–5.78 | 2.22–2.60 | 38.9–42.5 | 71.3–71.9 | 3.96–4.40 | 52.0 | yes |
| ML-DSA-44 at cap | U | 3 | 5.52–5.78 | 1.01–1.10 | 38.9–40.7 | 69.2–70.2 | 3.01–3.57 | 51.8 | yes |
| Classical, same weight | P | 3 | 15.09–17.33 | 12.49–14.76 | 13.0–14.9 | 76.3–76.9 | 14.38–16.21 | 49.0 | yes |
| Classical, same weight | U | 3 | 18.08–34.45 | 13.52–28.30 | 6.5–12.4 | 74.4–74.9 | 16.19–32.22 | 48.7 | yes |

Every P and U node reached the identical 225-block tip of all three chains.
**A fresh unpatched node followed 100 consecutive cap-full ML-DSA-65 and
ML-DSA-44 blocks plus the activation history.** On this chain shape, the
planning study's stop condition that an old node cannot follow valid blocks
did not occur. Blocks per second includes startup and is dominated by it for
the PQ chains. With startup excluded, P synced the 100 cap-full ML-DSA-65
blocks in about 2 s, and the classical chain of equal weight in 12–15 s.

### Check counts and mutation proof

Final runs: `cap-probe` 45/45, `chain-pq` ML-DSA-65 683/683, `chain-pq`
ML-DSA-44 683/683, `chain-classical` 382/382, `verify-bench` 104/104 and
`library-bench` 58/58, every one with exit 0, loopback only and
`final_pgrep=0`.

The correctness invariants were mutated in a separate copy of the final P
build tree only; the mutations were never committed. Each run used
`cap-probe` and a three-block `chain-pq`:

| Mutation | `cap-probe` | 3-block `chain-pq` |
|---|---|---|
| none (green control, same copy) | 45/45 | 77/77 |
| M1: `CheckPqCapBlock` weight test and assembler `TestPackagePq` weight return disabled | **red**: assembler took 71 spends, independent audit `measured=401292 limit=400000` | **red**: same audit failure in block 1 |
| restored and rebuilt | 45/45 | 77/77 |
| M2: only the `CheckPqCapBlock` weight test disabled | **red**: over-cap block connected, `tip_moved=True reasons=[]` | 77/77 (the assembler still bounds the generator) |
| restored and rebuilt | 45/45 | 77/77 |

The independent weight audit therefore catches an assembler that exceeds the
cap, and the direct probe catches a consensus rule that no longer rejects an
over-cap block. Each detects a fault that the other cannot.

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

## pq-8 mixed-node cost measurements (2026-12-14)

The pq-7 measurements above are retained unchanged. This section adds the
mixed-node cost matrix for the same consensus code. Every row uses synthetic
keys and values on isolated regtest. No timing assertion is used; the added
assertions cover serialization, cap compliance, receiver policy, common tips,
classical confirmation and process cleanup.

### Binary receipts and scope

| Role | Identity | SHA-256 |
|---|---|---|
| P | source `2dd8a5a0b1f2058419bffe4935d3cf12993e900f` | `916af36fb8bc4bc68647547e3af71cfe8e78d31cec2d31fd08a3feb35277855b` |
| U | release plus the regtest PoW cutoff only; source `72f66387b9282aa4ef6c2e86eeeadcd1b2776445`; byte-level provenance established by WP1 | `36e10dfe3f60cb66d1d79b1131b0faf6fdcbdb1bc82ece61c80e01e814603038` |
| R | released v0.20.1 `scootercoind.exe`, source `82ff8754c25d549ad866a3bcbe9116f93919ea76`, under user-space Wine | `7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc` |
| R release zip | `scootercoin-0.20.1-win64.zip` | `266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9` |
| R CLI | released `scootercoin-cli.exe` | `e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344` |

R is used only on the common PoW chain through height 110, where the PQ
deployment is DEFINED. Its stock regtest parameters reject PoS, so no active-PQ
or full-cap-chain result is attributed to R. U carries every post-cutoff
old-node row. Wine adds user-space overhead; the matching native U sync is
included for comparison and is not presented as a Wine-equivalent timing.
At integration, `git diff 2dd8a5a origin/pq-wallet-dev -- src/` contained no
change under `src/consensus/`, `src/script/`, or to `src/chainparams.cpp` or
`src/validation.cpp`; later wallet/GUI changes were not exercised by these
raw-transaction fixtures and did not require replacing the P receipt.

### Reproduce the pq-8 phases

Use the verified WP1 binaries, harness and private Wine prefix, an LF-exported
source tree, and a fresh workdir for every invocation. The wrapper used for the
recorded runs raises loopback and enters `unshare -Urnpf --mount-proc`; its
post-Python shell checks that neither `scootercoind` nor Wine remains.

```bash
m="timeout 540 unshare -Urnpf --mount-proc python3 -B -u $PQ_SOURCE/test/pq/pq_block_measure.py \
  --p-daemon $PQ_P_DAEMON --u-daemon $PQ_U_DAEMON --r-daemon $PQ_OLD_DAEMON \
  --oqs-harness $PQ_OQS_HARNESS --verify-bench $PQ_VERIFY_BENCH --allow-loaded"
$m --phase size-matrix --workdir $PQ_WORK/size
$m --phase verify-bench --bench-iterations 10001 --bench-runs 3 --workdir $PQ_WORK/verify
$m --phase relay --profile mldsa65 --relay-runs 3 --workdir $PQ_WORK/relay65
$m --phase relay --profile mldsa44 --relay-runs 3 --workdir $PQ_WORK/relay44
$m --phase release --sync-runs 3 --workdir $PQ_WORK/release
$m --phase chain-pq --profile mldsa65 --blocks 100 --sync-runs 3 --workdir $PQ_WORK/chain65
$m --phase chain-pq --profile mldsa44 --blocks 100 --sync-runs 3 --workdir $PQ_WORK/chain44
$m --phase chain-classical --blocks 100 --sync-runs 3 --workdir $PQ_WORK/classical
$m --phase sensitivity-sweep --workdir $PQ_WORK/sensitivity
```

Run `mempool` and `fees` once per fresh workdir, three times for each profile,
interleaved with the other series. The size phase itself runs both profiles.
`SUMMARY-JSON` is the compact machine-readable result and
`block-measurements.json` contains every per-message counter, load sample and
receipt. Every phase also checks loopback-only interfaces and peers and RPC
shutdown. `--allow-loaded` records rather than hides concurrent load.

### Measurement definitions

- The size matrix uses **one to eight inputs and exactly two P2WPKH outputs**
  for native PQ, P2SH-wrapped PQ, P2WPKH and P2PKH. RPC decoding and an
  independent raw-byte parser must agree. Wrapped form adds 140 WU per input
  to the corresponding native transaction. These are representative
  serialized transactions (`n=1` per cell), not timing samples.
- VerifyScript uses the production block flags, CPU 0, 10,001 iterations per
  run and three runs per case. Block timing uses cold `ConnectBlock` and
  `Verify N txins` records from fresh nodes, not a warm source-node cache.
- Relay rows subtract a post-sync baseline. Both `getnettotals` and summed
  `getpeerinfo` `bytessent_per_msg`/`bytesrecv_per_msg` deltas are retained.
  Transaction relay and block relay have separate baselines. U must reject all
  offered PQ spends with its legacy witness-version policy yet accept the
  full-cap block; the second P must accept both.
- Sync wall time starts at process launch and ends at the exact source tip.
  Peak RSS is `VmHWM`; for R it is the maximum matching Wine-hosted daemon
  `VmHWM`. Blocks/s includes startup. The R/U release chain has 110 PoW blocks;
  each PQ and classical chain has 225 blocks, including 100 measured blocks.
- The mempool phase retains `-maxmempool=300` (the node reports **300,000,000
  bytes**) and the production 8,000,000-byte PQ lane. It offers at least
  12,000,000 bytes of PQ allocation plus at least 4,000,000 bytes of classical
  ballast. The dedicated lane, not global fullness, is the binding limit. No
  extrapolation to a globally full 300 MB pool is claimed.
- Default fees are `ceil(rate_sco_per_kvb * 100000000 * vsize / 1000)` sats.
  The rolling-spam fee per additional PQ input uses the measured per-profile
  marginal input vsize, rounded up with the same formula.
- `uptime`, WSL load average and the namespace's daemon count are logged before
  every series. WP2/WP3 and host work ran concurrently. Absolute timings are
  therefore **loaded measurements**; only comparisons from the same period are
  used, and no unloaded absolute-time claim is made.

### Transaction size, weight and vsize: two outputs, pq-8

All cells below have two P2WPKH outputs and `n=1` serialized transaction per
cell. Bytes are total serialized bytes, WU is weight and vB is
`ceil(WU/4)`. ECDSA DER length accounts for the small classical differences
between profiles; the PQ values are deterministic.

| Profile | Spend form | Inputs | Bytes | WU | vB |
|---|---|---:|---:|---:|---:|
| ML-DSA-44 | native | 1 | 3,856 | 4,195 | 1,049 |
| ML-DSA-44 | native | 2 | 7,638 | 8,100 | 2,025 |
| ML-DSA-44 | native | 4 | 15,202 | 15,910 | 3,978 |
| ML-DSA-44 | native | 8 | 30,330 | 31,530 | 7,883 |
| ML-DSA-44 | P2SH-wrapped | 1 | 3,891 | 4,335 | 1,084 |
| ML-DSA-44 | P2SH-wrapped | 2 | 7,708 | 8,380 | 2,095 |
| ML-DSA-44 | P2SH-wrapped | 4 | 15,342 | 16,470 | 4,118 |
| ML-DSA-44 | P2SH-wrapped | 8 | 30,610 | 32,650 | 8,163 |
| ML-DSA-44 | P2WPKH | 1 | 222 | 561 | 141 |
| ML-DSA-44 | P2WPKH | 2 | 370 | 832 | 208 |
| ML-DSA-44 | P2WPKH | 4 | 668 | 1,376 | 344 |
| ML-DSA-44 | P2WPKH | 8 | 1,261 | 2,461 | 616 |
| ML-DSA-44 | P2PKH | 1 | 220 | 880 | 220 |
| ML-DSA-44 | P2PKH | 2 | 367 | 1,468 | 367 |
| ML-DSA-44 | P2PKH | 4 | 663 | 2,652 | 663 |
| ML-DSA-44 | P2PKH | 8 | 1,251 | 5,004 | 1,251 |
| ML-DSA-65 | native | 1 | 5,385 | 5,724 | 1,431 |
| ML-DSA-65 | native | 2 | 10,696 | 11,158 | 2,790 |
| ML-DSA-65 | native | 4 | 21,318 | 22,026 | 5,507 |
| ML-DSA-65 | native | 8 | 42,562 | 43,762 | 10,941 |
| ML-DSA-65 | P2SH-wrapped | 1 | 5,420 | 5,864 | 1,466 |
| ML-DSA-65 | P2SH-wrapped | 2 | 10,766 | 11,438 | 2,860 |
| ML-DSA-65 | P2SH-wrapped | 4 | 21,458 | 22,586 | 5,647 |
| ML-DSA-65 | P2SH-wrapped | 8 | 42,842 | 44,882 | 11,221 |
| ML-DSA-65 | P2WPKH | 1 | 222 | 561 | 141 |
| ML-DSA-65 | P2WPKH | 2 | 371 | 833 | 209 |
| ML-DSA-65 | P2WPKH | 4 | 666 | 1,374 | 344 |
| ML-DSA-65 | P2WPKH | 8 | 1,262 | 2,462 | 616 |
| ML-DSA-65 | P2PKH | 1 | 219 | 876 | 219 |
| ML-DSA-65 | P2PKH | 2 | 367 | 1,468 | 367 |
| ML-DSA-65 | P2PKH | 4 | 662 | 2,648 | 662 |
| ML-DSA-65 | P2PKH | 8 | 1,250 | 5,000 | 1,250 |

For this exact two-output shape the fitted native formulas are
`W44(k)=4195+(k-1)*3905` and `W65(k)=5724+(k-1)*5434`; wrapped adds
`140*k` WU. Every 1/2/4/8-input point matched both the formula and RPC.

### VerifyScript per input under load

AMD Ryzen Threadripper 1920X, portable liboqs path, `taskset -c 0`, `n=10,001`
per run and three runs per case. WSL one-minute load was 7.50–7.86 during these
runs. Entries are median / p95 / p99 in nanoseconds, with the range across the
three runs. No timing threshold is asserted.

| Case | n | Median ns | p95 ns | p99 ns |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 10,001 × 3 | 129,870–180,187 | 249,444–289,561 | 387,085–497,528 |
| ML-DSA-65 | 10,001 × 3 | 188,734–236,622 | 327,055–431,379 | 416,906–800,494 |
| P2WPKH | 10,001 × 3 | 105,295–117,146 | 185,335–203,499 | 268,968–310,446 |

### Full-cap block size and weight

The size columns come from three additional cap-full blocks per chain shape.
The last column independently confirms the weight over the 100-block timing
chain. The classical size run has 909 inputs and the timing run 911 because its
DER-sized sample reserves two weight units per transaction; both remain within
the same approximately 400,000-WU budget.

| Chain | PQ/classical inputs per tx set | Serialized bytes, median / p95 (n=3) | Block WU, median / p95 (n=3) | 100-block WU, median / p95 |
|---|---:|---:|---:|---:|
| ML-DSA-65 at PQ cap | 70 | 376,211 / 376,211 | 397,616 / 397,616 | 397,620 / 397,624 |
| ML-DSA-44 at PQ cap | 97 | 372,807 / 372,808 | 401,907 / 401,911 | 401,911 / 401,915 |
| Classical, equal budget | 909 size / 911 timing | 174,583 / 174,590 | 399,662 / 399,664 | 400,544 / 400,567 |

Thus 70 ML-DSA-65 or 97 ML-DSA-44 one-input spends fit at the cap. The
classical witness-heavy block has fewer serialized bytes at similar weight;
this is the existing witness discount, not a new PQ discount.

### Cold ConnectBlock and VerifyScript per block

Each fresh node contributes `n=100` cold blocks; three fresh nodes per role and
chain. The table gives the range of per-run medians and the range of per-run
p95/p99 values, in milliseconds. The final two columns are microseconds per
measured transaction input, again as ranges across the three runs. High tails
are retained rather than discarded; one ML-DSA-65 P run reached a 677.43 ms
ConnectBlock p99 under concurrent load.

| Chain | Node | ConnectBlock median ms | p95 ms | p99 ms | Verify µs/input median | p95 |
|---|---|---:|---:|---:|---:|---:|
| ML-DSA-65 | P | 29.255–57.595 | 54.73–135.76 | 62.31–677.43 | 389.7–795.1 | 738.3–1,673.0 |
| ML-DSA-65 | U | 1.580–2.060 | 1.25–10.69 | 4.21–13.66 | 8.7–11.7 | 17.9–57.0 |
| ML-DSA-44 | P | 19.725–27.755 | 27.93–39.88 | 32.17–50.70 | 187.9–257.1 | 268.7–394.3 |
| ML-DSA-44 | U | 1.725–1.945 | 1.44–5.29 | 1.87–6.67 | 7.9–9.3 | 14.8–16.1 |
| Classical | P | 137.505–152.130 | 192.71–398.30 | 222.51–523.58 | 144.3–160.0 | 201.4–422.4 |
| Classical | U | 110.800–159.905 | 129.31–407.48 | 143.15–450.00 | 118.0–171.0 | 138.9–430.9 |

U does not execute ML-DSA and therefore its low PQ-block times are old-node
validation cost, not PQ verification performance. In this loaded period the
per-run median full-block P cost was roughly 3–5 times lower for ML-DSA-65 and
5–8 times lower for ML-DSA-44 than for the equal-weight classical chain. These
are same-period relative observations, not unloaded benchmarks.

### Fresh synchronization

Wall seconds and blocks/s have `n=3` fresh nodes per row and are reported as
median / p95. RSS is peak bytes, also median / p95. Every node reached the exact
same tip. PQ/classical rows contain 225 blocks (100 measured); R/U release rows
contain only the 110-block PoW chain.

| Chain | Node | Wall s, median / p95 | Blocks/s, median / p95 | Peak RSS bytes, median / p95 |
|---|---|---:|---:|---:|
| ML-DSA-65 | P | 12.079 / 15.654 | 18.63 / 20.20 | 75,030,528 / 75,153,408 |
| ML-DSA-65 | U | 6.828 / 7.106 | 32.95 / 34.69 | 72,892,416 / 73,003,008 |
| ML-DSA-44 | P | 7.728 / 7.943 | 29.12 / 31.36 | 75,259,904 / 75,276,288 |
| ML-DSA-44 | U | 5.472 / 6.233 | 41.12 / 44.09 | 73,322,496 / 73,412,608 |
| Classical | P | 20.968 / 22.476 | 10.73 / 10.80 | 80,592,896 / 81,010,688 |
| Classical | U | 20.074 / 28.319 | 11.21 / 14.93 | 78,708,736 / 79,425,536 |
| Release PoW <=110 | R (Wine) | 18.268 / 18.861 | 6.02 / 6.37 | 125,067,264 / 125,161,472 |
| Release PoW <=110 | U (native) | 3.958 / 4.523 | 27.79 / 33.98 | 60,534,784 / 60,637,184 |

R's median wall time is about 4.6 times native U on this short chain. This
includes Wine startup/emulation and must not be extrapolated to an active PQ
chain, which R cannot follow under stock regtest rules.

### Relay bandwidth

All entries are source `getnettotals.totalbytessent` deltas in bytes, median /
p95 over `n=3`. Receiver total bytes received matched the source for the final
series. The full per-message deltas are in `block-measurements.json`; typical
median components are listed below. N is the number of offered transactions
(one more than fits in the following block).

| Profile/link | N | Receiver mempool accepts | Tx wire bytes, median / p95 | Full-cap block wire bytes, median / p95 |
|---|---:|---:|---:|---:|
| ML-DSA-65 P→P | 71 | 71 | 385,392 / 385,492 | 378,139 / 378,139 |
| ML-DSA-65 P→U | 71 | **0** | 385,392 / 385,442 | 378,080 / 378,137 |
| ML-DSA-44 P→P | 98 | 98 | 382,179 / 382,204 | 374,898 / 374,899 |
| ML-DSA-44 P→U | 98 | **0** | 382,154 / 382,204 | 374,896 / 374,898 |
| Classical P→R at height 110 | 8 | 8 | 2,285 / 2,286 | not applicable |

For ML-DSA-65 P→P, median tx components were 382,761 bytes of `tx` plus 2,631
bytes of `inv`; block components were about 376,235 bytes of `block`, 805 bytes
of `cmpctblock` and 61 bytes of `inv`. For ML-DSA-44 they were 378,476 bytes of
`tx` plus 3,703 bytes of `inv`, and about 372,831 bytes of `block`, 967 bytes of
`cmpctblock` and 61 bytes of `inv`. R's eight classical transactions had 1,972
bytes of `tx` and 313 bytes of `inv` at the median.

U receives the offered bytes but rejects every PQ transaction with
`non-mandatory-script-verify-flag (Witness version reserved for soft-fork
upgrades)`. It then accepts the same full-cap block. Consequently old-policy
refusal does **not** save transaction-relay bandwidth in this two-node fixture.
R's row is deliberately classical and pre-ACTIVE only.

### Mempool with `-maxmempool=300`

Three independent runs per profile produced identical transaction counts and
rolling fees. Usage/RSS are median / p95 in bytes over those three runs. The
outer pool was not filled: total usage was about 12.9–13.1 MB against its
300,000,000-byte configured maximum. The dedicated 8,000,000-byte PQ lane was
the binding constraint, so no global-300-MB-full extrapolation is made.

| Profile | Offered PQ tx | Retained / evicted PQ tx | PQ usage bytes | Total usage bytes, median / p95 | Peak RSS bytes, median / p95 |
|---|---:|---:|---:|---:|---:|
| ML-DSA-65 | 2,044 | 1,362 / 682 | 7,997,664 | 12,864,816 / 12,864,816 | 110,628,864 / 110,649,344 |
| ML-DSA-44 | 2,758 | 1,838 / 920 | 7,998,976 | 13,117,456 / 13,117,456 | 114,737,152 / 114,909,184 |

Each run also held 43 large classical ballast transactions. Zero classical
transactions were evicted, classical `mempoolminfee` remained 0.00001 SCOOT/kvB,
and all four ordinary classical probes confirmed in the next block in every
run (`n=12` probes per profile). The PQ rolling minimum and its consequence
were:

| Profile | Rolling PQ minfee SCOOT/kvB | Marginal input vB | Minimum fee per additional PQ input, sats |
|---|---:|---:|---:|
| ML-DSA-65 | 0.00077503 | 1,359 | 105,327 |
| ML-DSA-44 | 0.00128934 | 977 | 125,969 |

These rolling values are outcomes of this synthetic increasing-fee spam
fixture, not production fee forecasts.

### Typical default fee consequence

Default PQ and classical minimum relay rates were both 0.00001 SCOOT/kvB (one
sat/vB for these integer-vsize transactions). Fees and vsize below are median /
p95 over `n=3`; every fixture has one input and two outputs.

| Profile/form | vsize vB, median / p95 | Minimum fee sats, median / p95 |
|---|---:|---:|
| ML-DSA-65 native PQ | 1,431 / 1,431 | **1,431 / 1,431** |
| ML-DSA-44 native PQ | 1,049 / 1,049 | **1,049 / 1,049** |
| P2WPKH | 141 / 141 | **141 / 141** |
| P2PKH, ML-DSA-65 run set | 219 / 220 | **219 / 220** |
| P2PKH, ML-DSA-44 run set | 220 / 220 | **220 / 220** |

At the default floor the typical ML-DSA-65 spend therefore costs about 10.1
times the P2WPKH spend and ML-DSA-44 about 7.4 times. The actual synthetic
fixture paid 20,000 sats so it was comfortably above the measured floor; the
table reports the calculated default minimum, not that fixture fee.

### Check counts, sensitivity sweep and mutations

| Phase | Checks | Exit |
|---|---:|---:|
| size-matrix, both profiles | 397/397 | 0 |
| verify-bench, both profiles and classical | 89/89 | 0 |
| relay, each profile, P and U, three runs | 145/145 | 0 |
| release, three R + three U syncs and three R relay runs | 97/97 | 0 |
| chain-pq 100 blocks, each profile, three P + three U syncs | 692/692 | 0 |
| chain-classical 100 blocks, three P + three U syncs | 391/391 | 0 |
| sensitivity-sweep, direct cap/assembler probe for both profiles | 87/87 | **0** |
| short block-size chains, ML-DSA-65 / ML-DSA-44 / classical | 82/82, 82/82, 72/72 | 0 |
| mempool, each of six runs | 59/59 | 0 |
| fees, each of six runs | 55/55 | 0 |

The pq-7 source-level cap mutations above remain the evidence for the cap rule
itself. The following pq-8 mutations were applied only to the private exported
Python measurement copy, never committed. A green control preceded them in the
same setup, and each was restored and rerun green immediately afterwards.

| Correctness invariant | Mutation | Red outcome | Restored green |
|---|---|---|---|
| RPC/independent size, weight and vsize agree | independent `3*base+total` changed to `2*base+total` | exit 1, 40/41; first native tx RPC 4,195 WU versus independent 4,082 WU | 397/397, exit 0 |
| Relay nodes share the full-cap block tip | receiver invalidated the relayed tip before comparison | exit 1, 46/47; `P and P have the same tip` failed | 93/93, exit 0 |
| Fresh sync reaches the same tip hash and height | fresh receiver invalidated the source tip before comparison | exit 1, 66/67 | 82/82, exit 0 |
| Classical traffic is selected and confirms within one block | classical probe submission omitted | exit 1, 50/51; assembler-selection check failed | 59/59, exit 0 |

Every red mutation also ended with namespace-shell `scootercoind=0` and
`Wine=0`. All successful final phases reported loopback-only interfaces,
loopback-only peers, RPC shutdown, no owned daemon left, and outer-shell
`namespace_shell_final_pgrep=0 namespace_shell_final_wine=0`.

## pq-8 globally full outer mempool (2026-12-14)

The preceding sections remain unchanged. This subsection measures the case that
WP4 deliberately did not reach: the default **300,000,000-byte** outer mempool
(the node's decimal MB setting, not 300 times 2^20 bytes), with the production
8,000,000-byte PQ lane also pressured above its limit. Both final rows are
measured, with one final run per profile and no extrapolation. Only P is a node
role in these ACTIVE-state rows; neither U nor R is attributed a measurement.

### Fixture and reproduction

The phase first reproduces WP4's 4 MB classical ballast and at least 12 MB of
offered PQ allocation. It then submits independent standard classical
transactions with one P2PK input and 900 P2PK outputs. Their synthetic fees
start at 50,000 sats and increase by 10 sats per submission, with an adjustment
when the rolling minimum requires more. After the first classical outer-limit
eviction, 24 further submissions measure sustained overflow. Four small classical
probes pay at least the new rolling minimum and are required to confirm in one
block. The 20,000-sat probe fee also orders them ahead of the large ballast;
their calculated rolling-minimum fees are reported separately below.

Two `getblocktemplate` calls measure the full pool before and after probe
submission. Mocktime advances six seconds between them because the node caches a
template for five seconds according to its own clock. These are full-**mempool**
assembly measurements, not assertions that the assembled block reaches the block
weight cap. No timing threshold is asserted.

```bash
$m --phase mempool-full --profile mldsa65 --mempool-full-seconds 240 \
    --workdir $PQ_WORK/mempool-full65
$m --phase mempool-full --profile mldsa44 --mempool-full-seconds 240 \
    --workdir $PQ_WORK/mempool-full44
```

The default fill budget is 1,500 seconds per invocation. If the budget expires,
the JSON explicitly has `reached_outer_limit=false` and a `PARTIAL` scope note;
partial usage is never presented as a full-pool result. The receipt for both
final rows is P source `2dd8a5a0b1f2058419bffe4935d3cf12993e900f`, daemon
SHA-256 `916af36fb8bc4bc68647547e3af71cfe8e78d31cec2d31fd08a3feb35277855b`.

### Filled-pool accounting and eviction order

| Profile | Offered PQ tx | PQ usage before outer fill, bytes | PQ lane evictions before outer | PQ evicted by outer pressure | Classical offered / retained / evicted | Maximum outer usage, bytes | Serialized `bytes` before block | Usage before block, bytes | Fill time, s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-65 | 2,044 | 7,997,664 | 682 | 1,362 | 3,195 / 3,170 / 25 | **299,999,904** | 125,929,815 | 299,918,944 | 181.198 |
| ML-DSA-44 | 2,758 | 7,998,976 | 920 | 1,838 | 3,195 / 3,170 / 25 | **299,999,984** | 125,929,810 | 299,918,944 | 158.203 |

The dedicated-lane stage matches WP4: its usage stays below 8,000,000 bytes and
its evictions do not raise the classical minimum. The shared-limit stage shows
the implemented global trim order directly. The first global-pressure PQ
eviction occurred after 3,077 classical submissions for ML-DSA-65 and 3,075 for
ML-DSA-44. Every PQ entry retained from the lane stage was evicted before the
first classical eviction, which occurred at classical submission 3,171 in both
runs. Thus the full outer pool ends with **zero PQ entries**; these measurements
do not claim that an 8 MB PQ lane remains populated while classical traffic
holds the outer pool at its limit.

The 25 classical evictions were early, lowest-fee ballast entries. Their fee
ranges were 50,020–50,500 sats for ML-DSA-65 and 50,010–50,500 sats for
ML-DSA-44. Exact submission indexes, txids and per-eviction snapshots are in the
JSON evidence. The maximum observed outer and PQ-lane usages stayed within their
respective configured limits throughout every observed post-RPC snapshot.

### Classical rolling fee, confirmation, RSS and assembly time

| Profile | Classical minfee before / after, SCOOT/kvB | Probe vsize, vB | Calculated minimum per probe, sats | Paid per probe, sats | Confirmed in one block | RSS at full-pool template, bytes | Process peak RSS, bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-65 | 0.00001 / **0.00002271** | 185–186 | 421–423 | 20,000 | **4/4** | 331,804,672 | 857,059,328 |
| ML-DSA-44 | 0.00001 / **0.00002271** | 185–186 | 421–423 | 20,000 | **4/4** | 329,777,152 | 860,225,536 |

| Profile | Full-pool template, ms | Transactions in that template | Template with probes, ms | Transactions with probes | Probe block weight, WU |
|---|---:|---:|---:|---:|---:|
| ML-DSA-65 | 35.134 | 23 | 34.036 | 27 | 3,500,564 |
| ML-DSA-44 | 41.296 | 23 | 46.093 | 27 | 3,500,552 |

Peak RSS is the process `VmHWM` after the probe block connects; the lower RSS
column is the full-pool template-stage sample. Both are reported rather than
substituting one for the other. Absolute times are loaded measurements. The
one-minute load average was 4.18 at launch and 3.85 at completion for ML-DSA-65,
and 3.57 at launch and 3.04 at completion for ML-DSA-44; `uptime` and daemon
counts are retained in the JSON. No unloaded performance claim or production fee
forecast is made.

### Checks, mutations and isolation

| Run | Checks | Exit |
|---|---:|---:|
| `mempool-full`, ML-DSA-65 final | 68/68 | 0 |
| `mempool-full`, ML-DSA-44 final | 68/68 | 0 |
| `sensitivity-sweep`, both profiles, P-only receipts | 86/86 | 0 |
| Existing `mempool` regression, ML-DSA-65, P-only receipts | 58/58 | 0 |

The following mutations touched only the private exported Python copy, never the
committed source or the P binary. A full green control (67/67) preceded the
sequence, and each mutation was restored and followed by a full 67/67 green run.
The final 68-check rows differ only by the subsequently added explicit final
`getpeerinfo` isolation check; the measured fixture and correctness assertions
are unchanged.

| Correctness invariant | Private mutation | Red outcome | Restored green |
|---|---|---|---|
| Outer usage never exceeds 300,000,000 bytes | Configure 301 MB and permit that non-default value past the startup-configuration guard | **45/46, exit 1**: maximum observed usage **300,999,904** bytes, bound check failed | 67/67, exit 0 |
| PQ usage never exceeds 8,000,000 bytes | Configure a 9,000,000-byte PQ lane | **40/41, exit 1**: observed PQ usage **8,995,904** bytes, lane check failed | 67/67, exit 0 |
| Classical minfee probes enter the pool and confirm within one block | Omit the four probe submissions | **56/57, exit 1**: post-fill probe-presence check failed | 67/67, exit 0 |

Every final and mutation run had `lo` as its only interface, loopback UP, only
127.0.0.1 measurement peers, RPC shutdown, zero owned daemons and zero Wine
processes. Each red mutation also ended with zero daemons and zero Wine
processes. No external peer, real key, existing wallet or non-regtest chain was
used.
