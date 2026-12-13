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
