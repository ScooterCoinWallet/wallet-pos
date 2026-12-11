# PQ block-cap variants: measured comparison

## Decision summary

**The measurements support replacing the original count-plus-window proposal
with the 400,000 WU weight cap (variant W).** With the default window X=48 over
Y=24 blocks, every count setting N=2, 3 or 4 sustains only **two PQ transactions
per block**. N=3 and N=4 merely create larger bursts followed by empty PQ
blocks. W migrates about 35–50 times as many one-input outputs per target day,
keeps migrated outputs per block nearly independent of consolidation, and needs
no historical window. Its cost is more signature work and more chain data per
day, but the measured cold full-cap block validation remains far below the
150-second target interval.

This is an isolated-regtest prototype measurement with synthetic keys and
values. It is not a mainnet activation recommendation by itself.

## Method and traceability

- Final P implementation measured: commit `288003fda37e3cc9e260c2be66f2be878c543241`.
  Capacity rows are retained from J3: the later assembler diff only changes the
  unreadable-count-history case from skipping PQ packages to returning no
  template; it does not change package selection or any capacity formula.
- `pq_cap_measure.py` fills a real mempool, takes the transaction selection from
  `getblocktemplate`, and builds a fully validated synthetic PoS block from that
  exact selection. It then independently checks every block against the active
  weight/count/window rule and against the capacity formula.
- Capacity rows come from `CAPACITY` JSON records in `final-capacity.log`.
- Reorg rows come from `REORG` records in the four `candidate-reorg-*.log` chunks.
  Wall time is the median and inclusive range of three invalidate/reconsider
  cycles. `blk/rev` counts are actual `openat` calls recorded with `strace`.
- Sync and restart rows come from `SYNC` and `RESTART` records in
  `candidate-sync-weight.log` and `candidate-sync-count.log`. A fresh node syncs 300
  consecutive immediate-full-cap PQ blocks over loopback. Three fresh datadirs
  and three traced restarts are used per variant.
- Cold block-validation rows are `- Connect block` and `- Verify ... txins`
  bench lines from fresh sync nodes with no mempool. ML-DSA-44 supplementary
  syncs use the same runner with `--sync-profile mldsa44`. Mempool/reconnect
  timings are not used as cold verification numbers because the
  transaction-wide `scriptExecutionCache` can reuse earlier successful checks.
- Worst-case rows come from `WORSTCASE-FIXTURE`, `WORSTCASE` and
  `WORSTCASE-SUMMARY` records in `candidate-worstcase.log`. Each shape is
  synced by three fresh processes/datadirs. The source block is already
  confirmed and its mempool is empty before each fresh node connects, so the
  target transactions cannot enter the fresh mempool or warm its process-local
  script cache. `-persistmempool=0` is also set. RPC and independent raw-byte
  serialization must agree on transaction and block weight; k+1 must be
  rejected as `tx-size` while k remains standard.
- Target-day and migration values are calculations from the measured capacity:
  576 target blocks/day, `day_capacity = sustained_inputs_per_block * 576`, and
  `days = ceil(outputs / sustained_inputs_per_block) * 150 / 86400`.
- Before a timed attempt, the refreshed runner waits in a bounded loop for the
  one-minute load average to reach at most 1.5. It reads load before and after;
  a run above 2 is repeated up to three times. Rows still above 2 are
  explicitly marked **UNDER LOAD** and are not clean microbenchmarks. All
  refreshed tables below passed the load check without an UNDER LOAD row.

This refresh replaces every J3 timing marked UNDER LOAD with a new measurement
on the final candidate. It also replaces the maximal-count-block formula
estimate with actual cold blocks. The capacity and migration tables are
unchanged for the reason given above.

Machine: AMD Ryzen Threadripper 1920X, x86_64, WSL2, eight logical CPUs exposed;
daemon script threads `-par=1`. Only this one CPU architecture was available.
Absolute timings are not portable performance guarantees.

## Capacity per block and target day

C columns below are sustained over a complete 24-block window. “2 average” is
not a new per-block rule: the actual bursts are shown in the next table.

| Profile | k inputs/tx | W tx/block | W outputs/day | C N=2 tx/block; outputs/day | C N=3 tx/block; outputs/day | C N=4 tx/block; outputs/day |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1 | 97 | 55,872 | 2; 1,152 | 2 average; 1,152 | 2 average; 1,152 |
| ML-DSA-44 | 2 | 49 | 56,448 | 2; 2,304 | 2 average; 2,304 | 2 average; 2,304 |
| ML-DSA-44 | 4 | 25 | 57,600 | 2; 4,608 | 2 average; 4,608 | 2 average; 4,608 |
| ML-DSA-44 | 8 | 12 | 55,296 | 2; 9,216 | 2 average; 9,216 | 2 average; 9,216 |
| ML-DSA-65 | 1 | 70 | 40,320 | 2; 1,152 | 2 average; 1,152 | 2 average; 1,152 |
| ML-DSA-65 | 2 | 36 | 41,472 | 2; 2,304 | 2 average; 2,304 | 2 average; 2,304 |
| ML-DSA-65 | 4 | 18 | 41,472 | 2; 4,608 | 2 average; 4,608 | 2 average; 4,608 |
| ML-DSA-65 | 8 | 9 | 41,472 | 2; 9,216 | 2 average; 9,216 | 2 average; 9,216 |

The measured W formula is exactly
`k * floor(400000 / W(k))` migrated outputs per block, using the previously
measured native one-P2PK-output weights:

```text
ML-DSA-44: W(k) = 4123 + (k - 1) * 3905 WU
ML-DSA-65: W(k) = 5652 + (k - 1) * 5434 WU
```

For C, sustained transaction capacity is
`min(N, X/Y) = min(N, 48/24) = 2`, so sustained migrated outputs per block are
`2*k`. The initial 24-block patterns were:

| N | Measured PQ transactions in each of 24 blocks | Total |
|---:|---|---:|
| 2 | 2 in every block | 48 |
| 3 | 3 in blocks 1–16, then 0 in blocks 17–24 | 48 |
| 4 | 4 in blocks 1–12, then 0 in blocks 13–24 | 48 |

Thus the window **does reduce N=3 and N=4 below their nominal per-block rate**.
It also makes wallet confirmation time bursty: increasing N from 2 to 4 does
not increase sustained default-window throughput at all.

## Migration times

These are sustained, whole-target-block calculations from the table above, not
observed wall-clock queue delays. They assume the entire cap is available, no
reorgs, no competing PQ users and no mempool delay. A finite N=3/N=4 backlog
can finish sooner than this sustained estimate by using an initial burst.

| Profile | k | Variant | Outputs/day | 100 outputs | 1,000 | 10,000 | 100,000 |
|---|---:|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1 | W | 55,872 | 0.083 h | 0.458 h | 4.333 h | 1.790 d |
| ML-DSA-44 | 1 | C N=2 | 1,152 | 2.083 h | 20.833 h | 8.681 d | 86.806 d |
| ML-DSA-44 | 1 | C N=3 | 1,152 | 2.083 h | 20.833 h | 8.681 d | 86.806 d |
| ML-DSA-44 | 1 | C N=4 | 1,152 | 2.083 h | 20.833 h | 8.681 d | 86.806 d |
| ML-DSA-44 | 2 | W | 56,448 | 0.083 h | 0.458 h | 4.292 h | 1.773 d |
| ML-DSA-44 | 2 | C N=2/3/4 | 2,304 | 1.042 h | 10.417 h | 4.340 d | 43.403 d |
| ML-DSA-44 | 4 | W | 57,600 | 0.042 h | 0.417 h | 4.167 h | 1.736 d |
| ML-DSA-44 | 4 | C N=2/3/4 | 4,608 | 0.542 h | 5.208 h | 2.170 d | 21.701 d |
| ML-DSA-44 | 8 | W | 55,296 | 0.083 h | 0.458 h | 4.375 h | 1.809 d |
| ML-DSA-44 | 8 | C N=2/3/4 | 9,216 | 0.292 h | 2.625 h | 1.085 d | 10.851 d |
| ML-DSA-65 | 1 | W | 40,320 | 0.083 h | 0.625 h | 5.958 h | 2.481 d |
| ML-DSA-65 | 1 | C N=2 | 1,152 | 2.083 h | 20.833 h | 8.681 d | 86.806 d |
| ML-DSA-65 | 1 | C N=3 | 1,152 | 2.083 h | 20.833 h | 8.681 d | 86.806 d |
| ML-DSA-65 | 1 | C N=4 | 1,152 | 2.083 h | 20.833 h | 8.681 d | 86.806 d |
| ML-DSA-65 | 2 | W | 41,472 | 0.083 h | 0.583 h | 5.792 h | 2.411 d |
| ML-DSA-65 | 2 | C N=2/3/4 | 2,304 | 1.042 h | 10.417 h | 4.340 d | 43.403 d |
| ML-DSA-65 | 4 | W | 41,472 | 0.083 h | 0.583 h | 5.792 h | 2.411 d |
| ML-DSA-65 | 4 | C N=2/3/4 | 4,608 | 0.542 h | 5.208 h | 2.170 d | 21.701 d |
| ML-DSA-65 | 8 | W | 41,472 | 0.083 h | 0.583 h | 5.792 h | 2.411 d |
| ML-DSA-65 | 8 | C N=2/3/4 | 9,216 | 0.292 h | 2.625 h | 1.085 d | 10.851 d |

## Reorg cost

D=25 is Y+1. Both variants read exactly 2D block files and D undo files per
cycle: block+undo for each disconnect and block for each reconnect. **The
window adds no disk reads during these reorgs**, because branch-local counts
remain resident on `CBlockIndex`. W's larger absolute time is dominated by its
much larger full-cap blocks, not by window work.

| Profile | Variant | D | Disconnect wall ms | Reconnect wall ms | blk/rev opens | Max load |
|---|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | W | 1 | 116.65 [112.35, 124.56] | 27.05 [25.58, 28.07] | 2/1 | 1.42 |
| ML-DSA-44 | W | 6 | 654.92 [606.82, 654.93] | 137.62 [135.88, 140.35] | 12/6 | 1.47 |
| ML-DSA-44 | W | 24 | 1774.22 [1515.62, 1850.86] | 663.28 [651.09, 756.50] | 48/24 | 1.47 |
| ML-DSA-44 | W | 25 | 1505.24 [1458.60, 1554.34] | 680.00 [662.45, 680.26] | 50/25 | 1.43 |
| ML-DSA-44 | C N=4 | 1 | 12.86 [11.50, 12.95] | 12.56 [9.07, 12.97] | 2/1 | 1.22 |
| ML-DSA-44 | C N=4 | 6 | 28.89 [27.19, 37.74] | 41.70 [39.92, 44.77] | 12/6 | 1.22 |
| ML-DSA-44 | C N=4 | 24 | 128.34 [119.05, 133.21] | 185.88 [161.56, 205.33] | 48/24 | 1.22 |
| ML-DSA-44 | C N=4 | 25 | 152.26 [103.40, 162.71] | 226.29 [166.59, 272.29] | 50/25 | 1.36 |
| ML-DSA-65 | W | 1 | 129.00 [115.42, 290.63] | 39.74 [34.99, 65.00] | 2/1 | 1.03 |
| ML-DSA-65 | W | 6 | 1669.82 [1499.29, 1794.64] | 470.43 [467.92, 472.80] | 12/6 | 1.11 |
| ML-DSA-65 | W | 24 | 2742.41 [2371.48, 3678.16] | 1073.02 [896.19, 1881.77] | 48/24 | 1.16 |
| ML-DSA-65 | W | 25 | 1595.89 [1376.44, 1982.18] | 782.27 [725.36, 1217.67] | 50/25 | 1.23 |
| ML-DSA-65 | C N=4 | 1 | 17.39 [14.01, 17.59] | 13.65 [13.12, 14.45] | 2/1 | 1.24 |
| ML-DSA-65 | C N=4 | 6 | 37.60 [36.18, 41.67] | 52.25 [50.36, 62.23] | 12/6 | 1.24 |
| ML-DSA-65 | C N=4 | 24 | 154.25 [129.78, 155.97] | 208.37 [197.96, 221.05] | 48/24 | 1.24 |
| ML-DSA-65 | C N=4 | 25 | 145.66 [140.37, 201.94] | 213.99 [209.59, 230.63] | 50/25 | 1.24 |

## Fresh sync, restart and window-state overhead

The two chains have different amounts of permitted PQ data, so sync time is a
capacity consequence, not an isolated window-only benchmark. W carried 70
ML-DSA-65 one-input spends in every one of 300 blocks. C N=4 followed the burst
pattern above. RSS and datadir size are whole-process observations.

| Variant | Sync wall s | Sync CPU s | RSS MiB | Datadir MiB | Restart s | First template ms | Restart blk/rev opens | Max load |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| W | 14.667 [10.786, 19.611] | 13.070 [9.460, 18.090] | 64.48 | 119.07 | 1.984 [1.405, 2.191] | 28.89 [5.70, 34.62] | 0/0 | 1.10 |
| C N=4 | 8.740 [4.501, 8.857] | 6.430 [2.960, 6.480] | 58.91 | 19.98 | 1.060 [1.057, 1.264] | 106.59 [95.29, 131.41] | 23/23 | 1.04 |

The direct restart difference is clear: C lazily reconstructs exactly Y-1=23
ancestors, opening 23 block and 23 undo files, and its first cap-aware template
takes about 78 ms longer than W. W needs no historical read. No sync or restart
operation read more than the Y-block window.

C's logical window state is one `int32_t nPqTxCount` per `CBlockIndex`: 4 bytes
per block, 1,684 bytes for the 421-block sync chain, plus assembler counters.
There is **no additional on-disk window record** and no block-index format
change. W uses no per-block historical state; it has a weight counter in the
assembler. The RSS rows above are not precise measurements of this tiny field.

## Cold full-cap block validation

These are first validations on fresh nodes, with no mempool-script-cache warm
up. Count rows are the measured N=4,k=1 burst blocks (156 such blocks in the
300-block chain). Median and inclusive observed range are milliseconds. The
ranges are reported unchanged; passing the load rule does not remove all
scheduler or VM outliers.

| Profile | Variant | PQ tx / total txins | Samples | ConnectBlock ms | Verify txins ms |
|---|---|---:|---:|---:|---:|
| ML-DSA-44 | W | 97 / 98 | 300 | 20.98 [13.28, 56.99] | 19.41 [12.19, 52.46] |
| ML-DSA-44 | C N=4,k=1 | 4 / 5 | 156 | 1.54 [0.95, 12.25] | 0.91 [0.60, 11.51] |
| ML-DSA-65 | W | 70 / 71 | 300 | 33.16 [16.81, 557.40] | 31.41 [15.64, 556.08] |
| ML-DSA-65 | C N=4,k=1 | 4 / 5 | 156 | 1.53 [1.24, 2.68] | 1.00 [0.87, 2.04] |

**C's k=1 row is not its worst case.** The following maximal-standard shapes
replace J3's formula estimate with cold full-block measurements. W uses one
largest-standard transaction because a second one cannot fit in its 400,000-WU
PQ budget; even one additional k=1 transaction cannot fit. C N=4 admits four
such transactions. Each timing is the median and inclusive range of three cold
fresh-node validations, not a per-input extrapolation.

| Profile | Variant | PQ shape | PQ WU / block WU | PQ tx / PQ inputs | ConnectBlock ms | Verify txins ms | Max load |
|---|---|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | W | 1 × k=102 | 398,528 / 400,504 | 1 / 102 | 14.85 [13.46, 15.32] | 14.07 [12.78, 14.56] | 0.80 |
| ML-DSA-44 | C N=4 | 4 × k=102 | 1,594,112 / 1,596,092 | 4 / 408 | 51.64 [50.17, 60.18] | 50.72 [49.30, 58.90] | 0.89 |
| ML-DSA-65 | W | 1 × k=73 | 396,900 / 398,876 | 1 / 73 | 17.39 [15.05, 21.52] | 16.63 [14.38, 20.73] | 0.99 |
| ML-DSA-65 | C N=4 | 4 × k=73 | 1,587,600 / 1,589,576 | 4 / 292 | 76.49 [63.73, 94.06] | 75.39 [62.66, 92.68] | 1.14 |

For each profile, k+1 (103 or 74 inputs) was independently measured above
400,000 WU and rejected by `testmempoolaccept` as `tx-size`; k was accepted.
The C blocks contain about 1.59 million PQ WU, approximately four times W's PQ
budget, and their cold ConnectBlock medians are 3.48× (ML-DSA-44) and 4.40×
(ML-DSA-65) the corresponding W maxima. W's capacity shapes stay near 97–101
ML-DSA-44 or 72–73 ML-DSA-65 PQ inputs per 400,000-WU block across k=1/2/4/8.

## Implementation complexity

The complete J1 production diff, including shared classification, option
parsing, RPC reporting, output bans and assembler support, adds 319 lines and
removes one line. The variant-specific core is much smaller:

| Area | W | C |
|---|---|---|
| Consensus enforcement | Weight comparison: 5 lines in `CheckPqCapBlock` | Count/window branch plus reconstruction: about 63 lines in `CheckPqCapBlock`, `GetPqWindowCount` and `RecomputePqTxCount` |
| Historical state | None | 4-byte logical count per `CBlockIndex`, branch-bound; no disk format |
| Missing-state behavior | Not applicable | Fail closed; reconstruct at most Y-1 ancestors from block+undo |
| Assembler | Package PQ weight and one running total | Package count, per-block count and window history |
| Wallet predictability | Fixed resource budget each block | Burst/stop pattern under default X/Y |

## What the planning-study points look like after measurement

- **B2 (weight versus count): confirmed.** W keeps migrated outputs/day nearly
  constant across consolidation; C scales directly with k and does not bound
  transaction resource use.
- **B4 (emergency migration): confirmed quantitatively.** Default-window C
  needs 86.806 target days for 100,000 one-input outputs versus 1.790/2.481
  days for W ML-DSA-44/65. No measurement here designs or justifies an
  emergency cap increase.
- **B7 (window cost): confirmed, with nuance.** Resident reorgs add no reads,
  but restart reconstruction is real and bounded at 23+23 file opens. The
  window also makes sustained capacity less intuitive than N suggests.
- **B8 (recommended fixed 10% quota): supported.** W buys much higher and more
  predictable migration capacity for the cold full-cap validation costs
  tabulated above, while explicitly limiting PQ weight available to displace
  classical traffic. The remaining choice is operational capacity policy, not
  an unmeasured implementation mystery.

## Reproduce

Build P and the harness as in `doc/pq-regtest-build.md` and
`test/pq/README.md`. Set `PQ_SOURCE` to the exported source and `PQ_WORK` to a
private workspace. Every workdir must be fresh. Run phases separately when a
280-second outer bound is required:

```bash
for phase in capacity reorg sync-weight sync-count worstcase; do
    timeout 280 unshare -Urn python3 -B -u \
        "$PQ_SOURCE/test/pq/pq_cap_measure.py" \
        --p-daemon "$PQ_WORK/bin/P-final/scootercoind" \
        --oqs-harness "$PQ_WORK/harness/oqs-harness.so" \
        --verify-bench "$PQ_WORK/harness/pq-verify-bench" \
        --workdir "$PQ_WORK/runs/final-$phase" \
        --phase "$phase"
done
```

Add `--sync-profile mldsa44` to the two sync commands for the supplementary
cold ML-DSA-44 validation. For shorter bounded reorg chunks, add
`--reorg-profile mldsa44|mldsa65 --reorg-mode weight|count`; each chunk runs
all D=1/6/24/25 cycles three times. The worstcase phase covers both profiles
and both variants without additional flags. Each successful phase or chunk
ends in `SUMMARY n/n` and writes `cap-measurements.json`. Final check counts
were 4613/4613 capacity, 998/998 reorg, 1861/1861 ML-DSA-65 weight sync,
2161/2161 count sync and 329/329 worstcase.

## Self-check mutation proof

The runner fails if any accepted/read block exceeds the active cap or if the
assembler result differs from the formula/immediate window allowance. In a
separate exported build of the final candidate only, the weight comparison in
`ConnectBlock` and the weight assembler return were disabled. The normal
runner's `--phase mutation-smoke` then accepted a block with 194 transactions
and **799,862 WU**, and failed its independent weight audit against 400,000 WU
with 38/39 checks and exit 1. The mutation was never committed. After restoring
the sources, the 15 C++ cap tests passed and mutation-smoke was green with
43/43 checks.

## Isolation and cleanup

All final phases ran inside `unshare -Urn` with loopback as the only interface,
DNS seeding and discovery disabled, and loopback-only `getpeerinfo` results.
Nodes stopped over RPC. Every final phase recorded `final_pgrep=0` and
`owned_running=0`. No real addresses, keys, balances or external nodes were
used.
