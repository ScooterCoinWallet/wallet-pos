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

- Implementation measured: commit `ba0d9cbf4701887e6676c4ec6d2e87447fe51287`.
- `pq_cap_measure.py` fills a real mempool, takes the transaction selection from
  `getblocktemplate`, and builds a fully validated synthetic PoS block from that
  exact selection. It then independently checks every block against the active
  weight/count/window rule and against the capacity formula.
- Capacity rows come from `CAPACITY` JSON records in `final-capacity.log`.
- Reorg rows come from `REORG` records in `final-reorg.log`. Wall time is the
  median and inclusive range of three invalidate/reconsider cycles. `blk/rev`
  counts are actual `openat` calls recorded with `strace`.
- Sync and restart rows come from `SYNC` and `RESTART` records in
  `final-sync-weight.log` and `final-sync-count.log`. A fresh node syncs 300
  consecutive immediate-full-cap PQ blocks over loopback. Three fresh datadirs
  and three traced restarts are used per variant.
- Cold block-validation rows are `- Connect block` and `- Verify ... txins`
  bench lines from fresh sync nodes with no mempool. ML-DSA-44 supplementary
  syncs use the same runner with `--sync-profile mldsa44`. Mempool/reconnect
  timings are not used as cold verification numbers because the
  transaction-wide `scriptExecutionCache` can reuse earlier successful checks.
- Target-day and migration values are calculations from the measured capacity:
  576 target blocks/day, `day_capacity = sustained_inputs_per_block * 576`, and
  `days = ceil(outputs / sustained_inputs_per_block) * 150 / 86400`.
- Timed runs read the one-minute load average before and after. A run above 2
  is repeated up to three times. Rows still above 2 are explicitly marked
  **UNDER LOAD** and must not be treated as clean microbenchmarks.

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
| ML-DSA-44 | W | 1 | 136.65 [132.35, 138.24] | 30.94 [26.03, 34.35] | 2/1 | 1.83 |
| ML-DSA-44 | W | 6 | 903.59 [709.37, 941.39] | 177.36 [140.65, 204.72] | 12/6 | 1.83 |
| ML-DSA-44 | W | 24 | 1583.98 [1471.52, 1589.07] | 743.41 [626.64, 758.34] | 48/24 | 1.86 |
| ML-DSA-44 | W | 25 | 1455.61 [1349.25, 1655.29] | 701.99 [657.62, 726.75] | 50/25 | 1.95 |
| ML-DSA-44 | C N=4 | 1 | 14.30 [12.99, 17.75] | 14.65 [11.83, 15.53] | 2/1 | 2.04 UNDER LOAD |
| ML-DSA-44 | C N=4 | 6 | 33.56 [29.19, 41.54] | 44.74 [38.87, 49.15] | 12/6 | 2.04 UNDER LOAD |
| ML-DSA-44 | C N=4 | 24 | 127.48 [115.23, 130.19] | 173.89 [169.80, 190.79] | 48/24 | 2.11 UNDER LOAD |
| ML-DSA-44 | C N=4 | 25 | 118.49 [114.91, 133.77] | 173.44 [169.81, 176.21] | 50/25 | 2.11 UNDER LOAD |
| ML-DSA-65 | W | 1 | 116.60 [107.90, 137.57] | 29.76 [29.69, 86.02] | 2/1 | 2.45 UNDER LOAD |
| ML-DSA-65 | W | 6 | 659.45 [614.93, 832.11] | 150.99 [142.79, 195.19] | 12/6 | 2.45 UNDER LOAD |
| ML-DSA-65 | W | 24 | 1817.49 [1512.59, 1893.77] | 789.58 [626.31, 800.28] | 48/24 | 2.30 UNDER LOAD |
| ML-DSA-65 | W | 25 | 1566.89 [1423.22, 1700.16] | 795.36 [698.23, 986.27] | 50/25 | 2.22 UNDER LOAD |
| ML-DSA-65 | C N=4 | 1 | 18.31 [16.64, 22.37] | 16.66 [13.93, 18.37] | 2/1 | 2.28 UNDER LOAD |
| ML-DSA-65 | C N=4 | 6 | 47.36 [32.78, 50.17] | 67.78 [40.93, 74.50] | 12/6 | 2.28 UNDER LOAD |
| ML-DSA-65 | C N=4 | 24 | 154.53 [118.78, 162.61] | 203.45 [165.16, 209.24] | 48/24 | 2.34 UNDER LOAD |
| ML-DSA-65 | C N=4 | 25 | 182.88 [158.02, 183.50] | 261.21 [241.74, 264.70] | 50/25 | 2.34 UNDER LOAD |

## Fresh sync, restart and window-state overhead

The two chains have different amounts of permitted PQ data, so sync time is a
capacity consequence, not an isolated window-only benchmark. W carried 70
ML-DSA-65 one-input spends in every one of 300 blocks. C N=4 followed the burst
pattern above. RSS and datadir size are whole-process observations.

| Variant | Sync wall s | Sync CPU s | RSS MiB | Datadir MiB | Restart s | First template ms | Restart blk/rev opens | Max load |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| W | 9.420 [8.706, 10.108] | 8.130 [7.370, 9.000] | 65.88 | 119.08 | 1.051 [0.946, 1.368] | 5.34 [4.16, 6.63] | 0/0 | 2.16 UNDER LOAD |
| C N=4 | 4.047 [4.037, 4.463] | 2.740 [2.670, 2.790] | 58.86 | 19.96 | 0.943 [0.834, 0.947] | 73.08 [65.20, 73.68] | 23/23 | 2.18 UNDER LOAD |

The direct restart difference is clear: C lazily reconstructs exactly Y-1=23
ancestors, opening 23 block and 23 undo files, and its first cap-aware template
takes about 68 ms longer than W. W needs no historical read. No sync or restart
operation read more than the Y-block window.

C's logical window state is one `int32_t nPqTxCount` per `CBlockIndex`: 4 bytes
per block, 1,684 bytes for the 421-block sync chain, plus assembler counters.
There is **no additional on-disk window record** and no block-index format
change. W uses no per-block historical state; it has a weight counter in the
assembler. The RSS rows above are not precise measurements of this tiny field.

## Cold full-cap block validation

These are first validations on fresh nodes, with no mempool-script-cache warm
up. Count rows are the measured N=4,k=1 burst blocks (156 such blocks in the
300-block chain). Median and inclusive observed range are milliseconds.

| Profile | Variant | PQ tx / total txins | Samples | ConnectBlock ms | Verify txins ms |
|---|---|---:|---:|---:|---:|
| ML-DSA-44 | W | 97 / 98 | 300 | 13.71 [11.80, 37.88] | 12.55 [10.91, 36.36] |
| ML-DSA-44 | C N=4,k=1 | 4 / 5 | 156 | 0.99 [0.84, 1.79] | 0.60 [0.53, 1.14] |
| ML-DSA-65 | W | 70 / 71 | 300 | 14.07 [12.72, 28.13] | 13.22 [11.96, 26.99] |
| ML-DSA-65 | C N=4,k=1 | 4 / 5 | 156 | 1.32 [1.10, 3.28] | 0.89 [0.77, 2.31] |

**C's k=1 row is not an absolute worst case.** Counting transactions does not
bound their inputs or weight. The existing standardness measurements allow
102-input ML-DSA-44 and 73-input ML-DSA-65 transactions. Four such transactions
could contain 408 or 292 PQ inputs and about 1.59 or 1.57 million WU. Using the
published VerifyScript medians (about 0.106 ms and 0.165 ms per PQ input) gives
roughly **43 ms and 48 ms** of PQ verification respectively. This is a formula
estimate, not a measured full block, but it demonstrates why C cannot provide
the same resource bound as W. W's measured shapes stay near 97–101 ML-DSA-44
or 72–73 ML-DSA-65 PQ inputs per 400,000-WU block across k=1/2/4/8.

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
  predictable migration capacity for about 14 ms cold full-cap validation on
  this machine, while explicitly limiting PQ weight available to displace
  classical traffic. The remaining choice is operational capacity policy, not
  an unmeasured implementation mystery.

## Reproduce

Build P and the harness as in `doc/pq-regtest-build.md` and
`test/pq/README.md`. Set `PQ_SOURCE` to the exported source and `PQ_WORK` to a
private workspace. Every workdir must be fresh. Run phases separately when a
280-second outer bound is required:

```bash
for phase in capacity reorg sync-weight sync-count; do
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
cold ML-DSA-44 validation. Each successful phase ends in `SUMMARY n/n` and
writes `cap-measurements.json`. Final check counts were 4613/4613 capacity,
1263/1263 reorg, 1873/1873 weight sync and 2171/2171 count sync.

## Self-check mutation proof

The runner fails if any accepted/read block exceeds the active cap or if the
assembler result differs from the formula/immediate window allowance. In a
separate exported build only, the weight comparison in `ConnectBlock` and the
weight assembler return were disabled. The normal runner's
`--phase mutation-smoke` then accepted a block with 194 transactions and
**799,862 WU**, and failed its independent weight audit against 400,000 WU with
exit 1. The mutation was never committed. After restoring the sources, the
nine C++ cap tests passed and mutation-smoke was green with 41/41 checks.

## Isolation and cleanup

All final phases ran inside `unshare -Urn` with loopback as the only interface,
DNS seeding and discovery disabled, and loopback-only `getpeerinfo` results.
Nodes stopped over RPC. Every final phase recorded `final_pgrep=0` and
`owned_running=0`. No real addresses, keys, balances or external nodes were
used.
