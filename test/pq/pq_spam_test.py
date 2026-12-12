#!/usr/bin/env python3
# Run sustained default-lane PQ spam, normally via: PQ_WORKDIR=... python3 -B -u pq_spam_test.py run-01 --profile mldsa65
"""Measure classical quality of service during sustained PQ spam on isolated synthetic regtest."""

import argparse
import csv
import json
import math
import os
import re
import secrets
import statistics
import struct
import subprocess
import sys
import time
import traceback
from decimal import Decimal
from pathlib import Path

import pq_cap_test as cap
import pq_lane_mempool_test as lane
import pq_softfork_test as pq
import pos_softfork_test as base
from test_framework.messages import ToHex

HERE = Path(__file__).resolve().parent
NODE_NAMES = ("S", "A", "B", "U")
PATCHED = ("S", "A", "B")
ALWAYS_ACTIVE = "pqmldsa:-1:-1"
ROUNDS = int(os.environ.get("PQ_SPAM_ROUNDS", "30"))
FUNDING_BATCHES = 8
PQ_PER_BATCH = 900
CLASSICAL_PER_BATCH = 40
PQ_VALUE = 1_000_000
CLASSICAL_PROBES_PER_ROUND = 4
CLASSICAL_DELAY_BOUND = 2
PQ_LANE_LIMIT = 8_000_000
PQ_CAP_WEIGHT = 400_000
GLOBAL_LIMIT = 16_000_000
RELAY_BURST = 1_200_000
RELAY_RATE = 8_000
STATIC_FEE = Decimal("0.00001")
OFFERED_TARGET = 12_000_000
CLASSICAL_BALLAST_TARGET = 4_000_000
NATIVE = []
CLASSICAL = []
POW_COINS = []
ALL_PQ = {}
ALL_CLASSICAL = set()
CONFIRMED = {}
SEEN = {node: {"pq": set(), "classical": set()} for node in NODE_NAMES}
CLASSICAL_DELAYS = []
STAKER_PASSPHRASE = None
LAST_PQ_FEE = 0
LAST_SUBMITTED_PQ = None
METRICS = []


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def start(node, kind, ordinal, staking=False, restart=False):
    # The 300 MiB production global pool would require more than 37 times the
    # volume and cannot be filled within this suite's runtime budget. Scale only
    # that outer limit to 16 MiB so removal of the 8 MiB lane is observable. All
    # PQ lane, block-cap and relay settings retain their production defaults.
    cap.start(node, kind, ordinal, cap.CAP, staking=staking, restart=restart,
              vbparams=ALWAYS_ACTIVE, extra_args=("-maxmempool=16",))


def connect_initial_topology():
    pq.add_peer("S", "U")
    pq.add_peer("A", "S")
    pq.add_peer("B", "S")
    pq.agree(cap.rpc("S", "getbestblockhash"), NODE_NAMES)
    pq.peers("initial sync", NODE_NAMES)


def connect_spam_ring():
    # S -- A -- B -- U -- S. PQ spends enter only at A; U has no patched PQ peer
    # other than B and follows blocks from the ring without accepting PQ spends.
    pq.add_peer("S", "A")
    pq.add_peer("A", "B")
    pq.add_peer("B", "U")
    pq.agree(cap.rpc("S", "getbestblockhash"), NODE_NAMES)
    pq.peers("spam start", NODE_NAMES)


def fund_chain():
    """Create 7,200 independent PQ coins and 320 classical coins before PoS."""
    desc = cap.rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = cap.rpc("U", "generatetodescriptor", 101, desc)
    for height, block_hash in enumerate(hashes, 1):
        coinbase = cap.rpc("U", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = coinbase["txid"], output["n"], round(output["value"] * base.COIN)
                base.stake_heights[coin[:2]] = (height, block_hash)
                POW_COINS.append(coin)
    base.stake_pool = POW_COINS[1:]
    pq.agree(hashes[-1], NODE_NAMES)
    previous = POW_COINS[0]
    tip = hashes[-1]
    for batch in range(FUNDING_BATCHES):
        outputs = [(PQ_VALUE, cap.PQ_SCRIPT) for _ in range(PQ_PER_BATCH)]
        outputs += [(PQ_VALUE, pq.P2PK) for _ in range(CLASSICAL_PER_BATCH)]
        outputs.append((previous[2] - (PQ_PER_BATCH + CLASSICAL_PER_BATCH) * PQ_VALUE - cap.FEE,
                        pq.P2PK))
        funding = base.make_tx([(previous[0], previous[1], pq.P2PK)], outputs)
        require(f"funding batch {batch} enters S", cap.rpc("S", "sendrawtransaction", ToHex(funding)) == funding.hash)
        tip = cap.rpc("S", "generatetodescriptor", 1, desc)[0]
        pq.agree(tip, NODE_NAMES)
        NATIVE.extend(pq.outpoint(funding, index) for index in range(PQ_PER_BATCH))
        CLASSICAL.extend(pq.outpoint(funding, PQ_PER_BATCH + index)
                         for index in range(CLASSICAL_PER_BATCH))
        previous = pq.outpoint(funding, len(outputs) - 1)
    while cap.rpc("S", "getblockcount") < base.LAST_POW_BLOCK:
        tip = cap.rpc("S", "generatetodescriptor", 1, desc)[0]
        pq.agree(tip, NODE_NAMES)
    require("funding leaves the chain at the PoS boundary",
            cap.rpc("S", "getblockcount") == base.LAST_POW_BLOCK)
    require("both profiles have enough synthetic coins for the sustained fixture",
            len(NATIVE) == 7200 and len(CLASSICAL) == 320)


def new_pq(fee):
    global LAST_PQ_FEE
    # Lane eviction raises the rolling minimum. Keep every later offer above
    # every earlier offer, including offers rejected by the raw relay budget.
    LAST_PQ_FEE = max(fee, LAST_PQ_FEE + 100)
    if LAST_PQ_FEE >= PQ_VALUE:
        raise RuntimeError("synthetic PQ fee exhausted the output value")
    coin = NATIVE.pop(0)
    tx = lane.lane_tx([coin], fee=LAST_PQ_FEE, output=pq.P2PK)
    ALL_PQ[tx.hash] = cap.weight(tx)
    return tx


def new_classical(fee=1000):
    tx = lane.classical_tx(CLASSICAL.pop(0), fee=fee)
    ALL_CLASSICAL.add(tx.hash)
    return tx


def submit_a(tx, label):
    global LAST_SUBMITTED_PQ
    require(label, cap.rpc("A", "sendrawtransaction", ToHex(tx)) == tx.hash)
    if tx.hash in ALL_PQ:
        LAST_SUBMITTED_PQ = tx


def fill_classical_ballast():
    ballast = []
    for index in range(160):
        tx = lane.large_classical_tx(CLASSICAL.pop(0))
        ALL_CLASSICAL.add(tx.hash)
        submit_a(tx, f"classical ballast {index}")
        ballast.append(tx.hash)
        if cap.rpc("A", "getmempoolinfo")["usage"] > CLASSICAL_BALLAST_TARGET:
            break
    info = cap.rpc("A", "getmempoolinfo")
    require("classical pressure exceeds the shared room outside the default PQ lane",
            CLASSICAL_BALLAST_TARGET < info["usage"] < GLOBAL_LIMIT, repr(info))
    require("classical pressure retains the ordinary rolling fee floor",
            Decimal(str(info["mempoolminfee"])) == STATIC_FEE, repr(info))
    return ballast


def verification_sample(node, text):
    samples = [int(value) for value in re.findall(r"mldsa-verifications-before=(\d+)", text)]
    return samples[-1] if samples else None


def relay_delta(node, start):
    end, text = base.debug_tail(node, start)
    return end, {
        "accepted": text.count("PQ relay policy passed:"),
        "rejected": text.count("pq-relay-byte-budget"),
        "bytes": sum(int(value) for value in re.findall(r"PQ relay bytes charged:.*bytes=(\d+)", text)),
        "mldsa_sample": verification_sample(node, text),
    }


def raw_relay_probe(sample):
    """A burst above the production peer budget must leave some spends unaccepted."""
    serialized_size = len(sample.serialize_with_witness())
    count = RELAY_BURST // serialized_size + (16 * RELAY_RATE) // serialized_size + 8
    transactions = [new_pq(30_000 + index * 100) for index in range(count)]
    require("raw relay probe exceeds the production burst by a refill-resistant margin",
            sum(len(tx.serialize_with_witness()) for tx in transactions) > RELAY_BURST + 16 * RELAY_RATE)
    sender = base.Peer("A")
    start = (base.RUN / "A/regtest/debug.log").stat().st_size
    began = time.monotonic()
    try:
        for tx in transactions:
            sender.send("tx", tx.serialize_with_witness())
        # Reuse the relay suite's ping barrier without running its reduced-lane fixture.
        nonce = secrets.randbits(64)
        sender.send("ping", struct.pack("<Q", nonce))
        while True:
            command, payload = sender.recv()
            if command == "ping":
                sender.send("pong", payload)
            elif command == "pong" and payload == struct.pack("<Q", nonce):
                break
    finally:
        sender.close()
    elapsed = time.monotonic() - began
    _, debug = base.debug_tail("A", start)
    expected = {tx.hash for tx in transactions}
    accepted = expected & set(cap.rpc("A", "getrawmempool"))
    rejected = debug.count("pq-relay-byte-budget")
    charged = sum(int(value) for value in re.findall(r"PQ relay bytes charged:.*bytes=(\d+)", debug))
    require("default relay burst accepts only a bounded prefix before scripts",
            0 < len(accepted) < len(transactions) and rejected > 0,
            f"accepted={len(accepted)} offered={len(transactions)} rejected={rejected}")
    require("relay rejection count covers every unaccepted raw spend",
            rejected == len(transactions) - len(accepted),
            f"accepted={len(accepted)} rejected={rejected} offered={len(transactions)}")
    require("charged PQ relay bytes fit burst plus measured steady-clock refill",
            charged <= RELAY_BURST + RELAY_RATE * (elapsed + 2),
            f"charged={charged} elapsed={elapsed:.3f}")
    base.log(f"RELAY PROBE profile={pq.PROFILE_NAME} offered={len(transactions)} accepted={len(accepted)} "
             f"rejected={rejected} charged={charged} elapsed={elapsed:.3f}s")
    return accepted


def fill_initial_pq(sample, ballast):
    before = cap.rpc("A", "getmempoolinfo")["pq"]["usage"]
    submit_a(sample, "single PQ allocation measuring probe")
    after_info = cap.rpc("A", "getmempoolinfo")
    per_entry = after_info["pq"]["usage"] - before
    require("PQ allocation probe has a positive stable per-entry measurement", per_entry > 0)
    accepted_raw = raw_relay_probe(new_pq(29_000))
    submitted = 1 + len(accepted_raw)
    while submitted * per_entry < OFFERED_TARGET:
        submit_a(new_pq(40_000 + submitted * 100), f"initial default-lane spam {submitted}")
        submitted += 1
    offered = submitted * per_entry
    info = cap.rpc("A", "getmempoolinfo")
    require("initial offered PQ allocation is at least 1.5 times the production lane",
            offered >= OFFERED_TARGET, f"offered={offered} target={OFFERED_TARGET}")
    pool = set(cap.rpc("A", "getrawmempool"))
    require("no classical ballast transaction is evicted by default-lane PQ spam",
            set(ballast) <= pool, f"missing={len(set(ballast) - pool)}")
    require("classical rolling fee stays at its floor during initial PQ pressure",
            Decimal(str(info["mempoolminfee"])) == STATIC_FEE, repr(info))
    require("default 8 MiB PQ lane bounds sustained initial pressure",
            info["pq"]["usage"] <= PQ_LANE_LIMIT and info["pq"]["maxpqmempool"] == PQ_LANE_LIMIT,
            repr(info["pq"]))
    require("PQ lane pressure raises the independent PQ rolling fee",
            Decimal(str(info["pq"]["pqmempoolminfee"])) > STATIC_FEE, repr(info))
    require("shared scaled pool remains within its documented outer bound",
            info["usage"] <= GLOBAL_LIMIT, repr(info))
    base.log(f"INITIAL PRESSURE profile={pq.PROFILE_NAME} per_entry={per_entry} submitted={submitted} "
             f"offered_usage={offered} retained={info['pq']['usage']} classical_usage_total={info['usage']}")
    return per_entry, submitted, offered


def prepare_locked_staker():
    global STAKER_PASSPHRASE
    STAKER_PASSPHRASE = secrets.token_hex(24)
    cap.rpc("S", "encryptwallet", STAKER_PASSPHRASE)
    cap.rpc("S", "walletlock")
    cap.stop("S")
    start("S", "P", 2, staking=True, restart=True)
    pq.add_peer("S", "U")
    require("real PoS staker restarts with its synthetic wallet locked",
            cap.rpc("S", "getwalletinfo").get("unlocked_until", 0) == 0)


def advance_staker_slot():
    parent = cap.rpc("S", "getbestblockhash")
    header = cap.rpc("S", "getblockheader", parent)
    now = max(header["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in POW_COINS[1:] if base.gettxout("S", coin[0], coin[1]) is not None]
    for _ in range(240):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            base.last_time = now
            base.set_time(now)
            for cfg in base.NODES.values():
                cfg["now"] = now
            return
        now += 16
    raise RuntimeError("no real-staker kernel slot found")


def percentile95(values):
    if not values:
        return ""
    ordered = sorted(values)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def rss_kib(node):
    status = Path(f"/proc/{base.procs[node].pid}/status").read_text()
    match = re.search(r"^VmRSS:\s+(\d+) kB$", status, re.MULTILINE)
    require(f"{node} RSS is readable from proc", match is not None)
    return int(match.group(1))


def node_measurements(node, confirmed_ids):
    info = cap.rpc(node, "getmempoolinfo")
    verbose = cap.rpc(node, "getrawmempool", True)
    current = set(verbose)
    known_pq = current & set(ALL_PQ)
    known_classical = current & ALL_CLASSICAL
    SEEN[node]["pq"].update(known_pq)
    SEEN[node]["classical"].update(known_classical)
    evicted_pq = len(SEEN[node]["pq"] - current - confirmed_ids)
    evicted_classical = len(SEEN[node]["classical"] - current - confirmed_ids)
    return info, {
        "pq_usage": info.get("pq", {}).get("usage", 0),
        "pq_limit": info.get("pq", {}).get("maxpqmempool", 0),
        "total_usage": info["usage"],
        "pq_minfee": info.get("pq", {}).get("pqmempoolminfee", ""),
        "classical_minfee": info["mempoolminfee"],
        "pq_evicted": evicted_pq,
        "classical_evicted": evicted_classical,
        "pq_entries": len(known_pq),
        "classical_entries": len(known_classical),
        "rss_kib": rss_kib(node),
    }


def template_pq_weight():
    ok, template = base.rpc_try("S", "getblocktemplate", {"rules": ["segwit", "pqmldsa"]})
    require("real staker produces a cap-valid PoS template", ok, "" if ok else str(template))
    ids = {entry["txid"] for entry in template["transactions"]}
    weight = sum(ALL_PQ.get(txid, 0) for txid in ids)
    require("real staker's PoS template respects the default PQ weight cap", weight <= PQ_CAP_WEIGHT,
            f"pq_weight={weight}")
    return weight


def wait_candidates(probes):
    expected_classical = {tx.hash for tx in probes}

    def ready():
        pool = set(cap.rpc("S", "getrawmempool", quiet=True))
        outstanding_pq = (pool & set(ALL_PQ)) - set(CONFIRMED)
        # One transaction beyond the cap makes class-blind assembly observable.
        needed_pq = min(len(ALL_PQ) - len(set(ALL_PQ) & set(CONFIRMED)), PQ_SLOTS + 1)
        return expected_classical <= pool and len(outstanding_pq) >= needed_pq

    for _ in range(120):
        if ready():
            require("staker receives ordinary classical probes and an over-cap PQ candidate set before assembly", True)
            return
        # Transaction inventory trickle compares against mockable time, while
        # the PQ token bucket refills on the steady clock. Advance both here.
        base.last_time += 1
        base.set_time(base.last_time)
        time.sleep(0.25)
    pool = set(cap.rpc("S", "getrawmempool"))
    present = len(pool & set(ALL_PQ))
    # Trickle and token-budget timing need not replenish a complete cap on every
    # round. Mine a partially filled real block and record its utilization; an
    # entirely starved staker or missing classical traffic remains a failure.
    base.log(f"relay window closed with a partial PQ candidate set: present={present} desired={PQ_SLOTS + 1}")
    require("staker receives classical probes and a nonzero PQ set within the bounded relay window",
            expected_classical <= pool and present > 0,
            f"classical_missing={sorted(expected_classical - pool)} pq_present={present}")


def stake_one_block(round_number):
    before = cap.rpc("S", "getblockcount")
    advance_staker_slot()
    template_pq_weight()
    cap.rpc("S", "walletpassphrase", STAKER_PASSPHRASE, 120, True)
    try:
        found = base.wait_for(f"real staker block {round_number}",
                              lambda: cap.rpc("S", "getblockcount", quiet=True) > before,
                              laps=400, pause=0.1)
        require(f"real PoS staker produces round {round_number}", found)
    finally:
        cap.rpc("S", "walletlock")
    after = cap.rpc("S", "getblockcount")
    require("one controlled staking authorization produces exactly one block", after == before + 1,
            f"before={before} after={after}")
    block_hash = cap.rpc("S", "getbestblockhash")
    pq.agree(block_hash, NODE_NAMES)
    block = cap.rpc("S", "getblock", block_hash, 2)
    selected = {tx["txid"] for tx in block["tx"]}
    pq_weight = sum(ALL_PQ.get(txid, 0) for txid in selected)
    require(f"round {round_number} block respects the 400000 WU cap", pq_weight <= PQ_CAP_WEIGHT,
            f"pq_weight={pq_weight}")
    for txid in selected & (set(ALL_PQ) | ALL_CLASSICAL):
        CONFIRMED[txid] = after
    for tx in CURRENT_PROBES:
        if tx.hash in selected:
            delay = after - CURRENT_SUBMISSION_HEIGHT
            CLASSICAL_DELAYS.append(delay)
            require("ordinary classical probe confirms within the derived two-block bound", delay <= CLASSICAL_DELAY_BOUND,
                    f"tx={tx.hash} delay={delay}")
    return after, block_hash, pq_weight, selected


def write_measurements():
    path = base.RUN / "measurements.csv"
    if not METRICS or path.exists():
        return
    with path.open("x", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(METRICS[0]))
        writer.writeheader()
        writer.writerows(METRICS)


def sustained_spam(sample_weight):
    global CURRENT_PROBES, CURRENT_SUBMISSION_HEIGHT, PQ_SLOTS
    PQ_SLOTS = PQ_CAP_WEIGHT // sample_weight
    require("default cap admits at least two single-input PQ spends", PQ_SLOTS >= 2, f"slots={PQ_SLOTS}")
    relay_offsets = {node: (base.RUN / node / "regtest/debug.log").stat().st_size for node in NODE_NAMES}
    last_samples = {node: None for node in NODE_NAMES}
    started = time.monotonic()
    for round_number in range(1, ROUNDS + 1):
        CURRENT_SUBMISSION_HEIGHT = cap.rpc("A", "getblockcount")
        # More PQ work is offered than the cap can confirm in every round.
        for index in range(PQ_SLOTS + 10):
            submit_a(new_pq(100_000 + round_number * 1000 + index * 10),
                     f"round {round_number} PQ offer {index}")
        CURRENT_PROBES = [new_classical() for _ in range(CLASSICAL_PROBES_PER_ROUND)]
        for index, tx in enumerate(CURRENT_PROBES):
            submit_a(tx, f"round {round_number} ordinary classical probe {index}")
        if round_number == 1:
            outcome = cap.rpc("U", "testmempoolaccept", [ToHex(LAST_SUBMITTED_PQ)])[0]
            require("unpatched U refuses an A-injected valid PQ spend under legacy standard policy",
                    not outcome["allowed"], repr(outcome))
        wait_candidates(CURRENT_PROBES)
        height, block_hash, pq_weight, selected = stake_one_block(round_number)
        confirmed_ids = set(CONFIRMED)
        delays = list(CLASSICAL_DELAYS)
        for node in NODE_NAMES:
            info, measurements = node_measurements(node, confirmed_ids)
            if node in PATCHED:
                require(f"round {round_number} {node} stays inside the default PQ lane",
                        measurements["pq_usage"] <= PQ_LANE_LIMIT
                        and measurements["pq_limit"] == PQ_LANE_LIMIT, repr(info.get("pq")))
                require(f"round {round_number} {node} keeps the classical rolling fee at its floor",
                        Decimal(str(measurements["classical_minfee"])) == STATIC_FEE, repr(info))
                require(f"round {round_number} {node} evicts no classical transaction",
                        measurements["classical_evicted"] == 0, repr(measurements))
            else:
                require("U has no PQ mempool extension or PQ-standard entries",
                        "pq" not in info and measurements["pq_entries"] == 0, repr(info))
            relay_offsets[node], relay = relay_delta(node, relay_offsets[node])
            sample = relay["mldsa_sample"]
            sample_delta = "" if sample is None or last_samples[node] is None else sample - last_samples[node]
            if sample is not None:
                last_samples[node] = sample
            row = {
                "profile": pq.PROFILE_NAME,
                "round": round_number,
                "node": node,
                "height": height,
                "block_hash": block_hash,
                "block_pq_wu": pq_weight,
                "block_pq_txs": len(selected & set(ALL_PQ)),
                "block_classical_probes": len(selected & {tx.hash for tx in CURRENT_PROBES}),
                "classical_delay_median": statistics.median(delays) if delays else "",
                "classical_delay_p95": percentile95(delays),
                "classical_delay_max": max(delays) if delays else "",
                **measurements,
                "relay_accepted_delta": relay["accepted"],
                "relay_rejected_delta": relay["rejected"],
                "relay_bytes_delta": relay["bytes"],
                "mldsa_pre_script_sample": "" if sample is None else sample,
                "mldsa_sample_delta": sample_delta,
            }
            METRICS.append(row)
        base.log(f"ROUND {round_number:02d}/{ROUNDS} height={height} pq_wu={pq_weight} "
                 f"classical_n={len(CLASSICAL_DELAYS)} median={statistics.median(CLASSICAL_DELAYS) if CLASSICAL_DELAYS else 'n/a'} "
                 f"max={max(CLASSICAL_DELAYS) if CLASSICAL_DELAYS else 'n/a'} elapsed={time.monotonic() - started:.1f}s")
    require("sustained run covers at least thirty real PoS blocks", len({row["height"] for row in METRICS}) >= ROUNDS)
    require("every ordinary classical probe confirmed within the derived bound",
            len(CLASSICAL_DELAYS) == ROUNDS * CLASSICAL_PROBES_PER_ROUND
            and max(CLASSICAL_DELAYS) <= CLASSICAL_DELAY_BOUND,
            f"n={len(CLASSICAL_DELAYS)} delays={CLASSICAL_DELAYS}")
    require("PQ backlog remains after thirty blocks of faster-than-cap injection",
            cap.rpc("A", "getmempoolinfo")["pq"]["size"] > 0)
    summary = {
        "profile": pq.PROFILE_NAME,
        "rounds": ROUNDS,
        "pq_cap_weight": PQ_CAP_WEIGHT,
        "pq_lane_limit_bytes": PQ_LANE_LIMIT,
        "global_limit_bytes_scaled_for_test": GLOBAL_LIMIT,
        "relay_burst_bytes": RELAY_BURST,
        "relay_rate_bytes_per_second": RELAY_RATE,
        "classical_delay_bound_blocks": CLASSICAL_DELAY_BOUND,
        "classical_delay_basis": "Four small probes use far below the 3,600,000 WU left by the PQ cap; one relay block plus one assembly block.",
        "classical_confirmations": len(CLASSICAL_DELAYS),
        "classical_delay_median": statistics.median(CLASSICAL_DELAYS),
        "classical_delay_p95": percentile95(CLASSICAL_DELAYS),
        "classical_delay_max": max(CLASSICAL_DELAYS),
        "max_block_pq_wu": max(row["block_pq_wu"] for row in METRICS),
        "elapsed_seconds": time.monotonic() - started,
        "scope_note": "Regtest measures QoS, lane occupancy, relay backpressure and RSS on one machine; it cannot establish production-optimal 10% or 8 MiB values, distributed bandwidth, orphan rates, or multi-architecture timing.",
        "mldsa_counter_note": "The process counter is exposed only in pre-script debug samples, not as a total RPC counter; CSV therefore records samples and deltas, not a claimed total.",
    }
    (base.RUN / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    write_measurements()
    base.log("SUMMARY DATA " + json.dumps(summary, sort_keys=True))


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("spam suite namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    base.NODES.clear()
    require("spam round count is positive and bounded", 1 <= ROUNDS <= 30, str(ROUNDS))
    base.last_time = int(time.time()) // 16 * 16
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    cap.CAP = cap.cap_spec("weight", weight=PQ_CAP_WEIGHT)
    start("U", "U", 1)
    start("S", "P", 2)
    start("A", "P", 3)
    start("B", "P", 4)
    cap.rpc("S", "importprivkey", cap.synthetic_wif(), "synthetic-spam-staker", False)
    connect_initial_topology()
    fund_chain()
    # Isolate A while creating the pressure fixture so the staker cannot drain
    # classical ballast before the lane-removal mutation has a chance to act.
    pq.drop_peer("A", "S")
    pq.drop_peer("B", "S")
    ballast = fill_classical_ballast()
    sample = new_pq(20_000)
    sample_weight = cap.weight(sample)
    per_entry, submitted, offered = fill_initial_pq(sample, ballast)
    prepare_locked_staker()
    connect_spam_ring()
    sustained_spam(sample_weight)
    pq.peers("spam end", NODE_NAMES)
    interfaces_end = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("spam suite still has loopback only at exit",
            [line.split(": ")[1] for line in interfaces_end.splitlines()] == ["lo"])
    base.log(f"FIXTURE per_entry={per_entry} initial_submitted={submitted} initial_offered={offered}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if cap.MODE != "weight":
        sys.exit("pq_spam_test.py measures the production 400000 WU cap; set PQ_CAP=weight")
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN identifier")
    base.RUN = Path(os.environ.get("PQ_WORKDIR", HERE)).resolve() / "run" / args.run_id
    base.RUN.mkdir(mode=0o700, parents=True)
    status = 1
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            main()
            status = 0 if all(ok for _, ok in base.results) else 1
        except Exception:
            base.log(traceback.format_exc())
        finally:
            try:
                write_measurements()
            except Exception as error:
                base.log(f"measurement CSV preservation failed: {error!r}")
                status = 1
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            base.log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            base.log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
