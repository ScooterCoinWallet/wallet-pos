#!/usr/bin/env python3
# Exercise class-keyed fee estimation; normally: PQ_WORKDIR=... python3 -B -u pq_lane_fees_test.py run-01 --profile mldsa65
"""Prove independent classical/PQ fee estimates, queue context and persistence on isolated regtest."""

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pos_softfork_test as base
import pq_cap_test as cap
from test_framework.messages import ToHex

HERE = Path(__file__).resolve().parent
MODE = os.environ.get("PQ_CAP", "weight")
ALWAYS_ACTIVE = "pqmldsa:-1:-1"
KEY = None
NATIVE = []
CLASSICAL = []
POW_COINS = []
CAP = {}
COIN_VALUE = 200_000
CLASSICAL_FEE = 1_000
PQ_FEE = 50_000
PQ_PRIORITY_FEE = 100_000


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def rpc(method, *params):
    return cap.rpc("P", method, *params)


def spend(coin, fee, is_pq):
    script = None if is_pq else pq.P2PK
    tx = base.make_tx([(coin[0], coin[1], script)], [(coin[2] - fee, pq.P2PK)])
    if is_pq:
        pq.set_witness(tx, 0, [])
        tx.wit.vtxinwit[0].scriptWitness.stack = KEY.witness(tx, 0, cap.PQ_SCRIPT, coin[2])
        tx.rehash()
    return tx


def submit(tx):
    require("P admits synthetic fee-market transaction", rpc("sendrawtransaction", ToHex(tx)) == tx.hash)


def smart(lane, target=2):
    return rpc("estimatesmartfee", target, "CONSERVATIVE", lane)


def fund_chain():
    global NATIVE, CLASSICAL
    desc = cap.rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = cap.rpc("U", "generatetodescriptor", base.LAST_POW_BLOCK, desc)
    for height, block_hash in enumerate(hashes, 1):
        coinbase = cap.rpc("U", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = coinbase["txid"], output["n"], round(output["value"] * base.COIN)
                base.stake_heights[coin[:2]] = (height, block_hash)
                POW_COINS.append(coin)
    cap.agree(hashes[-1])
    funding = POW_COINS[0]
    base.stake_pool = POW_COINS[1:]
    outputs = [(COIN_VALUE, cap.PQ_SCRIPT)] * 200 + [(COIN_VALUE, pq.P2PK)] * 300
    outputs.append((funding[2] - sum(value for value, _ in outputs) - cap.FEE, pq.P2PK))
    fund = base.make_tx([(funding[0], funding[1], pq.P2PK)], outputs)
    submit(fund)
    block = cap.accept(hashes[-1], "fee-market-always-active-funding", (fund,))
    NATIVE = [pq.outpoint(fund, index) for index in range(200)]
    CLASSICAL = [pq.outpoint(fund, index) for index in range(200, 500)]
    require("synthetic fee-market funding is visible to P and U",
            all(base.gettxout(node, fund.hash, 0) is not None for node in ("P", "U")))
    return block.hash


def build_fee_history(tip):
    confirm_count = 1 if MODE == "weight" else CAP["count_limit"]
    for index in range(30):
        pq_txs = [spend(NATIVE.pop(0), PQ_PRIORITY_FEE if index == 0 else PQ_FEE, True)
                  for index in range(4)]
        classical_txs = [spend(CLASSICAL.pop(0), CLASSICAL_FEE, False) for _ in range(4)]
        for tx in pq_txs + classical_txs:
            submit(tx)
        block = cap.accept(tip, f"fee-market-history-{index:02d}",
                           tuple(pq_txs[:confirm_count] + classical_txs))
        tip = block.hash
    require("PQ cap leaves a persistent backlog",
            len(rpc("getrawmempool")) == (90 if MODE == "weight" else 60))
    return tip


def check_estimates(after_restart=False):
    classical_default = rpc("estimatesmartfee", 2)
    classical = smart("classical")
    pq_estimate = smart("pq")
    suffix = " after restart" if after_restart else ""
    require(f"classical default lane is unchanged{suffix}", classical_default == classical,
            f"default={classical_default} explicit={classical}")
    require(f"both lanes have confirmation forecasts{suffix}",
            "feerate" in classical and "feerate" in pq_estimate,
            f"classical={classical} pq={pq_estimate}")
    require(f"PQ and classical forecasts are clearly different and plausible{suffix}",
            0.00001 <= classical["feerate"] < pq_estimate["feerate"] / 3 and pq_estimate["feerate"] < 1,
            f"classical={classical['feerate']} pq={pq_estimate['feerate']}")
    require(f"classical response has no PQ queue object{suffix}", "pq" not in classical)
    require(f"PQ queue context is present{suffix}",
            set(pq_estimate["pq"]) == {"queueweight", "oldestentryage"}, repr(pq_estimate))

    verbose = rpc("getrawmempool", True)
    expected_weight = sum(entry["weight"] for entry in verbose.values() if entry["pqclass"])
    require(f"PQ queue weight matches tagged entries{suffix}",
            pq_estimate["pq"]["queueweight"] == expected_weight,
            f"rpc={pq_estimate['pq']['queueweight']} expected={expected_weight}")
    if after_restart:
        require("nonpersistent restart empties the PQ queue but preserves its estimate",
                expected_weight == 0 and pq_estimate["pq"]["oldestentryage"] == 0)
    else:
        oldest = min(entry["time"] for entry in verbose.values() if entry["pqclass"])
        now = rpc("getblockheader", rpc("getbestblockhash"))["time"]
        require("PQ oldest-entry age describes the backlog",
                pq_estimate["pq"]["oldestentryage"] == max(0, now - oldest),
                f"rpc={pq_estimate['pq']} oldest={oldest} now={now}")
        require("PQ backlog is nonzero and old enough to report", expected_weight > 0
                and pq_estimate["pq"]["oldestentryage"] > 0)

    classical_raw = rpc("estimaterawfee", 2, 0.85)
    pq_raw = rpc("estimaterawfee", 2, 0.85, "pq")
    require(f"raw RPC also routes lanes independently{suffix}",
            "feerate" in classical_raw["short"] and "feerate" in pq_raw["short"]
            and pq_raw["short"]["feerate"] > classical_raw["short"]["feerate"],
            f"classical={classical_raw['short']} pq={pq_raw['short']}")


def legacy_reader_case():
    source = base.RUN / "P" / "regtest" / "fee_estimates.dat"
    require("P wrote fee_estimates.dat", source.is_file())
    target_dir = base.RUN / "legacy-reader" / "regtest"
    target_dir.mkdir(mode=0o700, parents=True)
    shutil.copy2(source, target_dir / "fee_estimates.dat")
    outer_version = struct.unpack("<i", source.read_bytes()[:4])[0]
    require("lane fee file uses the distinctive PQF1 sentinel", outer_version == 0x50514631,
            f"outer_version={outer_version}")
    cap.start("legacy-reader", "U", 7, CAP, restart=True)
    debug = (target_dir / "debug.log").read_text(errors="replace")
    require("unpatched U ignores the new up-version fee file with a log line",
            f"up-version ({outer_version}) fee estimate file" in debug)
    estimate = cap.rpc("legacy-reader", "estimatesmartfee", 2)
    require("unpatched U does not misread PQ bytes as a classical forecast",
            "feerate" not in estimate and "errors" in estimate, repr(estimate))
    cap.stop("legacy-reader")


def main():
    global KEY, CAP
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("fee lane namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    cap.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    KEY = pq.MlDsaKey()
    cap.KEY = KEY
    cap.PQ_SCRIPT = KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    if MODE == "weight":
        CAP = cap.cap_spec("weight", weight=6_000 if pq.PROFILE_NAME == "mldsa65" else 4_200)
    else:
        CAP = cap.cap_spec("count", count=2, window=24, window_max=48)
    cap.CAP = CAP
    cap.start("U", "U", 1, CAP)
    cap.start("P", "P", 2, CAP, vbparams=ALWAYS_ACTIVE)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    tip = fund_chain()

    initial = smart("pq")
    require("empty PQ history reports an error and no made-up feerate",
            "feerate" not in initial and initial.get("errors") == ["Insufficient data or no feerate found"],
            repr(initial))
    require("empty PQ history still reports empty queue context",
            initial["pq"] == {"queueweight": 0, "oldestentryage": 0}, repr(initial))
    initial_raw = rpc("estimaterawfee", 2, 0.95, "pq")
    require("raw PQ history is insufficient instead of substituting relay policy",
            all("feerate" not in initial_raw[horizon] for horizon in ("short", "medium")))
    ok, message = base.rpc_try("P", "estimatesmartfee", 2, "CONSERVATIVE", "unknown")
    require("invalid lane is rejected explicitly", not ok and "Invalid lane parameter" in str(message), str(message))

    tip = build_fee_history(tip)
    check_estimates()
    pq.peers("end", ("U", "P"))

    cap.stop("P")
    cap.start("P", "P", 2, CAP, restart=True, vbparams=ALWAYS_ACTIVE)
    pq.add_peer("P", "U")
    require("restart preserves chain tip", rpc("getbestblockhash") == tip)
    check_estimates(after_restart=True)
    cap.stop("P")
    legacy_reader_case()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if MODE not in ("weight", "count"):
        sys.exit("PQ_CAP must be weight or count")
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
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            base.log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            base.log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
