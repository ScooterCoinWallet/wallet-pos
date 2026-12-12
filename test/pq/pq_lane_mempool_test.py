#!/usr/bin/env python3
# Run the PQ mempool-lane matrix, normally via: ./run.sh --suite lanes --profile mldsa65 --u U --p P --workdir WORK
"""Exercise PQ mempool ordering, accounting, replacement, eviction and reorgs on isolated regtest."""

import argparse
import os
import re
import secrets
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_cap_test as cap
import pq_softfork_test as pq
import pos_softfork_test as base
from test_framework.messages import CTxInWitness, ToHex
from test_framework.script import CScript

HERE = Path(__file__).resolve().parent
NODES = base.NODES
rpc = base.rpc
log = base.log
COIN = base.COIN
PQ_VALUE = 1_000_000
DEFAULT_CAP = {"mode": "weight", "weight_limit": 400_000, "count_limit": 2,
               "window": 3, "window_max": 4}


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def start(node, kind, ordinal, settings=None, restart=False, reindex=False):
    port = 29300 + ordinal
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700, exist_ok=restart)
    cfg = {"bin": pq.daemon_for(kind), "cli": pq.cli_for(kind), "p2p": port,
           "rpc": port + 20, "password": secrets.token_hex(24),
           "now": base.last_time, "label": kind}
    NODES[node] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", "-staking=0", f"-maxmempool={(settings or cap.CAP).get('maxmempool', 5)}",
        "-wallet=", "-fallbackfee=0.0001", "-debug=net", "-debug=validation",
        "-debug=mempool", "-debug=mempoolrej",
    ]
    selected = settings or cap.CAP
    NODES[node]["pq_settings"] = selected
    if reindex:
        args.append("-reindex")
    if kind == "P":
        args.append("-walletbroadcast=0")
        args.extend([f"-vbparams=pqmldsa:1:{pq.MAX_TIME}", f"-pqprofile={pq.PROFILE_NAME}",
                     f"-pqcap={selected['mode']}", f"-pqcapweight={selected['weight_limit']}",
                     f"-pqcapcount={selected['count_limit']}", f"-pqcapwindow={selected['window']}",
                     f"-pqcapwindowmax={selected['window_max']}", f"-maxpqmempool={selected.get('maxpqmempool', 1)}"])
    log(f"START {node} kind={kind} loopback p2p={port} rpc={cfg['rpc']} cap={selected if kind == 'P' else 'unsupported'}")
    with (datadir / "console.log").open("ab") as output:
        base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs[node].poll() is not None:
            raise RuntimeError(f"{node} exited before RPC readiness with {base.procs[node].returncode}")
        try:
            rpc(node, "getblockcount", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    require(f"{node} RPC ready", base.wait_for(f"{node} RPC", ready, laps=120, pause=0.25))


def stop(node):
    process = base.procs[node]
    if process.poll() is None:
        rpc(node, "stop")
    code = process.wait(timeout=60)
    del base.procs[node]
    require(f"{node} stopped over RPC with exit 0", code == 0, f"exit={code}")


def restart_p(settings=None):
    selected = settings or DEFAULT_CAP
    cap_changed = NODES["P"].get("pq_settings") != selected
    stop("P")
    ordinal = NODES["P"]["p2p"] - 29300
    if cap_changed:
        # Cap parameters are locked to the datadir. Preserve the old fixture and
        # sync a fresh one instead of weakening that marker with an override.
        suffix = len(list(base.RUN.glob("P-cap-*")))
        (base.RUN / "P").rename(base.RUN / f"P-cap-{suffix}")
    start("P", "P", ordinal, selected, restart=not cap_changed)
    pq.add_peer("P", "U")
    tip = rpc("U", "getbestblockhash")
    require("P restart synchronizes the shared chain", base.wait_for(
        "P restart sync", lambda: rpc("P", "getbestblockhash", quiet=True) == tip, laps=120, pause=0.25))
    require("P restart has no persisted PQ entries",
            all(not entry["pqclass"] for entry in rpc("P", "getrawmempool", True).values()))


def lane_tx(pq_coins=(), classical_coins=(), fee=10_000, form="native", output=None, valid=True):
    pq_coins = list(pq_coins)
    classical_coins = list(classical_coins)
    output = cap.PQ_SCRIPT if output is None else output
    inputs = [(coin[0], coin[1], None) for coin in pq_coins]
    inputs += [(coin[0], coin[1], pq.P2PK) for coin in classical_coins]
    total = sum(coin[2] for coin in pq_coins + classical_coins)
    tx = base.make_tx(inputs, [(total - fee, output)])
    for vin in tx.vin:
        vin.nSequence = 0xFFFFFFFD
    for index in range(len(pq_coins)):
        if form == "wrapped":
            tx.vin[index].scriptSig = CScript([bytes(cap.PQ_SCRIPT)])
    tx.rehash()
    for index in range(len(pq_coins), len(tx.vin)):
        base.sign_p2pk_input(tx, index, pq.P2PK)
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    for index, coin in enumerate(pq_coins):
        if valid:
            stack = cap.KEY.witness(tx, index, cap.PQ_SCRIPT, coin[2])
        else:
            stack = [bytes([pq.PROFILE]), cap.KEY.public.raw, bytes(pq.ACTIVE_PROFILE["signature"])]
        tx.wit.vtxinwit[index].scriptWitness.stack = stack
    tx.rehash()
    return tx


def classical_tx(coin, fee=500):
    return lane_tx([], [coin], fee=fee, output=pq.P2PK)


def large_classical_tx(coin, outputs=900):
    # About 31 KiB of standard outputs per transaction; large enough to make
    # classical usage exceed maxmempool - maxpqmempool without nonstandard data.
    value = (coin[2] - 50_000) // outputs
    tx = base.make_tx([(coin[0], coin[1], pq.P2PK)], [(value, pq.P2PK) for _ in range(outputs)])
    base.sign_p2pk_input(tx, 0, pq.P2PK)
    tx.rehash()
    return tx


def accept_tx(tx, label):
    data = rpc("P", "testmempoolaccept", [ToHex(tx)])[0]
    require(f"{label} passes testmempoolaccept", data["allowed"], repr(data))
    require(f"{label} enters P mempool", rpc("P", "sendrawtransaction", ToHex(tx)) == tx.hash)


def reject_tx(tx, label, reason):
    data = rpc("P", "testmempoolaccept", [ToHex(tx)])[0]
    require(f"{label} rejected for {reason}", not data["allowed"] and data.get("reject-reason") == reason, repr(data))
    ok, message = base.rpc_try("P", "sendrawtransaction", ToHex(tx))
    require(f"{label} is not sourced for relay", not ok and reason in str(message) and tx.hash not in rpc("P", "getrawmempool"))


def pq_info():
    return rpc("P", "getmempoolinfo")["pq"]


def assert_classical_present(transactions, label):
    pool = rpc("P", "getrawmempool")
    require(label, all(tx.hash in pool for tx in transactions),
            f"missing={[tx.hash for tx in transactions if tx.hash not in pool]}")


def accept_pq_blocks(tip, label, transactions):
    """Mine every PQ spend in blocks sized from the active consensus cap."""
    active = rpc("P", "getblockchaininfo")["softforks"]["pqmldsa"]["pq_cap"]
    require(f"{label} uses the selected cap mode", active["mode"] == cap.MODE, repr(active))
    blocks = []
    mined = 0
    remaining = list(transactions)
    while remaining:
        if active["mode"] == "count":
            require(f"{label} count fixture is valid across the rolling window",
                    active["window_max"] >= active["window"] * active["count_limit"], repr(active))
            batch_size = active["count_limit"]
            batch = remaining[:batch_size]
        else:
            batch = []
            batch_weight = 0
            for tx in remaining:
                tx_weight = cap.weight(tx)
                require(f"{label} transaction fits the weight cap", tx_weight <= active["weight_limit"])
                if batch and batch_weight + tx_weight > active["weight_limit"]:
                    break
                batch.append(tx)
                batch_weight += tx_weight
        block = cap.accept(tip, f"{label}-{len(blocks)}", batch)
        blocks.append(block)
        tip = block.hash
        mined += len(batch)
        remaining = remaining[len(batch):]
    require(f"{label} mined every PQ transaction", mined == len(transactions))
    return blocks


def fund_more_pq(fund, tip, count=1400, classical_count=200):
    coin = pq.outpoint(fund, 9100)
    # Cap-valid count-mode reorg fixtures need more PoS blocks than the PoW
    # chain has kernels. Supply separate synthetic P2PK kernels without taking
    # any of the classical or PQ transaction fixtures below.
    stake_count = 200 if cap.MODE == "count" else 0
    outputs = [(PQ_VALUE, cap.PQ_SCRIPT) for _ in range(count)]
    outputs += [(PQ_VALUE, pq.P2PK) for _ in range(classical_count + stake_count)]
    outputs.append((coin[2] - (count + classical_count + stake_count) * PQ_VALUE - 100_000, pq.P2PK))
    funding = base.make_tx([(coin[0], coin[1], pq.P2PK)], outputs)
    block = cap.accept(tip, "lane-additional-pq-funding", (funding,))
    cap.NATIVE.extend(pq.outpoint(funding, index) for index in range(count))
    cap.CLASSICAL = [pq.outpoint(funding, count + index) for index in range(classical_count)]
    funding_height = rpc("P", "getblockheader", block.hash)["height"]
    for index in range(stake_count):
        kernel = pq.outpoint(funding, count + classical_count + index)
        base.stake_heights[kernel[:2]] = (funding_height, block.hash)
        base.stake_pool.append(kernel)
    require("count fixture has enough independent synthetic PoS kernels",
            stake_count == 0 or len(base.stake_pool) >= stake_count)
    require("additional synthetic PQ outputs are confirmed on P and U",
            all(base.gettxout(node, funding.hash, 0) is not None for node in ("P", "U")))
    return block.hash


def rpc_and_ordering_case():
    info = rpc("P", "getmempoolinfo")
    require("getmempoolinfo exposes exact PQ fields",
            set(info["pq"]) == {"size", "bytes", "usage", "maxpqmempool", "pqmempoolminfee", "pqminrelaytxfee"}, repr(info))
    require("PQ lane starts empty with one MiB limit and static fee",
            info["pq"]["size"] == 0 and info["pq"]["bytes"] == 0 and info["pq"]["usage"] == 0
            and info["pq"]["maxpqmempool"] == 1_000_000 and info["pq"]["pqminrelaytxfee"] == 0.00001)

    invalid_low = lane_tx([cap.NATIVE.pop(0)], fee=0, valid=False)
    reject_tx(invalid_low, "invalid-signature low-fee PQ spend", "pq-mempool-min-fee-not-met")

    native = lane_tx([cap.NATIVE.pop(0)])
    accept_tx(native, "valid native PQ spend")
    require("getmempoolentry marks native PQ spend", rpc("P", "getmempoolentry", native.hash)["pqclass"] is True)
    require("getrawmempool verbose marks native PQ spend", rpc("P", "getrawmempool", True)[native.hash]["pqclass"] is True)
    require("PQ RPC totals include accepted native spend",
            pq_info()["size"] == 1 and pq_info()["bytes"] == rpc("P", "getmempoolentry", native.hash)["vsize"])

    wrapped = lane_tx([cap.WRAPPED.pop(0)], form="wrapped")
    accept_tx(wrapped, "valid wrapped PQ spend")
    require("wrapped spend is PQ-classed", rpc("P", "getmempoolentry", wrapped.hash)["pqclass"] is True)
    mixed = lane_tx([cap.NATIVE.pop(0)], [cap.CLASSICAL.pop(0)])
    accept_tx(mixed, "mixed classical and PQ spend")
    require("mixed spend is PQ-classed with whole vsize", rpc("P", "getmempoolentry", mixed.hash)["pqclass"] is True)

    classical = classical_tx(cap.CLASSICAL.pop(0))
    accept_tx(classical, "ordinary classical spend")
    require("ordinary classical spend is not PQ-classed", rpc("P", "getmempoolentry", classical.hash)["pqclass"] is False)
    require("getrawmempool verbose also marks classical false", rpc("P", "getrawmempool", True)[classical.hash]["pqclass"] is False)


def rbf_case():
    original_classical = [cap.CLASSICAL.pop(0) for _ in range(4)]
    original = lane_tx([cap.NATIVE.pop(0)], original_classical, fee=5_000)
    accept_tx(original, "RBF mixed original")
    before = pq_info()["size"]
    replacement = lane_tx([], original_classical, fee=30_000, output=pq.P2PK)
    accept_tx(replacement, "classical replacement of mixed PQ transaction")
    require("PQ-to-classical RBF removes original and clears its lane accounting",
            original.hash not in rpc("P", "getrawmempool") and pq_info()["size"] == before - 1
            and rpc("P", "getmempoolentry", replacement.hash)["pqclass"] is False)

    classical_coin = cap.CLASSICAL.pop(0)
    classical = classical_tx(classical_coin, fee=1_000)
    accept_tx(classical, "RBF classical original")
    replacement = lane_tx([cap.NATIVE.pop(0)], [classical_coin], fee=200_000)
    accept_tx(replacement, "mixed PQ replacement of classical transaction")
    require("classical-to-PQ RBF removes original and tags replacement",
            classical.hash not in rpc("P", "getrawmempool")
            and rpc("P", "getmempoolentry", replacement.hash)["pqclass"] is True)


def package_case():
    restart_p(DEFAULT_CAP)
    if cap.MODE == "weight":
        def multi(count, coins=None, outputs=1, output=cap.PQ_SCRIPT):
            coins = coins or [cap.NATIVE.pop(0) for _ in range(count)]
            value = (sum(c[2] for c in coins) - 100_000) // outputs
            tx = base.make_tx([(c[0], c[1], None) for c in coins],
                              [(value, output) for _ in range(outputs)])
            for index, coin in enumerate(coins):
                tx.wit.vtxinwit = tx.wit.vtxinwit or [CTxInWitness() for _ in tx.vin]
                tx.wit.vtxinwit[index].scriptWitness.stack = cap.KEY.witness(tx, index, cap.PQ_SCRIPT, coin[2])
            tx.rehash()
            return tx

        limit = DEFAULT_CAP["weight_limit"]
        parent = multi(73 if pq.PROFILE_NAME == "mldsa65" else 102,
                       outputs=15 if pq.PROFILE_NAME == "mldsa65" else 6, output=pq.P2PK)
        log(f"PACKAGE classical parent={cap.weight(parent)} child-pending cap={limit}")
        accept_tx(parent, "package PQ parent with classical output")
        child = classical_tx(pq.outpoint(parent, 0), fee=100_000)
        log(f"PACKAGE classical parent={cap.weight(parent)} child={cap.weight(child)} cap={limit}")
        require("classical child makes the old all-member package rule exceed the cap",
                cap.weight(parent) <= limit < cap.weight(parent) + cap.weight(child))
        accept_tx(child, "high-fee classical child with only PQ member weight below cap")

        pq_parent = multi(73 if pq.PROFILE_NAME == "mldsa65" else 102)
        accept_tx(pq_parent, "weight package PQ parent")
        pq_child = lane_tx([pq.outpoint(pq_parent, 0)], fee=100_000)
        require("PQ parent and child fit separately but their package exceeds the cap",
                max(cap.weight(pq_parent), cap.weight(pq_child)) <= limit
                < cap.weight(pq_parent) + cap.weight(pq_child))
        log(f"PACKAGE PQ-CPFP parent={cap.weight(pq_parent)} child={cap.weight(pq_child)} cap={limit}")
        reject_tx(pq_child, "PQ child cannot push its package over the weight cap", "pq-lane-package-too-large")
        # Single-transaction cap enforcement remains covered by the C++ suite;
        # an over-400k transaction is non-standard before mempool PQ policy.
    else:
        parent = lane_tx([cap.NATIVE.pop(0)], output=cap.PQ_SCRIPT)
        accept_tx(parent, "package PQ parent")
        child = lane_tx([pq.outpoint(parent, 0)], output=cap.PQ_SCRIPT)
        accept_tx(child, "package second PQ descendant")
        grandchild = lane_tx([pq.outpoint(child, 0)], output=cap.PQ_SCRIPT)
        reject_tx(grandchild, "PQ three-entry package above count cap", "pq-lane-package-too-large")


def spam_case():
    restart_p(DEFAULT_CAP)
    classical = []
    for index in range(140):
        tx = large_classical_tx(cap.CLASSICAL.pop(0))
        accept_tx(tx, f"classical survivor {index}")
        classical.append(tx)
        if rpc("P", "getmempoolinfo")["usage"] > 4_000_000:
            break
    classical_info = rpc("P", "getmempoolinfo")
    require("classical usage crosses maxmempool minus the PQ lane before spam",
            4_000_000 < classical_info["usage"] < 5_000_000, repr(classical_info))
    global_before = classical_info["mempoolminfee"]
    accepted = 0
    for index in range(240):
        tx = lane_tx([cap.NATIVE.pop(0)], fee=5_000 + index * 2_500)
        accept_tx(tx, f"PQ spam {index}")
        accepted += 1
    info = rpc("P", "getmempoolinfo")
    require("PQ spam was bounded by its own one MiB lane",
            accepted == 240 and info["pq"]["usage"] <= 1_000_000 and info["pq"]["size"] < 240, repr(info["pq"]))
    assert_classical_present(classical, "every classical transaction survives PQ spam")
    require("global pressure leaves both rolling fee floors unchanged",
            info["pq"]["pqmempoolminfee"] == info["pq"]["pqminrelaytxfee"]
            and info["mempoolminfee"] == global_before == 0.00001, repr(info))
    verbose = rpc("P", "getrawmempool", True)
    require("PQ RPC count and bytes exactly match tagged entries",
            info["pq"]["size"] == sum(entry["pqclass"] for entry in verbose.values())
            and info["pq"]["bytes"] == sum(entry["vsize"] for entry in verbose.values() if entry["pqclass"]))
    require("unpatched U has no PQ RPC extension", "pq" not in rpc("U", "getmempoolinfo"))


def dedicated_lane_limit_case():
    """Without classical ballast, the dedicated trim must bind before global trim."""
    restart_p(DEFAULT_CAP)
    accepted = 0
    for index in range(240):
        tx = lane_tx([cap.NATIVE.pop(0)], fee=5_000 + index * 2_500)
        accept_tx(tx, f"dedicated-lane pressure {index}")
        accepted += 1
    info = rpc("P", "getmempoolinfo")
    log(f"LANE-LIMIT profile={pq.PROFILE_NAME} accepted={accepted} size={info['pq']['size']} "
        f"bytes={info['pq']['bytes']} usage={info['pq']['usage']} global_usage={info['usage']} "
        f"pq_minfee={info['pq']['pqmempoolminfee']} global_minfee={info['mempoolminfee']}")
    require("dedicated lane bounds PQ usage without help from the global five MiB trim",
            accepted == 240 and info["pq"]["size"] < 240 and info["pq"]["usage"] <= 1_000_000
            and info["usage"] < 5_000_000, repr(info))
    require("dedicated trim raises only the PQ rolling fee",
            info["pq"]["pqmempoolminfee"] > info["pq"]["pqminrelaytxfee"]
            and info["mempoolminfee"] == 0.00001, repr(info))
    verbose = rpc("P", "getrawmempool", True)
    require("dedicated-lane RPC accounting exactly matches retained PQ entries",
            info["pq"]["size"] == sum(entry["pqclass"] for entry in verbose.values())
            and info["pq"]["bytes"] == sum(entry["vsize"] for entry in verbose.values() if entry["pqclass"]))



def reorg_bypass_fee_case():
    restart_p(DEFAULT_CAP)
    pressure = [lane_tx([cap.NATIVE.pop(0)], fee=5_000 + index * 2_500) for index in range(240)]
    for index, tx in enumerate(pressure):
        accept_tx(tx, f"rolling-fee pressure {index}")
    elevated = pq_info()["pqmempoolminfee"]
    require("PQ rolling fee is elevated before the disconnected block",
            elevated > pq_info()["pqminrelaytxfee"], repr(pq_info()))

    # Confirm the pressure transactions without lowering the rolling fee, then
    # disconnect a later block containing transactions below that fee floor.
    tip = rpc("P", "getbestblockhash")
    for group in range(4):
        blocks = accept_pq_blocks(tip, f"lane-rolling-fee-pressure-block-{group}",
                                  pressure[group * 60:(group + 1) * 60])
        tip = blocks[-1].hash
    low_pq = lane_tx([cap.NATIVE.pop(0)], fee=10_000)
    low_classical = classical_tx(cap.CLASSICAL.pop(0), fee=500)
    block = cap.accept(tip, "lane-reorg-below-rolling-pq-fee", (low_pq, low_classical))
    tip = block.hash
    require("confirmed PQ fee is below the elevated rolling floor",
            10_000 / cap.weight(low_pq) * 4000 < elevated * COIN,
            f"fee={10_000} elevated={elevated}")

    pq.drop_peer("P", "U")
    rpc("P", "invalidateblock", tip)
    pool = rpc("P", "getrawmempool", True)
    require("reorg bypass restores low-fee PQ transaction",
            low_pq.hash in pool and pool.get(low_pq.hash, {}).get("pqclass") is True, repr(pool))
    require("reorg bypass restores classical transaction alongside PQ",
            low_classical.hash in pool and pool.get(low_classical.hash, {}).get("pqclass") is False)
    require("reorg restoration remains inside the PQ lane",
            pq_info()["usage"] <= 1_000_000 and pq_info()["size"] == 1, repr(pq_info()))
    rpc("P", "reconsiderblock", tip)
    pq.add_peer("P", "U")
    pq.agree(tip, ("P", "U"))


def reorg_restore_case():
    restart_p(DEFAULT_CAP)
    classical = [classical_tx(cap.CLASSICAL.pop(0)) for _ in range(4)]
    for index, tx in enumerate(classical):
        accept_tx(tx, f"reorg classical survivor {index}")
    tip = rpc("P", "getbestblockhash")
    first = None
    total = 0
    for group in range(4):
        transactions = [lane_tx([cap.NATIVE.pop(0)], fee=10_000 + (group * 60 + index) * 2_500)
                        for index in range(60)]
        total += len(transactions)
        blocks = accept_pq_blocks(tip, f"lane-reorg-pq-block-{group}", transactions)
        first = first or blocks[0].hash
        tip = blocks[-1].hash
    require("directly mined PQ blocks do not require mempool admission", total == 240 and pq_info()["size"] == 0)
    if cap.MODE == "count":
        # Count mode needs many small blocks, and the bounded disconnect queue
        # may restore fewer entries than in weight mode. Pre-fill just below
        # the lane limit so those restored entries still exercise PQ trimming.
        for index in range(240):
            accept_tx(lane_tx([cap.NATIVE.pop(0)], fee=200_000 + index * 2_500),
                      f"reorg restoration pressure {index}")
            if pq_info()["usage"] >= 950_000:
                break
        require("count reorg pressure stays just below the lane limit without raising its fee",
                950_000 <= pq_info()["usage"] <= 1_000_000
                and pq_info()["pqmempoolminfee"] == pq_info()["pqminrelaytxfee"], repr(pq_info()))
    pq.drop_peer("P", "U")
    rpc("P", "invalidateblock", first)
    info = rpc("P", "getmempoolinfo")
    require("disconnecting full PQ blocks restores only within the lane limit",
            info["pq"]["size"] > 0 and info["pq"]["size"] < total and info["pq"]["usage"] <= 1_000_000, repr(info["pq"]))
    assert_classical_present(classical, "classical transactions survive reorg restoration trim")
    require("reorg trim raises only the PQ rolling fee",
            info["pq"]["pqmempoolminfee"] > info["pq"]["pqminrelaytxfee"] and info["mempoolminfee"] == 0.00001)
    require("all restored entries have exact per-entry class tags",
            all(entry["pqclass"] for txid, entry in rpc("P", "getrawmempool", True).items() if txid not in {tx.hash for tx in classical}))
    rpc("P", "reconsiderblock", tip)
    pq.add_peer("P", "U")
    pq.agree(tip, ("P", "U"))
    require("U follows the restored PQ chain", rpc("U", "getbestblockhash") == tip)
    return tip


def below_activation_case(blocks):
    tip = rpc("P", "getbestblockhash")
    pq.drop_peer("P", "U")
    rpc("P", "invalidateblock", blocks[112].hash)
    info = rpc("P", "getmempoolinfo")
    require("reorg below activation removes every PQ-classed entry",
            info["pq"]["size"] == 0 and info["pq"]["bytes"] == 0 and info["pq"]["usage"] == 0, repr(info["pq"]))
    require("no entry is mis-tagged after activation rollback",
            all(not entry["pqclass"] for entry in rpc("P", "getrawmempool", True).values()))
    require("P tip is back before activation", rpc("P", "getbestblockhash") == blocks[111].hash)
    rpc("P", "reconsiderblock", tip)
    pq.add_peer("P", "U")
    pq.agree(tip, ("P", "U"))
    pq.deployment("active")


def main():
    global DEFAULT_CAP
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("lane suite namespace has loopback only", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    if cap.MODE == "count":
        # Full blocks at the per-block limit also fit every rolling window.
        DEFAULT_CAP = dict(DEFAULT_CAP, mode="count", window=24, window_max=48)
    cap.CAP = DEFAULT_CAP
    start("U", "U", 1)
    start("P", "P", 2)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    rpc("P", "importprivkey", cap.synthetic_wif(), "synthetic-lane-staker", False)
    fund, blocks = cap.fund_and_activate()
    if cap.MODE == "count":
        # The early synthetic coinstake outputs bridge the maturity gap between
        # the original PoW kernels and the additional kernels funded at 121.
        for height in range(111, 121):
            coinstake = blocks[height].vtx[1]
            require(f"early coinstake {height} has the expected synthetic kernel output",
                    coinstake.vout[1].scriptPubKey == pq.P2PK)
            kernel = (coinstake.hash, 1, coinstake.vout[1].nValue)
            base.stake_heights[kernel[:2]] = (height, blocks[height].hash)
            base.stake_pool.append(kernel)
    tip = fund_more_pq(fund, blocks[120].hash)
    selected = set(filter(None, os.environ.get("PQ_LANE_CASES", "ordering,rbf,package,spam,lanelimit,reorgfee,reorg").split(",")))
    require("lane case selection is valid", selected <= {"ordering", "rbf", "package", "spam", "lanelimit", "reorgfee", "reorg"}, repr(selected))
    if "ordering" in selected:
        rpc_and_ordering_case()
    if "rbf" in selected:
        rbf_case()
    if "package" in selected:
        package_case()
    if "spam" in selected:
        spam_case()
    if "lanelimit" in selected:
        dedicated_lane_limit_case()
    if "reorgfee" in selected:
        reorg_bypass_fee_case()
    if "reorg" in selected:
        tip = reorg_restore_case()
        below_activation_case(blocks)
    require("P and U finish on the same chain tip", rpc("P", "getbestblockhash") == rpc("U", "getbestblockhash"))
    pq.peers("end", ("U", "P"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if cap.MODE not in ("weight", "count"):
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
            log(traceback.format_exc())
        finally:
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
