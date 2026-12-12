#!/usr/bin/env python3
# Run via: PQ_CAP=weight PQ_WORKDIR=WORK python3 -B -u pq_staker_mix_test.py run-01 --profile mldsa65
"""Measure mixed patched/unpatched native stakers on isolated synthetic regtest.

Adds acceptance-matrix items 2 and 5 and the unproven old-staker policy row.
The cap and lane suites retain their independent boundary and CPFP proofs; this
suite combines real wallet stakers, direct U submission, and competing branches.
"""

import argparse
import csv
import os
import re
import secrets
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path
from types import SimpleNamespace

import pq_softfork_test as pq
import pos_softfork_test as base
import pq_cap_test as cap
import pq_lane_miner_test as lane
from test_framework.messages import ToHex, ser_string

HERE = Path(__file__).resolve().parent
MODE = os.environ.get("PQ_CAP", "weight")
NODES = ("U", "P", "Q")
PASSPHRASES = {}
PQ_TXS = {}
STANDARD_CLASSICAL = []
BLOCK_TABLE = None


def require(label, ok, detail=""):
    cap.require(label, ok, detail)


def running():
    return tuple(name for name, process in base.procs.items() if process.poll() is None)


def register(*transactions):
    for tx in transactions:
        PQ_TXS[tx.hash] = tx
    return transactions


def connect_all():
    for node, target in (("U", "P"), ("P", "Q"), ("Q", "U")):
        pq.add_peer(node, target)


def disconnect_all():
    for node in NODES:
        for peer in base.rpc(node, "getpeerinfo"):
            ok, message = base.rpc_try(node, "disconnectnode", peer["addr"])
            require(f"partition disconnect {node} handles an already closed peer",
                    ok or "Node not found" in str(message), str(message))
    require("all three stakers are partitioned",
            base.wait_for("partition", lambda: all(base.rpc(n, "getconnectioncount", quiet=True) == 0
                                                   for n in NODES), laps=40, pause=0.25))


def restart(node, staking=False, connected=True):
    kind = cap.NODES[node]["label"]
    ordinal = cap.NODES[node]["p2p"] - 29300
    cap.stop(node)
    cap.start(node, kind, ordinal, cap.CAP, staking=staking, restart=True)
    if connected:
        connect_all()


def prune_stake_pool(data):
    spent = {(vin["txid"], vin["vout"]) for vin in data["tx"][1]["vin"]}
    base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in spent]


def block_pq_weight(data):
    return sum(cap.weight(PQ_TXS[tx["txid"]]) for tx in data["tx"] if tx["txid"] in PQ_TXS)


def pq_input_only_weight(tx):
    """Weight of only the first native PQ input, excluding the rest of the tx."""
    txin = tx.vin[0]
    base_weight = 4 * (36 + len(ser_string(txin.scriptSig)) + 4)
    witness_weight = 1 + sum(len(ser_string(item)) for item in tx.wit.vtxinwit[0].scriptWitness.stack)
    return base_weight + witness_weight


def record(case, node, block_hash, data=None, note=""):
    if data is None:
        data = base.rpc(node, "getblock", block_hash, 2, quiet=True)
    status = base.block_status(node, block_hash)
    weight = block_pq_weight(data)
    row = {"case": case, "node": node, "height": data["height"], "block": block_hash[:16],
           "status": status, "pq_wu": weight, "transactions": len(data["tx"]) - 2, "note": note}
    new = not BLOCK_TABLE.exists()
    with BLOCK_TABLE.open("a", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(row))
        if new:
            writer.writeheader()
        writer.writerow(row)
    base.log("TABLE " + " ".join(f"{key}={value}" for key, value in row.items()))


def record_all(case, block_hash, note=""):
    for node in NODES:
        record(case, node, block_hash, note=note)


def select_stake_time(node):
    parent = base.rpc(node, "getbestblockhash")
    now = max(base.rpc(node, "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in cap.POW_COINS if base.gettxout(node, coin[0], coin[1]) is not None]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            base.last_time = now
            base.set_time(now)
            return
        now += 16
    raise RuntimeError(f"no synthetic native-staker kernel found for {node}")


def native_stake(node, label, pq_txs=(), classical_txs=(), rejected_pq=(),
                 before_unlock=None, connected=True):
    """Restart one real wallet staker locked, fill it, then unlock staking only."""
    parent = base.rpc(node, "getbestblockhash")
    height = base.rpc(node, "getblockcount")
    select_stake_time(node)
    restart(node, staking=True, connected=connected)
    require(f"{label}: {node} native staker starts with a locked synthetic wallet",
            base.rpc(node, "getwalletinfo").get("unlocked_until", 0) == 0)
    for tx in rejected_pq:
        u_reject(tx, f"{label} direct-to-U")
    for tx in list(pq_txs) + list(classical_txs):
        require(f"{label}: {node} admits queued transaction {tx.hash[:16]}",
                base.rpc(node, "sendrawtransaction", ToHex(tx)) == tx.hash)
    expected = {tx.hash for tx in list(pq_txs) + list(classical_txs)}
    require(f"{label}: every candidate is present before staking unlock",
            expected <= set(base.rpc(node, "getrawmempool")))
    if before_unlock:
        before_unlock()
    base.rpc(node, "walletpassphrase", PASSPHRASES[node], 300, True)
    found = base.wait_for(f"{label} native PoS block",
                          lambda: base.rpc(node, "getblockcount", quiet=True) > height,
                          laps=200, pause=0.25)
    require(f"{label}: {node} wallet staker produces a PoS block", found)
    base.rpc(node, "walletlock")
    block_hash = base.rpc(node, "getbestblockhash")
    data = base.rpc(node, "getblock", block_hash, 2)
    require(f"{label}: {node} block extends the intended parent", data["previousblockhash"] == parent)
    require(f"{label}: {node} block is proof of stake", data["flags"] == "proof-of-stake")
    require(f"{label}: {node} block includes every classical candidate",
            {tx.hash for tx in classical_txs} <= {tx["txid"] for tx in data["tx"]})
    prune_stake_pool(data)
    record(label, node, block_hash, data, note="native-wallet-staker")
    if connected:
        pq.agree(block_hash, NODES)
        require(f"{label}: U and both patched nodes follow the real {node} staker block",
                all(base.rpc(n, "getbestblockhash") == block_hash for n in NODES))
    restart(node, staking=False, connected=connected)
    return block_hash, data


def u_reject(tx, label):
    result = base.rpc("U", "testmempoolaccept", [ToHex(tx)])[0]
    require(f"{label}: U standard policy rejects PQ spend {tx.hash[:16]}",
            not result["allowed"] and "Witness version reserved" in result.get("reject-reason", ""), repr(result))
    ok, message = base.rpc_try("U", "sendrawtransaction", ToHex(tx))
    require(f"{label}: direct sendrawtransaction does not enter U's mempool",
            not ok and tx.hash not in base.rpc("U", "getrawmempool"), str(message))


def send_invalid(node, block, reason):
    """Deliver an invalid block and tolerate an earlier peer-originated rejection."""
    delivery = base.deliver_block(node, block)
    require(f"{node} {block.tag} is invalid", base.block_status(node, block.hash) == "invalid", delivery)
    debug = (base.RUN / node / "regtest" / "debug.log").read_text(errors="replace")
    require(f"{node} {block.tag} reports {reason}",
            any(reason in line and block.hash in line for line in debug.splitlines()))


def p2p_tx_to_u(tx):
    """Deliver a transaction directly to U's loopback peer, ordered by pong."""
    debug = base.RUN / "U" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    peer = base.Peer("U")
    try:
        peer.send("tx", tx.serialize_with_witness())
        nonce = struct.pack("<Q", secrets.randbits(64))
        peer.send("ping", nonce)
        while True:
            command, payload = peer.recv()
            if command == "ping":
                peer.send("pong", payload)
            elif command == "pong" and payload == nonce:
                break
    finally:
        peer.close()
    _, lines = base.debug_tail("U", offset)
    require("case1: U processes a valid PQ spend delivered directly to its P2P peer",
            any(tx.hash in line and "was not accepted" in line and "Witness version reserved" in line
                for line in lines.splitlines()))
    require("case1: peer-delivered PQ spend is absent from U's mempool",
            tx.hash not in base.rpc("U", "getrawmempool"))
    require("case1: U does not relay the rejected peer-delivered PQ spend to Q",
            tx.hash not in base.rpc("Q", "getrawmempool"))


def setup_chain():
    cap.NODES.clear()
    base.results.clear()
    base.procs.clear()
    base.stake_pool.clear()
    base.stake_heights.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    if MODE == "weight":
        cap.CAP = cap.cap_spec("weight", weight=cap.DEFAULT_WEIGHT)
    else:
        # Isolate the per-block N/N+1 and branch behaviour from window history.
        cap.CAP = cap.cap_spec("count", count=2, window=1, window_max=2)
    cap.start("U", "U", 1)
    cap.start("P", "P", 2, cap.CAP)
    cap.start("Q", "P", 3, cap.CAP)
    connect_all()
    pq.peers("start", NODES)
    for node in NODES:
        base.rpc(node, "importprivkey", cap.synthetic_wif(), "synthetic-mixed-staker", False)
        PASSPHRASES[node] = secrets.token_hex(24)
        base.rpc(node, "encryptwallet", PASSPHRASES[node])
    fund, _ = cap.fund_and_activate()
    pq.agree(base.rpc("P", "getbestblockhash"), NODES)
    # The exact-weight consensus fixture needs non-standard OP_RETURN padding.
    # Fund enough ordinary outputs for a separate, standard over-cap mempool.
    change = pq.outpoint(fund, 9100)
    outputs = [(10_000_000, cap.PQ_SCRIPT)] * 160 + [(10_000_000, cap.WRAPPED_SCRIPT)] * 160
    outputs += [(10_000_000, pq.P2PK)] * 20
    outputs.append((change[2] - sum(value for value, _ in outputs) - cap.FEE, pq.P2PK))
    topup = base.make_tx([(change[0], change[1], pq.P2PK)], outputs)
    funded = cap.accept(base.rpc("P", "getbestblockhash"), "staker-mix-standard-pq-topup", (topup,))
    cap.NATIVE.extend(pq.outpoint(topup, index) for index in range(160))
    cap.WRAPPED.extend(pq.outpoint(topup, index) for index in range(160, 320))
    STANDARD_CLASSICAL.extend(pq.outpoint(topup, index) for index in range(320, 340))
    pq.agree(funded.hash, NODES)
    require("both patched validators report ACTIVE after the shared setup",
            all(base.rpc(n, "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"] == "active"
                for n in ("P", "Q")))


def old_staker_policy_case():
    """Measure actual U production after direct valid and over-cap PQ feeds."""
    empty_hash, empty = native_stake("U", "case1-U-empty")
    require("case1: U's empty PoS template becomes a valid two-transaction block",
            len(empty["tx"]) == 2)
    record_all("case1-U-empty", empty_hash, note="all-nodes-accepted")
    empty_p_hash, empty_p = native_stake("P", "case5-P-empty")
    require("case5: patched staker's empty PoS template becomes a valid block",
            len(empty_p["tx"]) == 2)
    record_all("case5-P-empty", empty_p_hash, note="all-nodes-accepted")

    native = register(cap.signed_spend(cap.NATIVE.pop(0)))[0]
    wrapped = register(cap.signed_spend(cap.WRAPPED.pop(0), "wrapped"))[0]
    u_reject(native, "case1 native direct")
    u_reject(wrapped, "case1 wrapped direct")
    p2p_tx_to_u(native)
    require("case1: U rejects a valid PQ spend received from a peer as well as RPC",
            native.hash not in base.rpc("U", "getrawmempool"))

    if MODE == "weight":
        reference = cap.signed_spend(cap.NATIVE[0])
        count = cap.DEFAULT_WEIGHT // cap.weight(reference) + 1
        over = list(register(*[cap.signed_spend(cap.NATIVE.pop(0)) for _ in range(count)]))
        require("case1: direct U fixture exceeds 400000 PQ-WU using only standard transactions",
                all(len(tx.vout) == 1 for tx in over) and
                sum(cap.weight(tx) for tx in over) > cap.DEFAULT_WEIGHT,
                f"count={len(over)} weight={sum(cap.weight(tx) for tx in over)}")
    else:
        over = list(register(*[cap.signed_spend(cap.NATIVE.pop(0)) for _ in range(cap.CAP["count_limit"] + 1)]))
        require("case1: direct U fixture exceeds the per-block PQ count", len(over) > cap.CAP["count_limit"])
    for tx in over:
        u_reject(tx, "case1 over-cap direct")

    classical = [lane.classical_spend(STANDARD_CLASSICAL.pop(0), 1000) for _ in range(3)]
    filled_hash, filled = native_stake("U", "case1-U-filled-classical", classical_txs=classical,
                                       rejected_pq=[wrapped] + over)
    selected = {tx["txid"] for tx in filled["tx"]}
    require("case1: U's real staker includes classical traffic but no directly fed PQ spend",
            {tx.hash for tx in classical} <= selected and not ({tx.hash for tx in [native, wrapped] + over} & selected))
    require("case1: U's standard-policy block has zero PQ-WU", block_pq_weight(filled) == 0)
    require("case1: no U staker block violates patched consensus",
            all(base.block_status(n, filled_hash) == "active" for n in NODES))
    record_all("case1-U-filled-classical", filled_hash, note="all-nodes-accepted")
    return over


def boundary_case():
    """Exact cap accepted; one unit over rejected by P/Q, taken by U, then reorged."""
    tip = base.rpc("P", "getbestblockhash")
    if MODE == "weight":
        exact_txs = list(register(cap.take_target("native", cap.DEFAULT_WEIGHT)))
        over_txs = list(register(cap.take_target("native", cap.DEFAULT_WEIGHT + 1)))
        require("case2: exact and over-cap fixtures are mixed whole transactions",
                all(len(tx.vin) > 1 for tx in exact_txs + over_txs))
        require("case2: exact boundary is 400000 WU and over boundary is 400001 WU",
                cap.weight(exact_txs[0]) == 400000 and cap.weight(over_txs[0]) == 400001,
                f"exact={cap.weight(exact_txs[0])} over={cap.weight(over_txs[0])}")
        require("case2: PQ-input-only accounting would not reject the mixed over-cap transaction",
                pq_input_only_weight(over_txs[0]) <= cap.DEFAULT_WEIGHT and cap.weight(over_txs[0]) > cap.DEFAULT_WEIGHT,
                f"whole={cap.weight(over_txs[0])} pq-input-only={pq_input_only_weight(over_txs[0])}")
        reason = "bad-pqcap-weight"
        label = "400000/400001"
    else:
        exact_txs = list(register(*[cap.signed_spend(cap.NATIVE.pop(0))
                                    for _ in range(cap.CAP["count_limit"])]))
        over_txs = list(register(*[cap.signed_spend(cap.NATIVE.pop(0))
                                   for _ in range(cap.CAP["count_limit"] + 1)]))
        reason = "bad-pqcap-count"
        label = "N=2/N+1"
    exact = cap.make_block(tip, f"case2-{MODE}-exact-{label}", exact_txs)
    for node in NODES:
        pq.send_block(node, exact)
        record("case2-exact", node, exact.hash, note="exact-cap")
    pq.agree(exact.hash, NODES)

    bad_stake = base.stake_pool.pop(0)
    bad = cap.make_block(exact.hash, f"case2-{MODE}-one-over-{label}", over_txs, kernel=bad_stake)
    for node in ("P", "Q"):
        send_invalid(node, bad, reason)
        record("case2-one-over", node, bad.hash, note=reason)
    pq.send_block("U", bad)
    record("case2-one-over", "U", bad.hash, note="U-legacy-accepts")
    require("case2: U temporarily takes the over-cap branch while P/Q retain exact-cap tip",
            base.rpc("U", "getbestblockhash") == bad.hash and
            base.rpc("P", "getbestblockhash") == exact.hash and
            base.rpc("Q", "getbestblockhash") == exact.hash)

    repair1 = cap.make_block(exact.hash, "case2-patched-repair-1", kernel=bad_stake)
    pq.send_block("P", repair1)
    pq.agree(repair1.hash, ("P", "Q"))
    repair2 = cap.make_block(repair1.hash, "case2-patched-repair-2")
    pq.send_block("Q", repair2)
    pq.agree(repair2.hash, NODES)
    require("case2: U reorgs away from the over-cap block to upgraded stake",
            base.block_status("U", bad.hash) == "valid-fork")
    require("case2: both patched nodes retain invalid marking on the over-cap block",
            all(base.block_status(n, bad.hash) == "invalid" for n in ("P", "Q")))
    record_all("case2-one-over-after-reorg", bad.hash, note="upgraded-stake-wins")
    record_all("case2-repair-tip", repair2.hash, note="all-nodes-converged")


def patched_template_case(policy_over):
    """Fill a real patched staker past the cap with priority and classical traffic."""
    if MODE == "weight":
        candidates = list(policy_over)
        extra = register(cap.signed_spend(cap.NATIVE.pop(0)))[0]
        relayed = register(cap.signed_spend(cap.WRAPPED.pop(0), "wrapped"))[0]
        candidates += [extra, relayed]
    else:
        candidates = list(policy_over)
        relayed = register(cap.signed_spend(cap.WRAPPED.pop(0), "wrapped"))[0]
        candidates.append(relayed)
    classical = [lane.classical_spend(STANDARD_CLASSICAL.pop(0), fee)
                 for fee in (300, 1000, 300)]
    observations = {}

    def fill_and_check_template():
        for tx in candidates:
            require("case5: patched staker admits direct candidate", base.rpc("P", "sendrawtransaction", ToHex(tx)) == tx.hash)
        for index, tx in enumerate(candidates):
            require("case5: prioritisetransaction applies a synthetic priority delta",
                    base.rpc("P", "prioritisetransaction", tx.hash, 0, 1_000_000_000 - index * 1_000_000) is True)
        template = base.rpc("P", "getblocktemplate", {"rules": ["segwit", "pqmldsa"]})
        selected = {entry["txid"] for entry in template["transactions"]}
        selected_pq = selected & {tx.hash for tx in candidates}
        selected_weight = sum(cap.weight(tx) for tx in candidates if tx.hash in selected_pq)
        observations["selected"] = selected
        observations["pq_weight"] = selected_weight
        require("case5: filled PoS template is available and extends the current tip",
                template["previousblockhash"] == base.rpc("P", "getbestblockhash"))
        if MODE == "weight":
            largest = max(cap.weight(tx) for tx in candidates)
            require("case5: filled PoS template contains a nonempty PQ package", selected_pq)
            require("case5: filled PoS template stays at or below 400000 PQ-WU", selected_weight <= 400000,
                    f"weight={selected_weight}")
            require("case5: prioritised standard PQ traffic fills the available weight lane",
                    selected_weight + largest > 400000,
                    f"selected={selected_weight} next={largest}")
            require("case5: every excess PQ candidate remains outside the template",
                    len(selected_pq) < len(candidates),
                    f"selected={len(selected_pq)} candidates={len(candidates)}")
        else:
            require("case5: filled count-mode PoS template stays at or below N=2",
                    0 < len(selected_pq) <= cap.CAP["count_limit"], f"count={len(selected_pq)}")
            require("case5: count-mode template leaves excess PQ unselected", len(selected_pq) < len(candidates))
        require("case5: low- and high-fee classical transactions are not starved",
                {tx.hash for tx in classical} <= selected)

    block_hash, data = native_stake("P", "case5-P-filled-prioritised", classical_txs=classical,
                                    before_unlock=fill_and_check_template)
    selected = {tx["txid"] for tx in data["tx"][2:]}
    weight = block_pq_weight(data)
    base.log(f"case5 template txids={len(observations['selected'])} actual txids={len(selected)} "
             f"template_pq_wu={observations['pq_weight']} actual_pq_wu={weight}")
    require("case5: real patched PoS block uses a nonempty valid package from the direct mempool",
            bool(selected & {tx.hash for tx in candidates}) and
            selected <= {tx.hash for tx in candidates + classical},
            f"missing={sorted(observations['selected'] - selected)}")
    if MODE == "weight":
        require("case5: real patched PoS block stays at or below 400000 PQ-WU", 0 < weight <= 400000, f"weight={weight}")
    else:
        require("case5: real patched count-mode PoS block stays at or below N=2",
                len(selected & {tx.hash for tx in candidates}) <= cap.CAP["count_limit"])
    require("case5: classical transactions are confirmed by the filled patched staker",
            {tx.hash for tx in classical} <= selected)
    record_all("case5-P-filled-prioritised", block_hash, note="all-nodes-accepted")


def competing_branches_case():
    """Two patched wallet stakers and U produce distinct tips on a common parent."""
    disconnect_all()
    common = base.rpc("P", "getbestblockhash")
    common_height = base.rpc("P", "getblockcount")
    require("case4: every branch starts at the same post-boundary parent",
            all(base.rpc(n, "getbestblockhash") == common for n in NODES))
    if MODE == "weight":
        branch_pq = list(register(*[cap.signed_spend(cap.NATIVE.pop(0)) for _ in range(2)]))
    else:
        branch_pq = list(register(*[cap.signed_spend(cap.NATIVE.pop(0))
                                    for _ in range(cap.CAP["count_limit"])]))
    branch_classical = lane.classical_spend(STANDARD_CLASSICAL.pop(0), 1000)

    p_hash, p_data = native_stake("P", "case4-P-branch", pq_txs=branch_pq, connected=False)
    p_tip, p_tip_data = native_stake("P", "case4-P-winning-extension", connected=False)
    q_hash, q_data = native_stake("Q", "case4-Q-branch", pq_txs=branch_pq, connected=False)
    u_hash, u_data = native_stake("U", "case4-U-branch", classical_txs=[branch_classical],
                                  rejected_pq=branch_pq, connected=False)
    require("case4: two patched stakers and U produced three distinct competing tips",
            len({p_tip, q_hash, u_hash}) == 3)
    require("case4: the patched winning branch has more chainwork than either one-block branch",
            base.rpc("P", "getblockcount") == common_height + 2 and
            base.rpc("Q", "getblockcount") == common_height + 1 and
            base.rpc("U", "getblockcount") == common_height + 1)
    require("case4: both patched branch blocks contain their valid PQ package",
            all({tx.hash for tx in branch_pq} <= {tx["txid"] for tx in data["tx"]}
                for data in (p_data, q_data)))
    require("case4: U's competing staker block is classical and valid under old rules",
            branch_classical.hash in {tx["txid"] for tx in u_data["tx"]} and block_pq_weight(u_data) == 0)

    connect_all()
    pq.agree(p_tip, NODES)
    require("case4: all nodes converge on the valid branch with most chainwork",
            all(base.rpc(n, "getbestblockhash") == p_tip for n in NODES))
    # A winning-tip announcement does not guarantee that every peer has already
    # requested both losing blocks. Deliver their full bodies before comparing
    # validation status; headers-only is not a consensus rejection.
    for origin, block_hash in (("Q", q_hash), ("U", u_hash)):
        raw = base.rpc(origin, "getblock", block_hash, 0)
        for node in NODES:
            delivery = base.deliver_block(node, SimpleNamespace(hex=raw))
            require(f"case4: {origin} losing branch body is processed by {node}",
                    delivery == "processed (pong received)", delivery)
    for label, block_hash, data in (("P", p_hash, p_data), ("P-extension", p_tip, p_tip_data),
                                    ("Q", q_hash, q_data), ("U", u_hash, u_data)):
        for node in NODES:
            record(f"case4-{label}-final", node, block_hash, data, note="post-convergence")
    require("case4: U retains both losing branches without marking either invalid",
            base.block_status("U", q_hash) in ("valid-fork", "valid-headers", "headers-only") and
            base.block_status("U", u_hash) == "valid-fork",
            f"Q={base.block_status('U', q_hash)} U={base.block_status('U', u_hash)}")
    require("case4: no node marks Q's valid patched branch invalid",
            all(base.block_status(n, q_hash) in ("valid-fork", "valid-headers", "headers-only") for n in NODES))
    require("case4: no node stays on U's or Q's shorter branch",
            all(base.rpc(n, "getblockheader", q_hash)["confirmations"] < 0 and
                base.rpc(n, "getblockheader", u_hash)["confirmations"] < 0 for n in NODES))
    states = {(base.rpc(n, "getblockchaininfo")["blocks"], base.rpc(n, "getblockchaininfo")["bestblockhash"],
               base.rpc(n, "getblockchaininfo")["chainwork"]) for n in NODES}
    require("case4: final height, tip and chainwork are identical on U/P/Q", len(states) == 1)
    require("STOP RULE: U follows every valid patched and unpatched block in the branch matrix",
            base.block_status("U", p_tip) == "active" and
            base.block_status("U", q_hash) in ("valid-fork", "valid-headers", "headers-only") and
            base.block_status("U", u_hash) == "valid-fork")


def main():
    global BLOCK_TABLE
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("staker mix namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    BLOCK_TABLE = base.RUN / "block-status.csv"
    setup_chain()
    policy_over = old_staker_policy_case()
    boundary_case()
    patched_template_case(policy_over)
    competing_branches_case()
    pq.peers("end", NODES)
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("staker mix namespace still has loopback only at exit",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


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
