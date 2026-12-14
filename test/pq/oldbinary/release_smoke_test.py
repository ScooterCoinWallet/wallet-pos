#!/usr/bin/env python3
# Run released-R/PoW interoperability and P-only PQ activation: run.sh --suite mixed --old R --p P --u U ...
"""Smoke the released R node without hiding its stock-regtest PoS cutoff."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pq_softfork_test as pq  # noqa: E402
import pq_cap_test as cap  # noqa: E402
import pq_e2e_test as e2e  # noqa: E402
import oldbinary  # noqa: E402
from test_framework.messages import ToHex  # noqa: E402

base = pq.base
rpc = base.rpc
require = pq.require
log = base.log
VB = f"pqmldsa:1:{pq.MAX_TIME}"


def agree(tip, nodes=("P1", "P2")):
    pq.agree(tip, nodes)


def mine(tag, txs=(), signal=False):
    previous = rpc("P1", "getbestblockhash")
    block = cap.make_block(previous, tag, txs, signal=signal)
    pq.send_block("P1", block)
    agree(block.hash)
    log(f"MINE {tag} height={block.height} hash={block.hash}")
    return block


def record_pow(block_hash, height):
    coinbase = rpc("P1", "getblock", block_hash, 2)["tx"][0]
    out = coinbase["vout"][0]
    coin = (coinbase["txid"], out["n"], round(out["value"] * base.COIN))
    base.stake_heights[coin[:2]] = (height, block_hash)
    cap.POW_COINS.append(coin)


def same_tip(nodes, moment):
    states = {}
    for node in nodes:
        info = rpc(node, "getblockchaininfo")
        states[node] = (info["blocks"], info["bestblockhash"], info["chainwork"])
        log(f"TIP {moment} node={node} height={info['blocks']} hash={info['bestblockhash']} chainwork={info['chainwork']}")
    require(f"{moment}: identical bestblockhash and chainwork", len(set(states.values())) == 1, repr(states))
    return states


def pq_spend():
    oldbinary.enable_pq_wallet("P2", "release-smoke native wallet")
    created = rpc("P2", "getnewpqaddress")
    require("P2 creates the selected synthetic PQ profile", created["pq_profile"] == pq.PROFILE_NAME)
    funding_txid = rpc("P2", "sendtoaddress", created["address"], 2)
    funding_tx = e2e.tx_from_node("P2", funding_txid)
    funding = mine("pq-native-funding-120", (funding_tx,))

    def protected_coin():
        return any(item["txid"] == funding_txid and item.get("pq_protection") == "active"
                   for item in rpc("P2", "listunspent", 1, quiet=True))

    require("P2 wallet indexes the confirmed protected PQ output",
            base.wait_for("P2 protected coin", protected_coin, laps=40, pause=0.25))
    coin = next(item for item in rpc("P2", "listunspent", 1)
                if item["txid"] == funding_txid and item.get("pq_protection") == "active")
    destination = rpc("P1", "getnewaddress", "smoke-classical-destination", "legacy")
    raw = rpc("P2", "createrawtransaction", [{"txid": coin["txid"], "vout": coin["vout"]}], {destination: "0.01"})
    funded = rpc("P2", "fundrawtransaction", raw,
                 {"pq_inputs": "only", "feeRate": "0.0002", "replaceable": False})
    signed = rpc("P2", "signrawtransactionwithwallet", funded["hex"])
    require("native PQ wallet spend signs completely", signed["complete"], repr(signed))
    txid = rpc("P2", "sendrawtransaction", signed["hex"])
    tx = e2e.tx_from_hex(signed["hex"])
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    require("native PQ spend has exact profile/public-key/signature shape",
            len(stack) == 3 and stack[0] == bytes([pq.PROFILE])
            and len(stack[1]) == pq.ACTIVE_PROFILE["pubkey"]
            and len(stack[2]) == pq.ACTIVE_PROFILE["signature"])
    spent = mine("valid-native-pq-spend-121", (tx,))
    require("native PQ spend is confirmed on both P nodes",
            txid in {entry["txid"] for entry in rpc("P1", "getblock", spent.hash, 2)["tx"]}
            and rpc("P2", "gettransaction", txid)["confirmations"] == 1)
    return funding.hash, spent.hash


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("release smoke has loopback only", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("release smoke loopback is up", "<LOOPBACK,UP" in interfaces)
    base.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.CAP = cap.cap_spec("weight")
    cap.MODE = "weight"
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.POW_COINS = []

    e2e.start("P1", "P", 2, vbparams=VB)
    e2e.start("P2", "P", 3, vbparams=VB)
    oldbinary.start("R", ordinal=7)
    pq.add_peer("P2", "P1")
    pq.add_peer("R", "P1")
    pq.peers("start", ("P1", "P2", "R"))
    p_commit = os.environ.get("PQ_P_SOURCE_COMMIT", "")
    require("P receipt carries a full source commit", re.fullmatch(r"[0-9a-f]{40}", p_commit) is not None)
    oldbinary.write_receipt(oldbinary.receipt("R", os.environ["PQ_OLD_DAEMON"]))
    for node in ("P1", "P2"):
        oldbinary.write_receipt(oldbinary.receipt(node, pq.daemon_for("P"), source_commit=p_commit,
                                                  profile=pq.PROFILE_NAME, cap="weight"))
    rpc("P1", "importprivkey", cap.synthetic_wif(), "synthetic-release-smoke", False)

    # R itself produces the first block; P validates it over loopback.
    r_address = rpc("R", "getnewaddress", "synthetic-r-pow", "legacy")
    r_hash, = rpc("R", "generatetoaddress", 1, r_address)
    agree(r_hash, ("P1", "P2", "R"))
    require("R PoW block at height 1 is accepted by P", rpc("P1", "getbestblockhash") == r_hash)
    descriptor = rpc("P1", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    for height in range(2, 7):
        p2_owned = rpc("P2", "getnewaddress", f"synthetic-p2-pow-{height}", "legacy")
        rpc("P1", "generatetoaddress", 1, p2_owned)
    hashes = rpc("P1", "generatetodescriptor", 94, descriptor)
    for height, block_hash in enumerate(hashes, 7):
        record_pow(block_hash, height)
    agree(hashes[-1], ("P1", "P2", "R"))
    maturity_hashes = rpc("P1", "generatetodescriptor", 2, descriptor)
    record_pow(maturity_hashes[0], 102)
    record_pow(maturity_hashes[1], 103)
    agree(maturity_hashes[-1], ("P1", "P2", "R"))
    base.stake_pool = list(cap.POW_COINS)

    # Both wallet directions confirm in the common PoW chain at height 103.
    rpc("P2", "settxfee", 0.0002)
    rpc("R", "settxfee", 0.0002)
    require("P2 wallet catches up to its mature synthetic coinbases",
            base.wait_for("P2 mature wallet", lambda: bool(rpc("P2", "listunspent", 1, quiet=True)), laps=40, pause=0.25))
    p2_coins = rpc("P2", "listunspent", 1)
    r_coins = rpc("R", "listunspent", 1)
    log(f"WALLET-COINS P2={len(p2_coins)} R={len(r_coins)}")
    require("both wallets have mature synthetic coinbases", bool(p2_coins) and bool(r_coins))
    p_address = rpc("P2", "getnewaddress", "synthetic-p-receive", "legacy")
    r_address = rpc("R", "getnewaddress", "synthetic-r-receive", "legacy")
    r_to_p = rpc("R", "sendtoaddress", p_address, 1)
    p_to_r = rpc("P2", "sendtoaddress", r_address, 1)
    relayed = False
    for _ in range(50):
        if {r_to_p, p_to_r}.issubset(set(rpc("P1", "getrawmempool", quiet=True))):
            relayed = True
            break
        base.last_time += 1
        base.set_time(base.last_time)
        time.sleep(0.1)
    require("P1 receives both classical payment directions before mining", relayed)
    payment_hash, = rpc("P1", "generatetodescriptor", 1, descriptor)
    record_pow(payment_hash, 103)
    agree(payment_hash, ("P1", "P2", "R"))
    def wallet_confirmed(node, txid):
        try:
            return rpc(node, "gettransaction", txid, quiet=True)["confirmations"] == 1
        except base.RPCError:
            return False

    for node in ("P2", "R"):
        require(f"{node} confirms R-to-P classical payment",
                base.wait_for(f"{node} R-to-P wallet", lambda: wallet_confirmed(node, r_to_p), laps=40, pause=0.25))
        require(f"{node} confirms P-to-R classical payment",
                base.wait_for(f"{node} P-to-R wallet", lambda: wallet_confirmed(node, p_to_r), laps=40, pause=0.25))
    hashes = rpc("P1", "generatetodescriptor", 7, descriptor)
    for height, block_hash in enumerate(hashes, 104):
        record_pow(block_hash, height)
    agree(hashes[-1], ("P1", "P2", "R"))
    base.stake_pool = list(cap.POW_COINS)
    shared = same_tip(("P1", "P2", "R"), "shared-height-110")
    require("shared chain is exactly at P's PoW cutoff", all(state[0] == 110 for state in shared.values()), repr(shared))
    if os.environ.get("PQ_SMOKE_MUTATION") == "1":
        rpc("R", "invalidateblock", rpc("R", "getblockhash", 1))
        log("MUTATION R invalidated height 1 immediately before same-tip check")
        same_tip(("P1", "R"), "mutated-tip")

    # Stock release regtest has nLastPOWBlock=0x7fffffff. Measure both sides of
    # that cutoff rather than presenting a post-activation R result that does not exist.
    pq.drop_peer("R", "P1")
    r_111, = rpc("R", "generatetoaddress", 1, r_address)
    require("R can build a local PoW block after P's cutoff", rpc("R", "getbestblockhash") == r_111)
    raw_111 = rpc("R", "getblock", r_111, 0)
    p_tip = rpc("P1", "getbestblockhash")
    offset = (base.RUN / "P1/regtest/debug.log").stat().st_size
    ack = base.deliver_block("P1", SimpleNamespace(hex=raw_111))
    _, p_lines = base.debug_tail("P1", offset)
    rejection = "invalid header received" if "invalid header received" in p_lines else "missing rejection"
    require("P rejects R's PoW block at height 111",
            rpc("P1", "getbestblockhash") == p_tip and rejection == "invalid header received",
            ack + "\n" + p_lines[-2000:])
    log(f"R-POW-111 P-REJECTION {rejection}")
    rpc("R", "invalidateblock", r_111)
    require("R returns to the shared height 110", rpc("R", "getbestblockhash") == hashes[-1])
    pq.add_peer("R", "P1")
    first_pos = cap.make_block(hashes[-1], "first-pos-111")
    offset = (base.RUN / "R/regtest/debug.log").stat().st_size
    pq.send_block("P1", first_pos)
    agree(first_pos.hash)
    base.deliver_block("R", first_pos)
    _, r_lines = base.debug_tail("R", offset)
    require("released R rejects the first PoS block under stock regtest rules",
            rpc("R", "getbestblockhash") == hashes[-1] and "bad-proof-of-stake" in r_lines,
            r_lines[-2000:])
    log("RELEASE-LIMIT stock v0.20.1 regtest cannot follow P after height 110; use provenance-matched U for PoS mixed suites")
    pq.peers("R end", ("R",))
    e2e.stop("R")
    base.NODES.pop("R", None)

    # P nodes alone carry the activation and native-PQ portion of the fixture.
    mine("pos-signal-112", signal=True)
    mine("pos-signal-113", signal=True)
    mine("pos-signal-114", signal=True)
    mine("pos-locked-in-115")
    for height in range(116, 120):
        mine(f"pos-locked-in-{height}")
    deployment = rpc("P1", "getblockchaininfo")["softforks"]["pqmldsa"]
    require("P reaches ACTIVE for block 120", deployment["bip9"]["status"] == "active", repr(deployment))
    funding_hash, spend_hash = pq_spend()
    same_tip(("P1", "P2"), "P-only-active-PQ")
    pq.peers("end", ("P1", "P2"))
    summary = {
        "profile": pq.PROFILE_NAME,
        "released_asset": "scootercoin-0.20.1-win64.zip",
        "r_pow_block_accepted": r_hash,
        "r_to_p_confirmed": r_to_p,
        "p_to_r_confirmed": p_to_r,
        "r_pow_111_rejected_by_p": rejection,
        "r_pos_sync_after_110": False,
        "p_pos_activation_tip": rpc("P1", "getbestblockhash"),
        "pq_funding_block": funding_hash,
        "pq_native_spend_block": spend_hash,
        "note": "R coverage ends at height 110; U is the old-node role for post-cutoff mixed suites.",
    }
    (base.RUN / "release-smoke-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    log("RELEASE-SMOKE " + json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")
    pq.set_profile(args.profile)
    base.RUN = Path(os.environ.get("PQ_WORKDIR", Path(__file__).resolve().parent)).resolve() / "run" / args.run_id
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
            status |= oldbinary.shutdown_wine() != 0
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            daemon_count = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True)
            count = int(daemon_count.stdout.strip() or 0) if daemon_count.returncode in (0, 1) else -1
            status |= count != 0
            log(f"leftover daemons tracked by harness: {leftovers}; pgrep={count}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
        sys.exit(status)
