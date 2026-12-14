#!/usr/bin/env python3
# Shared helpers for the post-activation mixed-node suites; loaded by mixed_post_*_test.py.
"""Common receipts, chain comparison, block repair and cleanup for mixed-post tests."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback

import pq_softfork_test as pq
import pq_cap_test as cap
import pq_e2e_test as e2e
import oldbinary.oldbinary as oldbinary
from mixed_pre_common import U_COMMIT, U_SHA256, enable_pq_wallet
from test_framework.messages import (
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    hash256,
    ser_string,
    ser_uint256,
    uint256_from_compact,
)
from test_framework.script import CScript

base = pq.base
rpc = base.rpc
require = pq.require
log = base.log
CASES = {item.strip() for item in os.environ.get("PQ_MIXED_POST_CASE", "").split(",") if item.strip()}


def selected(case):
    """Allow a single named case to be rebuilt and mutation-tested in isolation."""
    return not CASES or case in CASES


def configure(weight=cap.DEFAULT_WEIGHT, count=4, window=24, window_max=48):
    base.NODES.clear()
    base.results.clear()
    base.procs.clear()
    base.stake_pool.clear()
    base.stake_heights.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.MODE = os.environ.get("PQ_CAP", "weight")
    if cap.MODE == "weight":
        cap.CAP = cap.cap_spec("weight", weight=weight)
    else:
        cap.CAP = cap.cap_spec("count", count=count, window=window, window_max=window_max)
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    cap.NATIVE = []
    cap.WRAPPED = []
    cap.CLASSICAL = []
    cap.POW_COINS = []
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("mixed-post namespace contains loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("mixed-post loopback is up", "<LOOPBACK,UP" in interfaces)


def receipt(node, kind, row):
    p_commit = os.environ.get("PQ_P_SOURCE_COMMIT", "")
    require("mixed-post receipts carry a full P source commit",
            re.fullmatch(r"[0-9a-f]{40}", p_commit) is not None)
    if kind == "R":
        launcher = Path(os.environ["PQ_OLD_DAEMON"]).resolve()
        require("mixed-post R launcher cannot be silently replaced by the P daemon",
                launcher != pq.daemon_for("P")
                and oldbinary.sha256(launcher) != oldbinary.sha256(pq.daemon_for("P")))
        item = oldbinary.receipt("R", launcher)
        item["launcher_sha256"] = oldbinary.sha256(launcher)
    else:
        commit = U_COMMIT if kind == "U" else p_commit
        item = oldbinary.receipt(node, pq.daemon_for(kind), source_commit=commit,
                                 profile=pq.PROFILE_NAME, cap=cap.CAP["mode"])
    item["matrix_row"] = row
    item["node"] = node
    item["node_kind"] = kind
    if kind == "U":
        require("mixed-post U binary matches the WP1 provenance build",
                item["binary_sha256"] == U_SHA256, item["binary_sha256"])
        item["provenance"] = "release plus regtest PoW cutoff only; WP1 object/archive provenance"
    oldbinary.write_receipt(item)
    return item


def finish_row(row, roles, summary=None):
    """Write machine-readable evidence only after all checks in a row passed."""
    for node, kind in roles:
        receipt(node, kind, row)
    item = {
        "row": row,
        "outcome": "PASS",
        "profile": pq.PROFILE_NAME,
        "cap": cap.CAP["mode"],
        "checks": len(base.results),
        "roles": [{"node": node, "kind": kind} for node, kind in roles],
        "summary": summary or {},
    }
    with (base.RUN / "mixed-post-rows.jsonl").open("a") as stream:
        stream.write(json.dumps(item, sort_keys=True) + "\n")
    log("MATRIX-ROW " + json.dumps(item, sort_keys=True))


def snapshot(node):
    info = rpc(node, "getblockchaininfo")
    utxo = rpc(node, "gettxoutsetinfo")
    serialized = utxo.get("hash_serialized", utxo.get("hash_serialized_2"))
    require(f"{node} exposes a serialized UTXO digest", serialized is not None, repr(utxo))
    return {
        "height": info["blocks"],
        "tip": info["bestblockhash"],
        "chainwork": info["chainwork"],
        "utxo_hash": serialized,
        "total_amount": str(utxo["total_amount"]),
        "transactions": utxo["transactions"],
        "txouts": utxo["txouts"],
    }


def compare(reference, nodes, moment):
    expected = snapshot(reference)
    rows = {reference: expected}
    for node in nodes:
        rows[node] = snapshot(node)
        require(f"{moment}: {node} has the reference height, tip and chainwork",
                all(rows[node][key] == expected[key] for key in ("height", "tip", "chainwork")),
                repr(rows[node]))
        require(f"{moment}: {node} has the reference UTXO hash and amount",
                rows[node]["utxo_hash"] == expected["utxo_hash"]
                and rows[node]["total_amount"] == expected["total_amount"], repr(rows[node]))
    (base.RUN / f"snapshot-{moment}.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    log(f"SNAPSHOT {moment} " + json.dumps(rows, sort_keys=True))
    return rows


def record_tips(row, moment, nodes=("P", "U")):
    item = {
        "row": row,
        "moment": moment,
        "tips": {node: rpc(node, "getchaintips") for node in nodes},
    }
    with (base.RUN / "reorg-tips.jsonl").open("a") as stream:
        stream.write(json.dumps(item, sort_keys=True) + "\n")
    log("TIPS " + json.dumps(item, sort_keys=True))
    return item


def reject_and_repair(prev, tag, txs, reason, mandatory=False, bad_prepare=None, **block_kwargs):
    """P rejects a hand-built block; U accepts it and then reorgs to valid P stake."""
    record_tips(tag, "before-invalid")
    bad_stake = base.stake_pool.pop(0)
    bad = cap.make_block(prev, tag, txs, kernel=bad_stake, **block_kwargs)
    if bad_prepare is not None:
        bad_prepare(bad)
    pq.send_block("P", bad, "invalid", reason, mandatory=mandatory)
    require(f"{tag}: P retains the last valid tip", rpc("P", "getbestblockhash") == prev)
    pq.send_block("U", bad)
    require(f"{tag}: U temporarily accepts the legacy-valid block",
            rpc("U", "getbestblockhash") == bad.hash)
    record_tips(tag, "after-U-accepts-invalid")
    first = cap.make_block(prev, tag + "-valid-repair-1", kernel=bad_stake)
    pq.send_block("P", first)
    second = cap.make_block(first.hash, tag + "-valid-repair-2")
    pq.send_block("P", second)
    pq.agree(second.hash, ("P", "U"))
    require(f"{tag}: U reorganizes to the valid P branch",
            base.block_status("U", bad.hash) == "valid-fork")
    require(f"{tag}: P retains the invalid marking",
            base.block_status("P", bad.hash) == "invalid")
    record_tips(tag, "after-valid-repair")
    return second.hash, bad.hash


def make_pow_block(node, prev_hash, transactions=()):
    """Solve a PoW block with explicit transactions and a standard witness commitment."""
    previous = rpc(node, "getblockheader", prev_hash)
    height = previous["height"] + 1
    coinbase = CTransaction()
    coinbase.vin.append(CTxIn(COutPoint(0, 0xFFFFFFFF), CScript([height, 0])))
    coinbase.vout.append(CTxOut(0, pq.P2PK))
    transactions = list(transactions)
    if any(not tx.wit.is_null() for tx in transactions):
        reserved = ser_uint256(0)
        coinbase.wit.vtxinwit = [CTxInWitness()]
        coinbase.wit.vtxinwit[0].scriptWitness.stack = [reserved]
    coinbase.rehash()
    block = CBlock()
    block.nVersion = 0x20000000
    block.hashPrevBlock = int(prev_hash, 16)
    block.nTime = max(base.last_time, previous["time"] + 16)
    block.nBits = base.POS_BITS
    block.nNonce = 0
    block.vtx = [coinbase] + transactions
    if any(not tx.wit.is_null() for tx in block.vtx):
        root = block.calc_witness_merkle_root()
        commitment = hash256(ser_uint256(root) + ser_uint256(0))
        coinbase.vout.append(CTxOut(0, b"\x6a\x24\xaa\x21\xa9\xed" + commitment))
        coinbase.rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    target = uint256_from_compact(block.nBits)
    while True:
        header = block.serialize()[:80]
        digest = hashlib.scrypt(header, salt=header, n=1024, r=1, p=1,
                                dklen=32, maxmem=16 * 1024 * 1024)
        if int.from_bytes(digest, "little") <= target:
            break
        block.nNonce += 1
    block.rehash()
    base.last_time = block.nTime
    base.set_time(block.nTime)
    return block


def entrypoint(main):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES),
                        default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN identifier")
    pq.set_profile(args.profile)
    base.RUN = Path(os.environ.get("PQ_WORKDIR", pq.HERE)).resolve() / "run" / args.run_id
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
            daemon_count = subprocess.run(["pgrep", "-xc", "scootercoind"],
                                          capture_output=True, text=True)
            count = int(daemon_count.stdout.strip() or 0) if daemon_count.returncode in (0, 1) else -1
            status |= count != 0
            log(f"leftover daemons tracked by harness: {leftovers}; pgrep={count}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
        sys.exit(status)
