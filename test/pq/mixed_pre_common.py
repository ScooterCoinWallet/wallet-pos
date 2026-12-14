#!/usr/bin/env python3
# Shared fixtures for the pre-ACTIVE mixed-node matrix; run through test/pq/run.sh --suite mixed-pre.
"""Released/old/new node helpers for isolated pre-ACTIVE interoperability tests."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import traceback

import pq_softfork_test as pq
import pq_cap_test as cap
import pq_e2e_test as e2e
import pq_preactive_test as pre
from oldbinary import oldbinary
from test_framework.messages import ToHex

base = pq.base
rpc = base.rpc
require = pq.require
log = base.log

VB_STARTED = f"pqmldsa:1:{pq.MAX_TIME}"
VB_DEFINED = f"pqmldsa:4102444800:{pq.MAX_TIME}"
VB_ALWAYS = "pqmldsa:-1:-1"
U_COMMIT = "72f66387b9282aa4ef6c2e86eeeadcd1b2776445"
U_SHA256 = "36e10dfe3f60cb66d1d79b1131b0faf6fdcbdb1bc82ece61c80e01e814603038"
FEE = 100_000
STAKING_PASSPHRASE = "synthetic-mixed-pre-staking-passphrase"
DEPLOYMENT_ROWS = []
MATRIX_ROWS = []


def reset():
    """Reset all imported fixtures without replacing their chain machinery."""
    base.NODES.clear()
    base.results.clear()
    base.procs.clear()
    base.stake_pool.clear()
    base.stake_heights.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.CAP = cap.cap_spec("weight")
    cap.MODE = "weight"
    cap.FEE = FEE
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    cap.POW_COINS = []
    DEPLOYMENT_ROWS.clear()
    MATRIX_ROWS.clear()
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("mixed-pre namespace contains loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("mixed-pre loopback is up", "<LOOPBACK,UP" in interfaces)


def start(node, kind, ordinal, vbparams=VB_STARTED, staking=False, restart=False, extra_args=()):
    if kind == "R":
        oldbinary.start(node, ordinal=ordinal, restart=restart, staking=staking, extra_args=extra_args)
    else:
        e2e.start(node, kind, ordinal, vbparams=vbparams, staking=staking,
                  restart=restart, extra_args=extra_args)


def stop(node):
    e2e.stop(node)


enable_pq_wallet = oldbinary.enable_pq_wallet


def running():
    return tuple(name for name, process in base.procs.items() if process.poll() is None)


def connect(left, right):
    pq.add_peer(left, right)


def agree(tip, nodes=None):
    selected = tuple(nodes or running())
    pq.agree(tip, selected)


def receipts(suite, roles):
    """Write one exact-binary receipt per node and reject a substituted R launcher."""
    p_commit = os.environ.get("PQ_P_SOURCE_COMMIT", "")
    require("mixed-pre P receipt has a full source commit",
            re.fullmatch(r"[0-9a-f]{40}", p_commit) is not None)
    for node, kind in roles.items():
        receipt_id = f"{suite}-{node}-{kind}"
        if kind == "R":
            launcher = Path(os.environ["PQ_OLD_DAEMON"]).resolve()
            require("R launcher cannot be silently replaced by the P daemon",
                    launcher != pq.daemon_for("P") and oldbinary.sha256(launcher) != oldbinary.sha256(pq.daemon_for("P")))
            row = oldbinary.receipt("R", launcher)
            row["launcher_sha256"] = oldbinary.sha256(launcher)
        elif kind == "U":
            row = oldbinary.receipt("U", pq.daemon_for("U"), source_commit=U_COMMIT,
                                    provenance="release plus regtest PoW cutoff only; WP1 byte-level provenance")
            require("U binary matches the WP1 provenance build", row["binary_sha256"] == U_SHA256,
                    row["binary_sha256"])
        elif kind == "P":
            row = oldbinary.receipt("P", pq.daemon_for("P"), source_commit=p_commit,
                                    profile=pq.PROFILE_NAME, cap="weight")
        else:
            raise ValueError(f"unknown mixed-pre role {kind}")
        row["receipt_id"] = receipt_id
        row["node"] = node
        oldbinary.write_receipt(row)
    record_row(f"{suite}-receipts", "all", sorted(set(roles.values())),
               [f"{suite}-{node}-{kind}" for node, kind in roles.items()])


def record_row(row, state, roles, receipt_ids, outcome="pass", **details):
    item = {"row": row, "state": state, "roles": roles, "outcome": outcome,
            "receipt_ids": receipt_ids, **details}
    MATRIX_ROWS.append(item)
    with (base.RUN / "matrix-rows.jsonl").open("a") as stream:
        stream.write(json.dumps(item, sort_keys=True) + "\n")
    log("MATRIX " + json.dumps(item, sort_keys=True))


def deployment(moment, expected, nodes=None):
    for node in tuple(nodes or running()):
        info = rpc(node, "getblockchaininfo")
        data = info["softforks"].get("pqmldsa")
        status = data["bip9"]["status"] if data else "not-reported"
        kind = base.NODES[node]["label"]
        wanted = expected if kind == "P" else "not-reported"
        row = {"moment": moment, "node": node, "role": kind, "height": info["blocks"],
               "tip": info["bestblockhash"], "status": status,
               "since": data["bip9"]["since"] if data else -1}
        DEPLOYMENT_ROWS.append(row)
        log("DEPLOYMENT " + json.dumps(row, sort_keys=True))
        require(f"{moment}: {node} deployment is {wanted}", status == wanted, repr(row))
        if data:
            profiles = data["pq_profiles"]
            require(f"{moment}: {node} retains only {pq.PROFILE_NAME}",
                    len(profiles) == 1 and profiles[0]["name"] == pq.PROFILE_NAME)
    (base.RUN / "deployment-states.json").write_text(
        json.dumps(DEPLOYMENT_ROWS, indent=2, sort_keys=True) + "\n")


def record_pow_block(node, block_hash, height):
    coinbase = rpc(node, "getblock", block_hash, 2)["tx"][0]
    for output in coinbase["vout"]:
        if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
            coin = (coinbase["txid"], output["n"], round(output["value"] * base.COIN))
            base.stake_heights[coin[:2]] = (height, block_hash)
            cap.POW_COINS.append(coin)


def build_pow(old, patched, target=110):
    """Build a shared PoW chain owned by synthetic wallets and staker keys."""
    require("PoW fixture starts at genesis", rpc(old, "getblockcount") == 0
            and rpc(patched, "getblockcount") == 0)
    require("PoW fixture leaves the five wallet blocks plus synthetic blocks", target >= 6)
    for node in (old, patched):
        rpc(node, "importprivkey", cap.synthetic_wif(), "synthetic-mixed-pre-staker", False)
        rpc(node, "settxfee", 0.0002)
        if base.NODES[node]["label"] != "R":
            rpc(node, "encryptwallet", STAKING_PASSPHRASE)
            rpc(node, "walletpassphrase", STAKING_PASSPHRASE, 3600)
    old_address = rpc(old, "getnewaddress", "synthetic-old-pow", "legacy")
    first, = rpc(old, "generatetoaddress", 1, old_address)
    agree(first)
    for height in range(2, 6):
        address = rpc(patched, "getnewaddress", f"synthetic-p-pow-{height}", "legacy")
        block_hash, = rpc(patched, "generatetoaddress", 1, address)
        agree(block_hash)
    descriptor = rpc(patched, "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc(patched, "generatetodescriptor", target - 5, descriptor)
    for height, block_hash in enumerate(hashes, 6):
        record_pow_block(patched, block_hash, height)
    agree(hashes[-1])
    base.stake_pool = list(cap.POW_COINS)
    require(f"mixed-pre PoW fixture ends at height {target}", rpc(old, "getblockcount") == target
            and rpc(patched, "getblockcount") == target)
    require("mixed-pre PoW fixture has mature synthetic stake", len(cap.POW_COINS) >= 90)
    return hashes[-1]


def extend_pow_to_cutoff(producer):
    descriptor = rpc(producer, "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    count = 110 - rpc(producer, "getblockcount")
    hashes = rpc(producer, "generatetodescriptor", count, descriptor)
    first_height = 111 - count
    for height, block_hash in enumerate(hashes, first_height):
        record_pow_block(producer, block_hash, height)
    base.stake_pool = list(cap.POW_COINS)
    agree(hashes[-1])
    require("shared chain stops exactly at the PoW cutoff", rpc(producer, "getblockcount") == 110)
    return hashes[-1]


def relay_payment(source, destination_owner, peer, label):
    address = rpc(destination_owner, "getnewaddress", label, "legacy")
    txid = rpc(source, "sendtoaddress", address, 1)
    raw = rpc(source, "gettransaction", txid)["hex"]
    require(f"{label}: transaction first seen at {source} reaches {peer}",
            base.relay_wait(txid, peer))
    return {"txid": txid, "hex": raw, "address": address}


def confirm_pow(producer, payment, label, nodes=None):
    descriptor = rpc(producer, "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    block_hash, = rpc(producer, "generatetodescriptor", 1, descriptor)
    height = rpc(producer, "getblockcount")
    record_pow_block(producer, block_hash, height)
    base.stake_pool = list(cap.POW_COINS)
    agree(block_hash, nodes)
    block = rpc(producer, "getblock", block_hash, 2)
    require(f"{label}: {producer} includes the relayed classical transaction",
            payment["txid"] in {tx["txid"] for tx in block["tx"]})
    return block_hash


def ensure_raw(node, raw):
    txid = e2e.tx_from_hex(raw).hash
    if txid in rpc(node, "getrawmempool", quiet=True):
        return txid
    try:
        return rpc(node, "sendrawtransaction", raw)
    except base.RPCError:
        require("wallet restart restored or accepted its pending classical transaction",
                txid in rpc(node, "getrawmempool", quiet=True))
        return txid


def prune_stakes(block_data):
    spent = {(vin["txid"], vin["vout"]) for vin in block_data["tx"][1]["vin"]}
    base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in spent]


def native_stake(node, kind, ordinal, label, expected_signal, raw_txs=(), vbparams=VB_STARTED):
    """Restart exactly one real wallet staker, then return to non-staking validation."""
    parent = rpc(node, "getbestblockhash")
    height = rpc(node, "getblockcount")
    now = max(rpc(node, "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in cap.POW_COINS if base.gettxout(node, coin[0], coin[1]) is not None]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            break
        now += 16
    else:
        raise RuntimeError(f"no native-staker kernel for {node}")
    base.last_time = now
    base.set_time(now)
    stop(node)
    start(node, kind, ordinal, vbparams=vbparams, staking=True, restart=True)
    peers = [other for other in running() if other != node]
    for other in peers:
        connect(node, other)
    for raw in raw_txs:
        ensure_raw(node, raw)
    # A freshly restarted encrypted wallet cannot stake until every candidate is
    # queued. This mirrors pq_staker_mix_test's locked-then-unlocked fixture and
    # prevents an empty first block from winning the race.
    rpc(node, "walletpassphrase", STAKING_PASSPHRASE, 300, True)
    found = base.wait_for(f"{label} native PoS block",
                          lambda: rpc(node, "getblockcount", quiet=True) > height,
                          laps=240, pause=0.25)
    require(f"{label}: {kind} wallet produces a PoS block", found)
    block_hash = rpc(node, "getbestblockhash")
    data = rpc(node, "getblock", block_hash, 2)
    require(f"{label}: native block extends the intended parent", data["previousblockhash"] == parent)
    require(f"{label}: native block is proof of stake", data["flags"] == "proof-of-stake")
    actual_signal = bool(data["version"] & pq.SIGNAL)
    require(f"{label}: {kind} native staker signal={expected_signal}", actual_signal == expected_signal,
            f"version={data['version']:#x}")
    log(f"NATIVE-STAKE label={label} role={kind} height={data['height']} hash={block_hash} "
        f"version={data['version']:#x} signal={str(actual_signal).lower()}")
    for raw in raw_txs:
        txid = e2e.tx_from_hex(raw).hash
        require(f"{label}: native staker confirms {txid[:16]}",
                txid in {tx["txid"] for tx in data["tx"]})
    prune_stakes(data)
    rpc(node, "walletlock")
    agree(block_hash)
    stop(node)
    start(node, kind, ordinal, vbparams=vbparams, restart=True)
    rpc(node, "walletpassphrase", STAKING_PASSPHRASE, 3600)
    for other in running():
        if other != node:
            connect(node, other)
    agree(block_hash)
    return block_hash, data


def hand_built_pos(parent, producer, tag, txs=(), signal=False, nodes=None):
    block = cap.make_block(parent, tag, txs, signal=signal)
    pq.send_block(producer, block)
    agree(block.hash, nodes)
    data = rpc(producer, "getblock", block.hash, 2)
    require(f"{tag}: hand-built signal matches request", bool(data["version"] & pq.SIGNAL) == signal)
    log(f"HAND-BUILT tag={tag} height={block.height} hash={block.hash} "
        f"version={data['version']:#x} signal={str(signal).lower()}")
    return block


def fund_wallet_pq(old, kind, ordinal, address, label, vbparams=VB_STARTED, raw_txs=()):
    """An old wallet creates a PQ output; P refuses its relay but accepts its block."""
    txid = rpc(old, "sendtoaddress", address, 2)
    raw = rpc(old, "gettransaction", txid)["hex"]
    if kind == "R":
        block_hash = confirm_pow(old, {"txid": txid}, label)
    else:
        block_hash, _ = native_stake(old, kind, ordinal, label, False,
                                     raw_txs=tuple(raw_txs) + (raw,), vbparams=vbparams)
    coin = None

    def owned():
        nonlocal coin
        entries = [item for item in rpc("P", "listunspent", 0, quiet=True)
                   if item["txid"] == txid and item.get("address") == address]
        if entries:
            coin = entries[0]
            return True
        return False

    require(f"{label}: P wallet indexes the old-produced unprotected PQ output",
            base.wait_for(f"{label} PQ wallet index", owned, laps=60, pause=0.25))
    require(f"{label}: PQ output is explicitly unprotected", coin.get("pq_protection") == "unprotected",
            repr(coin))
    return coin, block_hash


def old_view(node):
    return {"balance": str(rpc(node, "getwalletinfo")["balance"]),
            "mempool": sorted(rpc(node, "getrawmempool")),
            "tip": rpc(node, "getbestblockhash"), "height": rpc(node, "getblockcount")}


def refusal_paths(old, own_address, external_address, payment=None, pq_coin=None):
    """Exercise every documented pre-ACTIVE wallet/raw/PSBT refusal against P."""
    dummy = [{"txid": "11" * 32, "vout": 0}]
    raw_u = rpc(old, "createrawtransaction", dummy, {external_address: 1})
    psbt_u = rpc(old, "createpsbt", dummy, {external_address: 1})
    psbt_u2 = rpc(old, "createpsbt", [{"txid": "22" * 32, "vout": 1}], {external_address: 1})
    plain = rpc(old, "getnewaddress", "synthetic-refusal-plain", "legacy")
    raw_plain = rpc(old, "createrawtransaction", [], {plain: 1})
    rpc("P", "walletpassphrase", STAKING_PASSPHRASE, 3600)
    wif = rpc("P", "dumpprivkey", rpc("P", "getnewaddress", "synthetic-refusal-key", "legacy"))
    tip = rpc("P", "getbestblockhash")

    pre.refuses("P", "new PQ key", "getnewpqaddress", code=-4)
    pre.refuses("P", "sendtoaddress", "sendtoaddress", own_address, 1, code=-4)
    pre.refuses("P", "sendmany", "sendmany", "", {own_address: 1}, code=-4)
    pre.refuses("P", "legacy PQ spend wrapper", "spendpqoutput", "00" * 32, 0, plain, 0.001,
                code=-4, text="PQ wallet payments require ACTIVE")
    pre.refuses("P", "fundrawtransaction recipient", "fundrawtransaction", raw_u, code=-4)
    pre.refuses("P", "fundrawtransaction change", "fundrawtransaction", raw_plain,
                {"changeAddress": own_address}, code=-4)
    pre.refuses("P", "walletcreatefundedpsbt", "walletcreatefundedpsbt", [], {own_address: 1}, code=-4)
    pre.refuses("P", "signrawtransactionwithwallet", "signrawtransactionwithwallet", raw_u, code=-4)
    pre.refuses("P", "walletprocesspsbt", "walletprocesspsbt", psbt_u, code=-4)
    classical = next(item for item in rpc("P", "listunspent", 1)
                     if item.get("spendable") and not item.get("pq_protection")
                     and item["confirmations"] >= 100 and item["scriptPubKey"] != pq.P2PK.hex())
    pre.refuses("P", "sweepkeyoutputs destination", "sweepkeyoutputs", classical["address"], external_address,
                {"broadcast": False}, code=-4)
    pre.refuses("P", "migratetopq", "migratetopq", {"dry_run": True}, code=-4)
    if payment:
        pre.refuses("P", "bumpfee existing PQ payment", "bumpfee", payment["txid"], code=-4)
        reason = rpc("P", "testmempoolaccept", [payment["hex"]])[0].get("reject-reason")
        require("reloaded PQ payment is refused by the mempool", reason == "pqmldsa-not-active", repr(reason))
        pre.refuses("P", "sendrawtransaction PQ payment", "sendrawtransaction", payment["hex"],
                    code=-26, text="pqmldsa-not-active")

    pre.refuses("P", "createrawtransaction", "createrawtransaction", dummy, {external_address: 1}, code=-8)
    pre.refuses("P", "createpsbt", "createpsbt", dummy, {external_address: 1}, code=-8)
    pre.refuses("P", "converttopsbt", "converttopsbt", raw_u, code=-8)
    pre.refuses("P", "signrawtransactionwithkey", "signrawtransactionwithkey", raw_u, [wif], code=-8)
    pre.refuses("P", "combinerawtransaction", "combinerawtransaction", [raw_u], code=-8)
    pre.refuses("P", "finalizepsbt", "finalizepsbt", psbt_u, code=-8)
    pre.refuses("P", "combinepsbt", "combinepsbt", [psbt_u, psbt_u], code=-8)
    pre.refuses("P", "joinpsbts", "joinpsbts", [psbt_u, psbt_u2], code=-8)
    pre.refuses("P", "utxoupdatepsbt", "utxoupdatepsbt", psbt_u, code=-8)
    analysis = rpc("P", "analyzepsbt", psbt_u)
    require("analyzepsbt reports the common refusal", analysis.get("error") == pre.REFUSAL,
            repr(analysis))
    pre.refuses("P", "generatetoaddress", "generatetoaddress", 0, own_address, code=-8, exact=True)
    script = rpc("P", "getaddressinfo", own_address)["scriptPubKey"]
    descriptor = rpc("P", "getdescriptorinfo", f"raw({script})")["descriptor"]
    pre.refuses("P", "generatetodescriptor", "generatetodescriptor", 0, descriptor, code=-8, exact=True)
    plan = rpc("P", "planpqmigration")
    require("planpqmigration remains read-only", plan["pq_active"] is False
            and plan["side_effect_free"] is True)
    require("refused generate calls leave the tip unchanged", rpc("P", "getbestblockhash") == tip)

    if pq_coin:
        amount = float(pq_coin["amount"]) - 0.001
        inputs = [{"txid": pq_coin["txid"], "vout": pq_coin["vout"]}]
        raw_input = rpc("P", "createrawtransaction", inputs, {plain: amount})
        psbt_input = rpc("P", "createpsbt", inputs, {plain: amount})
        pre.refuses("P", "PQ input raw wallet signer", "signrawtransactionwithwallet", raw_input,
                    code=-4, exact=True)
        pre.refuses("P", "PQ input PSBT wallet signer", "walletprocesspsbt", psbt_input,
                    code=-4, exact=True)
        unsigned = rpc("P", "walletprocesspsbt", psbt_input, False)
        require("PQ input PSBT sign=false remains unsigned", unsigned["complete"] is False)
        theft = base.make_tx([(pq_coin["txid"], pq_coin["vout"], None)],
                             [(round(pq_coin["amount"] * base.COIN) - FEE, pq.P2PK)])
        pre.expect_reason("P", "hand-built PQ spend", theft, "pqmldsa-not-active")
        refuses_send = False
        try:
            rpc("P", "sendrawtransaction", ToHex(theft), quiet=True)
        except base.RPCError as error:
            refuses_send = error.code == -26 and "pqmldsa-not-active" in error.message
        require("P sendrawtransaction refuses a hand-built PQ spend", refuses_send)


def hand_built_output_probe(old, external_address):
    # Build and sign externally through the old wallet so both nodes start from
    # a confirmed UTXO visible to their shared chain. Only P broadcasts nothing.
    coin = next(item for item in rpc(old, "listunspent", 1) if item.get("spendable"))
    raw = rpc(old, "createrawtransaction", [{"txid": coin["txid"], "vout": coin["vout"]}],
              {external_address: 1})
    funded = rpc(old, "fundrawtransaction", raw, {"feeRate": 0.0002})
    signed = rpc(old, "signrawtransactionwithwallet", funded["hex"])
    require("old wallet completely signs the external PQ-output probe", signed["complete"])
    funding = e2e.tx_from_hex(signed["hex"])
    pre.expect_reason("P", "hand-built PQ output", funding, "pqmldsa-not-active")
    pre.expect_reason(old, "old policy control for PQ output", funding, "accepted")
    pre.refuses("P", "hand-built PQ output sender", "sendrawtransaction", ToHex(funding),
                code=-26, text="pqmldsa-not-active")
    require("mempool output probe leaves P and old mempools empty",
            not rpc("P", "getrawmempool") and not rpc(old, "getrawmempool"))
    return funding


def compare_snapshots(reference, nodes, moment):
    expected = e2e.chain_snapshot(reference)
    snapshots = {reference: expected}
    for node in nodes:
        actual = e2e.chain_snapshot(node)
        snapshots[node] = actual
        require(f"{moment}: {node} bestblockhash and chainwork match {reference}",
                actual["tip"] == expected["tip"] and actual["chainwork"] == expected["chainwork"],
                repr(actual))
        require(f"{moment}: {node} serialized UTXO hash and amount match {reference}",
                actual["hash_serialized"] == expected["hash_serialized"]
                and actual["total_amount"] == expected["total_amount"], repr(actual))
    (base.RUN / f"utxo-{moment}.json").write_text(json.dumps(snapshots, indent=2, sort_keys=True) + "\n")
    log(f"UTXO {moment} " + json.dumps(snapshots, sort_keys=True))
    return snapshots


def finish_isolation():
    if running():
        pq.peers("end", running())
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("mixed-pre namespace still contains loopback only at end",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


def run_main(main):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES),
                        default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")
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
                                          capture_output=True, text=True, check=False)
            count = int(daemon_count.stdout.strip() or 0) if daemon_count.returncode in (0, 1) else -1
            status |= count != 0
            log(f"leftover daemons tracked by harness: {leftovers}; pgrep={count}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
        sys.exit(status)
