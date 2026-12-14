#!/usr/bin/env python3
# Run the combined activation/reorg/sync/wallet scenario with the same run-01 --profile arguments as the other PQ suites.
"""End-to-end PQ activation, exact-cap staking, activation reorg, fresh sync and encrypted restore."""

import argparse
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

import pq_softfork_test as pq
import pq_cap_test as cap
import pq_preactive_test as pre
import pq_wallet_test as wallet
import pq_migration_test as migration
from test_framework.messages import CTransaction, CTxOut, FromHex, ToHex
from test_framework.script import CScript, LegacySignatureHash, OP_RETURN, SIGHASH_NONE

base = pq.base
rpc = base.rpc
require = pq.require
log = base.log
NODES = base.NODES
COIN = base.COIN
VB = f"pqmldsa:1:{pq.MAX_TIME}"
VB_ALWAYS = "pqmldsa:-1:-1"
PASSPHRASE = "synthetic-pq-e2e-passphrase"
CAP_WEIGHT = 400_000
FEE = 100_000

ORIGINAL = {}
ORIGINAL_RAW = {}
ORIGINAL_KERNELS = {}
DEPLOYMENT_ROWS = []
RECOUNT_ROWS = []
DISCONNECTED_PQ = set()
PURE_CLASSICAL = []
MIGRATION_TXIDS = set()


def rpc_error(node, code, method, *params):
    try:
        result = rpc(node, method, *params, quiet=True)
    except base.RPCError as error:
        require(f"{node} {method} returns RPC code {code}", error.code == code,
                f"actual={error.code} message={error.message!r}")
        return error.message
    require(f"{node} {method} is refused with RPC code {code}", False, repr(result))
    return ""


def start(node, kind, ordinal, vbparams=VB, staking=False, restart=False, backup=None, extra_args=()):
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700, exist_ok=restart)
    wallets = datadir / "regtest" / "wallets"
    wallets.mkdir(mode=0o700, parents=True, exist_ok=True)
    if backup:
        shutil.copyfile(backup, wallets / "wallet.dat")
    cfg = {"bin": pq.daemon_for(kind), "cli": pq.cli_for(kind),
           "p2p": 29700 + ordinal, "rpc": 29720 + ordinal,
           "password": secrets.token_hex(24), "now": base.last_time, "label": kind}
    NODES[node] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        f"-bind=127.0.0.1:{cfg['p2p']}", f"-port={cfg['p2p']}",
        "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}",
        "-par=1", "-txindex=1", "-persistmempool=0", "-printtoconsole=0",
        f"-mocktime={base.last_time}", f"-staking={int(staking)}", "-wallet=",
        "-fallbackfee=0.0001", "-debug=net", "-debug=validation", "-debug=mempool",
        "-debug=mempoolrej", "-debug=coinstake",
    ]
    if staking:
        args.append("-walletbroadcast=0")
    args.extend(extra_args)
    if kind == "P":
        args.extend([f"-vbparams={vbparams}", f"-pqprofile={pq.PROFILE_NAME}",
                     "-pqcap=weight", f"-pqcapweight={CAP_WEIGHT}"])
    log(f"START {node} kind={kind} loopback p2p={cfg['p2p']} rpc={cfg['rpc']} "
        f"staking={int(staking)} vbparams={vbparams if kind == 'P' else 'unsupported'}")
    with (datadir / "console.log").open("ab") as output:
        base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs[node].poll() is not None:
            raise RuntimeError(f"{node} exited before RPC readiness with {base.procs[node].returncode}")
        try:
            rpc(node, "getwalletinfo", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    require(f"{node} wallet RPC ready", base.wait_for(f"{node} RPC", ready, laps=240, pause=0.25))
    if kind == "P":
        pq.enable_pq_wallet(node)
    if kind == "P" and vbparams != VB_ALWAYS:
        info = rpc(node, "getblockchaininfo")["softforks"]["pqmldsa"]
        require(f"{node} uses default weight cap", info["pq_cap"]["mode"] == "weight"
                and info["pq_cap"]["weight_limit"] == CAP_WEIGHT, repr(info["pq_cap"]))


def stop(node):
    wallet.stop(node)
    NODES.pop(node, None)


def unlock(node="P2"):
    rpc(node, "walletpassphrase", PASSPHRASE, 3600)


def running():
    return tuple(name for name, process in base.procs.items() if process.poll() is None)


def agree(tip, nodes=("P1", "P2", "U1")):
    pq.agree(tip, tuple(node for node in nodes if node in running()))


def record_deployment(moment, expected=None, nodes=("P1", "P2", "U1")):
    for node in nodes:
        info = rpc(node, "getblockchaininfo")
        deployment = info["softforks"].get("pqmldsa")
        status = deployment["bip9"]["status"] if deployment else "not-reported"
        since = deployment["bip9"]["since"] if deployment else -1
        row = {"moment": moment, "node": node, "height": info["blocks"],
               "tip": info["bestblockhash"], "status": status, "since": since}
        DEPLOYMENT_ROWS.append(row)
        log("DEPLOYMENT " + json.dumps(row, sort_keys=True))
        if expected is not None:
            wanted = "not-reported" if node.startswith("U") else expected
            require(f"{moment}: {node} deployment is {wanted}", status == wanted, repr(row))
        if deployment:
            profiles = deployment["pq_profiles"]
            require(f"{moment}: {node} keeps profile {pq.PROFILE_NAME}",
                    len(profiles) == 1 and profiles[0]["name"] == pq.PROFILE_NAME)


def write_deployment_table():
    path = base.RUN / "deployment-states.json"
    path.write_text(json.dumps(DEPLOYMENT_ROWS, indent=2, sort_keys=True) + "\n")
    lines = ["moment\tnode\theight\tstatus\tsince\ttip"]
    lines += [f"{r['moment']}\t{r['node']}\t{r['height']}\t{r['status']}\t{r['since']}\t{r['tip']}"
              for r in DEPLOYMENT_ROWS]
    (base.RUN / "deployment-states.tsv").write_text("\n".join(lines) + "\n")


def tx_from_hex(raw):
    tx = FromHex(CTransaction(), raw)
    tx.rehash()
    return tx


def tx_from_node(node, txid):
    try:
        raw = rpc(node, "getrawtransaction", txid, quiet=True)
    except base.RPCError:
        raw = rpc(node, "gettransaction", txid)["hex"]
    return tx_from_hex(raw)


def wallet_transaction(node, tx):
    signed = rpc(node, "signrawtransactionwithwallet", ToHex(tx))
    require(f"{node} synthetic wallet fixture signs completely", signed["complete"], repr(signed))
    txid = rpc(node, "sendrawtransaction", signed["hex"])
    return txid, tx_from_hex(signed["hex"])


def mempool_transactions(node):
    pending = {txid: rpc(node, "getrawtransaction", txid, True) for txid in rpc(node, "getrawmempool")}
    ordered = []
    while pending:
        ready = [txid for txid, tx in pending.items()
                 if all(vin["txid"] not in pending for vin in tx["vin"])]
        require("mempool repair has a topological order", bool(ready), repr(list(pending)))
        for txid in sorted(ready):
            ordered.append(tx_from_hex(pending[txid]["hex"]))
            del pending[txid]
    return ordered


def record_original(block=None, node="P1", block_hash=None):
    if block is not None:
        height = block.height
        block_hash = block.hash
        ORIGINAL[height] = block
        ORIGINAL_KERNELS[height] = block.stake
        ORIGINAL_RAW[height] = block.hex
        return
    height = rpc(node, "getblockheader", block_hash)["height"]
    ORIGINAL_RAW[height] = rpc(node, "getblock", block_hash, 0)
    data = rpc(node, "getblock", block_hash, 2)
    stake = data["tx"][1]
    vin = stake["vin"][0]
    previous = rpc(node, "getrawtransaction", vin["txid"], True)
    amount = round(Decimal(str(previous["vout"][vin["vout"]]["value"])) * COIN)
    ORIGINAL_KERNELS[height] = (vin["txid"], vin["vout"], amount)
    for out in stake["vout"][1:]:
        coin = (stake["txid"], out["n"], round(Decimal(str(out["value"])) * COIN))
        base.stake_heights[coin[:2]] = (height, block_hash)


def mine_original(tag, txs=(), signal=False, kernel=None):
    height = rpc("P1", "getblockcount") + 1
    block = cap.make_block(rpc("P1", "getbestblockhash"), tag, txs, signal=signal, kernel=kernel)
    log(f"STAKE original tag={tag} height={block.height} txid={block.stake[0]} vout={block.stake[1]}")
    pq.send_block("P1", block)
    agree(block.hash)
    record_original(block)
    require(f"original {tag} has expected height", block.height == height)
    return block


def mine_final(tag, txs=(), signal=False, kernel=None):
    log(f"FINAL BLOCK {tag} transactions={[tx.hash for tx in txs]}")
    block = cap.make_block(rpc("B", "getbestblockhash"), tag, txs, signal=signal, kernel=kernel)
    pq.send_block("B", block)
    agree(block.hash, ("P1", "P2", "U1", "B"))
    return block


def native_cap_block(exact, transactions):
    """Fill the real P1 wallet staker, then return to deterministic hand-built PoS."""
    parent = rpc("P1", "getbestblockhash")
    start_height = rpc("P1", "getblockcount")
    now = max(rpc("P1", "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in cap.POW_COINS if base.gettxout("P1", coin[0], coin[1]) is not None]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            break
        now += 16
    else:
        raise RuntimeError("no synthetic native-staker kernel found")
    base.last_time = now
    base.set_time(now)
    stop("P1")
    start("P1", "P", 2, staking=True, restart=True)
    pq.add_peer("P1", "U1")
    for tx in [exact] + transactions:
        accepted = rpc("P1", "testmempoolaccept", [ToHex(tx)])[0]
        require(f"native staker testmempoolaccept {tx.hash[:16]}", accepted["allowed"], repr(accepted))
        require(f"native staker admits exact-cap/classical transaction {tx.hash[:16]}",
                rpc("P1", "sendrawtransaction", ToHex(tx)) == tx.hash)
    found = None
    for poll in range(160):
        if poll and poll % 4 == 0:
            current_parent = rpc("P1", "getbestblockhash")
            current_time = max(rpc("P1", "getblockheader", current_parent)["time"], base.last_time) // 16 * 16 + 16
            available = [coin for coin in cap.POW_COINS if base.gettxout("P1", coin[0], coin[1]) is not None]
            for _ in range(120):
                if any(base.kernel_ok(current_parent, current_time, coin) for coin in available):
                    break
                current_time += 16
            base.last_time = current_time
            base.set_time(current_time)
        tip = rpc("P1", "getbestblockhash")
        data = rpc("P1", "getblock", tip, 2)
        if exact.hash in {tx["txid"] for tx in data["tx"]}:
            found = data
            break
        time.sleep(0.25)
    require("P1 real wallet staker confirms the exact-cap transaction", found is not None)
    final_height = rpc("P1", "getblockcount")
    final_tip = rpc("P1", "getbestblockhash")
    for height in range(start_height + 1, final_height + 1):
        block_hash = rpc("P1", "getblockhash", height)
        record_original(node="P1", block_hash=block_hash)
    native_tip = final_tip
    stop("P1")
    spent = set()
    for height in range(start_height + 1, final_height + 1):
        data = rpc("U1", "getblock", rpc("U1", "getblockhash", height), 2)
        spent.update((vin["txid"], vin["vout"]) for vin in data["tx"][1]["vin"])
    base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in spent]
    start("P1", "P", 2, restart=True)
    pq.add_peer("P1", "U1")
    agree(native_tip)
    base.stake_pool = [coin for coin in cap.POW_COINS if base.gettxout("P1", coin[0], coin[1]) is not None]
    return found


def take_standard_exact(target):
    """Exact-weight native spend with signed standard P2PK inputs and outputs."""
    max_inputs = min(len(cap.CLASSICAL), 1200)
    guess = max(0, min(max_inputs, (target - 6000) // 465))
    for empty in (False, True):
        for count in range(max(0, guess - 16), min(max_inputs, guess + 16) + 1):
            candidate = cap.signed_spend(cap.NATIVE[0], "native", cap.CLASSICAL[:count],
                                         classical_empty_item=empty, classical_output=False, dummy=True)
            # Largest ordinary DER signature plus sighash and its one-byte push.
            # Real signatures are no heavier, leaving room for exact adjustment.
            for vin in candidate.vin[1:]:
                vin.scriptSig = CScript([bytes(73)])
            candidate.rehash()
            base_weight = independent_weight(ToHex(candidate))
            if base_weight == target:
                shape = (count, empty)
                break
            found = any(base_weight + cap.output_weight(CScript([OP_RETURN, bytes([pad & 0xFF]) * pad])) == target
                        for pad in range(601))
            if found:
                shape = (count, empty)
                break
        else:
            continue
        break
    else:
        raise RuntimeError("cannot construct a standard exact-cap transaction")
    used, empty = shape
    coin = cap.NATIVE.pop(0)
    result = cap.signed_spend(coin, "native", cap.CLASSICAL[:used], pad=0,
                              classical_empty_item=empty, classical_output=False)
    for index in range(1, len(result.vin)):
        sighash, error = LegacySignatureHash(pq.P2PK, result, index, SIGHASH_NONE)
        assert error is None
        result.vin[index].scriptSig = CScript([base.KEY.sign_ecdsa(sighash) + bytes([SIGHASH_NONE])])
    result.rehash()
    delta = target - independent_weight(ToHex(result))
    extra_outputs, remainder = divmod(delta, 176)
    require("standard signature adjustment is nonnegative and four-WU aligned",
            delta >= 0 and remainder % 4 == 0 and remainder // 4 <= 80,
            f"delta={delta} outputs={extra_outputs} remainder={remainder}")
    for _ in range(extra_outputs):
        result.vout[0].nValue -= 1_000
        result.vout.append(CTxOut(1_000, pq.P2PK))
    pad = remainder // 4
    result.vout[1].scriptPubKey = CScript([OP_RETURN, bytes([pad & 0xFF]) * pad])
    pq.set_witness(result, 0, cap.KEY.witness(result, 0, cap.PQ_SCRIPT, coin[2]))
    result.rehash()
    del cap.CLASSICAL[:used]
    require("standard exact staker fixture is 400000 WU", independent_weight(ToHex(result)) == target)
    log(f"EXACT STANDARD inputs={used + 1} op_return_pad={pad} extra_p2pk_outputs={extra_outputs}")
    return result


def wallet_spend(node, inputs, mode):
    destination = rpc("U1", "getnewaddress", "e2e-pq-recipient", "legacy")
    raw = rpc(node, "createrawtransaction",
              [{"txid": txid, "vout": vout} for txid, vout in inputs], {destination: "0.01"})
    funded = rpc(node, "fundrawtransaction", raw,
                 {"pq_inputs": mode, "feeRate": "0.0002", "replaceable": False})
    signed = rpc(node, "signrawtransactionwithwallet", funded["hex"])
    require(f"{node} {mode} wallet spend signs all inputs", signed["complete"], repr(signed))
    txid = rpc(node, "sendrawtransaction", signed["hex"])
    decoded = rpc(node, "decoderawtransaction", signed["hex"])
    require(f"{node} {mode} spend retains explicit multi-input selection",
            {vin["txid"] for vin in decoded["vin"]} == {txid for txid, _ in inputs})
    entry = rpc(node, "getmempoolentry", txid)
    require(f"{node} {mode} spend is wholly PQ-classed",
            entry["pqclass"] is True and funded["pq_class"] is True and funded["fee_lane"] == "pq")
    changes = [out["n"] for out in decoded["vout"] if out["scriptPubKey"]["hex"].startswith("5120")]
    require(f"{node} {mode} spend creates fresh PQ change", len(changes) == 1, repr(decoded["vout"]))
    listed = rpc(node, "listunspent", 0)
    change = next(item for item in listed if item["txid"] == txid and item["vout"] == changes[0])
    require(f"{node} {mode} change is protected and wallet-owned",
            change["spendable"] and change.get("pq_protection") == "active")
    return txid, tx_from_hex(signed["hex"])


def independent_weight(raw):
    tx = tx_from_hex(raw)
    return 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())


def native_pq(script_hex):
    script = bytes.fromhex(script_hex)
    return len(script) == 34 and script[:2] == b"\x51\x20"


def wrapped_pq(spk_hex, script_sig_hex):
    outer = bytes.fromhex(spk_hex)
    sig = bytes.fromhex(script_sig_hex)
    return (len(outer) == 23 and outer[:2] == b"\xa9\x14" and outer[-1:] == b"\x87"
            and len(sig) == 35 and sig[0] == 34 and native_pq(sig[1:].hex()))


def block_recount(node, block_hash, cache):
    data = rpc(node, "getblock", block_hash, 2)
    pos = data["flags"] == "proof-of-stake"
    total = 0
    pq_ids = []
    classical_ids = []
    for index, tx in enumerate(data["tx"]):
        if index == 0 or (pos and index == 1):
            continue
        is_pq = False
        for vin in tx["vin"]:
            previd = vin["txid"]
            if previd not in cache:
                cache[previd] = rpc(node, "getrawtransaction", previd, True)["vout"]
            prev = cache[previd][vin["vout"]]
            spk = prev["scriptPubKey"]["hex"]
            sig = vin.get("scriptSig", {}).get("hex", "")
            if native_pq(spk) or wrapped_pq(spk, sig):
                is_pq = True
        raw = tx.get("hex") or rpc(node, "getrawtransaction", tx["txid"])
        weight = independent_weight(raw)
        require(f"independent weight agrees with RPC at {block_hash[:12]} {tx['txid'][:12]}",
                weight == tx["weight"], f"python={weight} rpc={tx['weight']}")
        if is_pq:
            total += weight
            pq_ids.append(tx["txid"])
        else:
            classical_ids.append(tx["txid"])
    return {"height": data["height"], "hash": block_hash, "weight": total,
            "pq": pq_ids, "classical": classical_ids}


def recount_branch(node, hashes, active_from, branch):
    cache = {}
    rows = []
    for block_hash in hashes:
        row = block_recount(node, block_hash, cache)
        row["branch"] = branch
        row["active"] = row["height"] >= active_from
        row["node"] = node
        if row["active"]:
            require(f"{node} {branch} block {row['height']} is at or below 400000 PQ-WU",
                    row["weight"] <= CAP_WEIGHT, repr(row))
        rows.append(row)
        RECOUNT_ROWS.append(row)
        log(f"RECOUNT node={node} branch={branch} height={row['height']} active={row['active']} "
            f"pq_wu={row['weight']} pq_tx={len(row['pq'])} classical_tx={len(row['classical'])} hash={block_hash}")
    return rows


def preactive_paths(own_address, external, funded=False, payment_hex=None):
    raw_u = rpc("U1", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}], {external: 1})
    psbt_u = rpc("U1", "createpsbt", [{"txid": "11" * 32, "vout": 0}], {external: 1})
    psbt_u2 = rpc("U1", "createpsbt", [{"txid": "22" * 32, "vout": 1}], {external: 1})
    plain = rpc("U1", "getnewaddress", "", "legacy")
    raw_plain = rpc("U1", "createrawtransaction", [], {plain: 1})
    wif = rpc("P2", "dumpprivkey", rpc("P2", "getnewaddress", "e2e-refusal-key", "legacy"))
    pre.refuses("P2", "new key", "getnewpqaddress", code=-4)
    if funded:
        pre.refuses("P2", "recipient", "sendtoaddress", own_address, 1, code=-4)
    pre.refuses("P2", "recipient many", "sendmany", "", {own_address: 1}, code=-4)
    pre.refuses("P2", "funder", "fundrawtransaction", raw_u, code=-4)
    pre.refuses("P2", "change", "fundrawtransaction", raw_plain, {"changeAddress": own_address}, code=-4)
    pre.refuses("P2", "PSBT funder", "walletcreatefundedpsbt", [], {own_address: 1}, code=-4)
    pre.refuses("P2", "signer", "signrawtransactionwithwallet", raw_u, code=-4)
    pre.refuses("P2", "PSBT signer", "walletprocesspsbt", psbt_u, code=-4)
    pre.refuses("P2", "raw builder", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}],
                {external: 1}, code=-8)
    pre.refuses("P2", "PSBT builder", "createpsbt", [{"txid": "11" * 32, "vout": 0}], {external: 1}, code=-8)
    pre.refuses("P2", "conversion", "converttopsbt", raw_u, code=-8)
    pre.refuses("P2", "key signer", "signrawtransactionwithkey", raw_u, [wif], code=-8)
    pre.refuses("P2", "raw combiner", "combinerawtransaction", [raw_u], code=-8)
    pre.refuses("P2", "PSBT finalizer", "finalizepsbt", psbt_u, code=-8)
    pre.refuses("P2", "PSBT combiner", "combinepsbt", [psbt_u, psbt_u], code=-8)
    pre.refuses("P2", "PSBT joiner", "joinpsbts", [psbt_u, psbt_u2], code=-8)
    pre.refuses("P2", "PSBT updater", "utxoupdatepsbt", psbt_u, code=-8)
    analysis = rpc("P2", "analyzepsbt", psbt_u)
    require("pre-ACTIVE analyzepsbt returns the common refusal", analysis.get("error") == pre.REFUSAL)
    pre.refuses("P2", "migration execution", "migratetopq", {"dry_run": True}, code=-4)
    plan = rpc("P2", "planpqmigration")
    require("pre-ACTIVE migration planning remains read-only",
            plan["pq_active"] is False and plan["side_effect_free"] is True)
    if funded:
        pre.refuses("P2", "existing PQ payment bump", "bumpfee",
                    tx_from_hex(payment_hex).hash, code=-4)
        reason = rpc("P2", "testmempoolaccept", [payment_hex])[0].get("reject-reason")
        require("P2 rejects its reloaded PQ payment before ACTIVE", reason == "pqmldsa-not-active", repr(reason))
        pre.refuses("P2", "raw sender", "sendrawtransaction", payment_hex, code=-26, text="pqmldsa-not-active")


def chain_snapshot(node):
    info = rpc(node, "getblockchaininfo")
    utxo = rpc(node, "gettxoutsetinfo")
    serialized = utxo.get("hash_serialized", utxo.get("hash_serialized_2"))
    require("gettxoutsetinfo exposes a serialized UTXO digest", serialized is not None, repr(utxo))
    return {"height": info["blocks"], "tip": info["bestblockhash"], "chainwork": info["chainwork"],
            "deployment": info["softforks"].get("pqmldsa", {}).get("bip9", {}).get("status", "not-reported"),
            "hash_serialized": serialized,
            "hash_field": "hash_serialized" if "hash_serialized" in utxo else "hash_serialized_2",
            "total_amount": str(utxo["total_amount"]),
            "transactions": utxo["transactions"], "txouts": utxo["txouts"]}


def compare_snapshots(reference, nodes, moment):
    expected = chain_snapshot(reference)
    snapshots = {reference: expected}
    for node in nodes:
        snapshots[node] = chain_snapshot(node)
        require(f"{moment}: {node} best hash and chainwork equal {reference}",
                snapshots[node]["tip"] == expected["tip"] and snapshots[node]["chainwork"] == expected["chainwork"])
        expected_deployment = "not-reported" if "U" in node else expected["deployment"]
        require(f"{moment}: {node} deployment has the expected patched/unpatched form",
                snapshots[node]["deployment"] == expected_deployment)
        require(f"{moment}: {node} serialized UTXO hash and amount equal {reference}",
                snapshots[node]["hash_serialized"] == expected["hash_serialized"]
                and snapshots[node]["total_amount"] == expected["total_amount"], repr(snapshots[node]))
    (base.RUN / f"utxo-{moment}.json").write_text(json.dumps(snapshots, indent=2, sort_keys=True) + "\n")
    log(f"UTXO {moment} " + json.dumps(snapshots, sort_keys=True))
    return snapshots


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("E2E namespace has loopback only", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("E2E loopback is up", "<LOOPBACK,UP" in interfaces)
    NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.CAP = cap.cap_spec("weight")
    cap.MODE = "weight"
    cap.FEE = 300_000
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)

    start("U1", "U", 1)
    start("P1", "P", 2)
    start("P2", "P", 3)
    pq.add_peer("P1", "U1")
    pq.add_peer("P2", "U1")
    pq.peers("start", ("P1", "P2", "U1"))
    rpc("P1", "importprivkey", cap.synthetic_wif(), "synthetic-e2e-staker", False)
    rpc("P2", "encryptwallet", PASSPHRASE)
    unlock()
    record_deployment("DEFINED", "defined")

    stop("P2")
    start("P2", "P", 3, vbparams=VB_ALWAYS, restart=True)
    unlock()
    own_address = rpc("P2", "getnewpqaddress")["address"]
    hrp = own_address[:own_address.rfind("1")]
    external = pre.pq_address(hrp, cap.PQ_SCRIPT)
    stop("P2")
    start("P2", "P", 3, restart=True)
    pq.add_peer("P2", "U1")
    unlock()
    preactive_paths(own_address, external)

    owned = []
    owned_addresses = []
    for height in range(1, 6):
        address = rpc("P2", "getnewaddress", f"e2e-owned-{height}", "legacy")
        owned_addresses.append(address)
        public_key = rpc("P2", "getaddressinfo", address)["pubkey"]
        descriptor = rpc("U1", "getdescriptorinfo", f"pk({public_key})")["descriptor"]
        block_hash, = rpc("U1", "generatetodescriptor", 1, descriptor)
        coinbase = rpc("U1", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = (coinbase["txid"], out["n"], round(Decimal(str(out["value"])) * COIN))
        owned.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    descriptor = rpc("U1", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("U1", "generatetodescriptor", 105, descriptor)
    pow_coins = []
    for height, block_hash in enumerate(hashes, 6):
        coinbase = rpc("U1", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = (coinbase["txid"], out["n"], round(Decimal(str(out["value"])) * COIN))
        pow_coins.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    agree(hashes[-1])
    cap.POW_COINS = list(pow_coins)
    funding_coin = pow_coins[0]
    guard_coin = pow_coins[1]
    base.stake_pool = list(pow_coins[2:])
    record_deployment("STARTED at PoW cutoff", "started")

    stop("P2")
    start("P2", "P", 3, vbparams=VB_ALWAYS, restart=True)
    unlock()
    payment_raw = rpc("P2", "createrawtransaction", [{"txid": owned[4][0], "vout": owned[4][1]}],
                      {external: 1}, 0, True)
    payment_funded = rpc("P2", "fundrawtransaction", payment_raw,
                         {"replaceable": True, "feeRate": "0.0002"})
    payment_signed = rpc("P2", "signrawtransactionwithwallet", payment_funded["hex"])
    require("always-ACTIVE bump fixture signs completely", payment_signed["complete"])
    payment_txid = rpc("P2", "sendrawtransaction", payment_signed["hex"])
    payment_hex = payment_signed["hex"]
    stop("P2")
    start("P2", "P", 3, restart=True)
    pq.add_peer("P2", "U1")
    unlock()
    preactive_paths(own_address, external, funded=True, payment_hex=payment_hex)

    cap_outputs = [(COIN, cap.PQ_SCRIPT) for _ in range(6)]
    cap_outputs += [(COIN, cap.WRAPPED_SCRIPT) for _ in range(2)]
    cap_outputs += [(10_000, pq.P2PK) for _ in range(2700)]
    cap_outputs += [(funding_coin[2] - sum(value for value, _ in cap_outputs) - FEE, pq.P2PK)]
    cap_fund = base.make_tx([(funding_coin[0], funding_coin[1], pq.P2PK)], cap_outputs)
    guard = base.make_tx([(guard_coin[0], guard_coin[1], pq.P2PK)],
                         [(COIN, cap.PQ_SCRIPT), (guard_coin[2] - COIN - FEE, pq.P2PK)])
    for node in ("P1", "P2"):
        outcome = rpc(node, "testmempoolaccept", [ToHex(guard)])[0]
        require(f"{node} refuses external PQ outputs before ACTIVE",
                not outcome["allowed"] and outcome.get("reject-reason") == "pqmldsa-not-active", repr(outcome))
    cap.NATIVE = [pq.outpoint(cap_fund, index) for index in range(6)]
    cap.WRAPPED = [pq.outpoint(cap_fund, index) for index in range(6, 8)]
    cap.CLASSICAL = [pq.outpoint(cap_fund, index) for index in range(8, 2708)]

    reused = rpc("P2", "getnewaddress", "e2e-reused", "legacy")
    hidden = rpc("P2", "getnewaddress", "e2e-hidden", "legacy")
    external_change = rpc("U1", "getnewaddress", "e2e-external-change", "legacy")
    fixture = migration.raw_tx([owned[1][:2]], [
        (2 * COIN, migration.script_for("P2", reused)),
        (2 * COIN, migration.script_for("P2", reused)),
        (2 * COIN, migration.script_for("P2", hidden)),
        (owned[1][2] - 6 * COIN - FEE, migration.script_for("U1", external_change)),
    ])
    fixture_txid, fixture_tx = wallet_transaction("P2", fixture)
    mine_original("shared-preactive-funding-111", (cap_fund, fixture_tx))
    pre.refuses("P2", "sweep destination", "sweepkeyoutputs", hidden, external,
                {"broadcast": False}, code=-4)
    reveal = migration.raw_tx([(fixture_txid, 0)], [
        (2 * COIN - FEE, migration.script_for("U1", external_change))])
    reveal_txid, reveal_tx = wallet_transaction("P2", reveal)
    mine_original("reveal-reused-and-signal-112", (reveal_tx,), signal=True)
    retire = migration.raw_tx([owned[2][:2], owned[3][:2]], [
        (sum(coin[2] for coin in owned[2:4]) - FEE, migration.script_for("U1", external_change))])
    retire_txid, retire_tx = wallet_transaction("P2", retire)
    mine_original("retire-other-p2pk-and-signal-113", (retire_tx,), signal=True)
    mine_original("signal-114", signal=True)
    mine_original("locked-in-115")
    record_deployment("LOCKED_IN", "locked_in")
    for height in (116, 117, 118):
        mine_original(f"locked-in-{height}")
    mine_original("last-locked-in-119")
    record_deployment("ACTIVE", "active")

    created = rpc("P2", "getnewpqaddress")
    require("encrypted P2 creates backup-required PQ keys after ACTIVE",
            created["backup_required"] is True and created["pq_profile"] == pq.PROFILE_NAME)
    pq_addresses = [created["address"]]
    for _ in range(7):
        pq_addresses.append(rpc("P2", "getnewpqaddress")["address"])

    plan = rpc("P2", "planpqmigration")
    classes = [group["class"] for group in plan["groups"]]
    require("E2E migration plan combines P2PK, reused and hidden classical groups",
            classes == ["p2pk", "revealed_key", "hidden"], repr(classes))
    migrated = rpc("P2", "migratetopq", {"feeRate": "0.0002"})
    require("E2E migration executes all three exposure classes",
            [entry["class"] for entry in migrated["transactions"]] == classes
            and migrated["backup_required"] is True, repr(migrated))
    migration_txs = []
    for entry in migrated["transactions"]:
        MIGRATION_TXIDS.add(entry["txid"])
        require("migration remains classical despite creating a PQ output",
                entry["pq_class"] is False and rpc("P2", "getmempoolentry", entry["txid"])["pqclass"] is False)
        migration_txs.append(tx_from_hex(entry["hex"]))

    pq_funding_txids = [payment_txid]
    rpc("U1", "settxfee", 0.0002)
    for address in pq_addresses[1:]:
        pq_funding_txids.append(rpc("U1", "sendtoaddress", address, 2))
    pq_funding_txs = [tx_from_hex(payment_hex)] + [tx_from_node("U1", txid) for txid in pq_funding_txids[1:]]

    exact = take_standard_exact(CAP_WEIGHT)
    delayed_extra = cap.signed_spend(cap.NATIVE.pop(0))
    post_cap = cap.signed_spend(cap.NATIVE.pop(0))
    classical_coin = cap.CLASSICAL.pop()
    classical = base.make_tx([(classical_coin[0], classical_coin[1], pq.P2PK)],
                             [(classical_coin[2] - 1_000, pq.P2PK)])
    PURE_CLASSICAL.append(classical.hash)
    DISCONNECTED_PQ.add(exact.hash)
    native_transactions = pq_funding_txs + migration_txs + [classical]
    cap_data = native_cap_block(exact, native_transactions)
    recount = block_recount("P1", cap_data["hash"], {})
    require("real staker block is exactly 400000 PQ-WU by independent recount",
            recount["weight"] == CAP_WEIGHT and recount["pq"] == [exact.hash], repr(recount))
    require("exact-cap staker block also contains classical transactions",
            bool(recount["classical"]) and classical.hash in recount["classical"], repr(recount))
    require("migration and PQ funding confirmed in the staker block",
            MIGRATION_TXIDS.issubset(set(recount["classical"]))
            and set(pq_funding_txids).issubset(set(recount["classical"])), repr(recount))

    unspent = rpc("P2", "listunspent", 1)
    pq_coins = [item for item in unspent if item.get("pq_protection") == "active" and item["spendable"]]
    require("P2 has enough confirmed PQ outputs for multi-input and mixed spends", len(pq_coins) >= 3)
    multi_txid, multi_tx = wallet_spend("P2", [(pq_coins[0]["txid"], pq_coins[0]["vout"]),
                                                   (pq_coins[1]["txid"], pq_coins[1]["vout"])], "only")
    classical_coins = [item for item in rpc("P2", "listunspent", 1) if not item.get("pq_protection")]
    require("P2 retains a classical input for the mixed spend", bool(classical_coins))
    mixed_txid, mixed_tx = wallet_spend("P2", [(pq_coins[2]["txid"], pq_coins[2]["vout"]),
                                                   (classical_coins[0]["txid"], classical_coins[0]["vout"])], "allow")
    classical_coin2 = cap.CLASSICAL.pop()
    classical2 = base.make_tx([(classical_coin2[0], classical_coin2[1], pq.P2PK)],
                              [(classical_coin2[2] - 1_000, pq.P2PK)])
    PURE_CLASSICAL.append(classical2.hash)
    DISCONNECTED_PQ.update((multi_txid, mixed_txid))
    mine_original("confirmed-wallet-pq-and-classical-spends", (multi_tx, mixed_tx, classical2))
    pending_tx = cap.signed_spend(cap.NATIVE.pop(0))
    pending_txid = pending_tx.hash
    require("P1 sources the pending PQ spend over loopback",
            rpc("P1", "sendrawtransaction", ToHex(pending_tx)) == pending_txid)
    require("P2 sources the independent pending PQ spend over loopback",
            rpc("P2", "sendrawtransaction", ToHex(pending_tx)) == pending_txid)
    require("an unconfirmed PQ spend is present immediately before the activation reorg",
            pending_txid in rpc("P1", "getrawmempool") and pending_txid in rpc("P2", "getrawmempool"))
    DISCONNECTED_PQ.add(pending_txid)
    original_tip = rpc("P1", "getbestblockhash")
    original_height = rpc("P1", "getblockcount")
    original_hashes = [rpc("P1", "getblockhash", height) for height in range(112, original_height + 1)]
    require("all original-branch blocks were retained for side-history sync",
            set(range(112, original_height + 1)).issubset(ORIGINAL_RAW))

    start("B", "P", 4)
    pq.add_peer("B", "P1")
    agree(original_tip, ("B",))
    pq.drop_peer("B", "P1")
    rpc("B", "invalidateblock", ORIGINAL[112].hash)
    require("branch builder rewinds to shared height 111", rpc("B", "getblockcount") == 111)
    delayed_tip = rpc("B", "getbestblockhash")
    for height in range(112, original_height + 3):
        txs = (exact, delayed_extra) if height == 120 else ()
        kernel = ORIGINAL_KERNELS.get(height)
        block = cap.make_block(delayed_tip, f"delayed-nonsignal-{height}", txs, kernel=kernel)
        pq.send_block("B", block)
        delayed_tip = block.hash
    delayed_over = block_recount("B", rpc("B", "getblockhash", 120), {})
    require("delayed pre-ACTIVE branch legally contains more than 400000 PQ-WU",
            delayed_over["weight"] > CAP_WEIGHT and exact.hash in delayed_over["pq"], repr(delayed_over))
    pq.add_peer("B", "U1")
    agree(delayed_tip, ("P1", "P2", "U1", "B"))
    record_deployment("reorg below ACTIVE", "started", ("P1", "P2", "U1", "B"))
    for node in ("P1", "P2", "U1"):
        pool = rpc(node, "getrawmempool")
        require(f"{node} does not resurrect any PQ-classed spend below ACTIVE",
                not (DISCONNECTED_PQ & set(pool)), repr(sorted(DISCONNECTED_PQ & set(pool))))
        require(f"{node} restores pure classical disconnected transactions",
                set(PURE_CLASSICAL).issubset(set(pool)), repr(pool))
    for node in ("P1", "P2"):
        pool = rpc(node, "getrawmempool")
        require(f"{node} also refuses PQ-output-creating migration below ACTIVE",
                not (MIGRATION_TXIDS & set(pool)))
    listed = {(item["txid"], item["vout"]): item for item in rpc("P2", "listunspent", 0)}
    for txid in pq_funding_txids:
        entries = [item for (candidate, _), item in listed.items() if candidate == txid]
        require("affected wallet PQ output is unprotected or vanished after activation rollback",
                not entries or all(item.get("pq_protection") == "unprotected" for item in entries), repr(entries))
    rpc_error("P2", -4, "getnewpqaddress")

    final_active_from = None
    for _ in range(20):
        status = rpc("B", "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"]
        if status == "active":
            final_active_from = rpc("B", "getblockcount") + 1
            break
        mine_final("delayed-branch-signals-until-active", signal=True)
    require("delayed branch reaches ACTIVE again", final_active_from is not None)
    record_deployment("ACTIVE on delayed branch", "active", ("P1", "P2", "U1", "B"))

    restored_pool = mempool_transactions("U1")
    if restored_pool:
        mine_final("confirm-restored-classical-after-reactivation", restored_pool)
    restored_addresses = [rpc("P2", "getnewpqaddress")["address"] for _ in range(2)]
    rpc("U1", "settxfee", 0.0002)
    restored_funding = [rpc("U1", "sendtoaddress", address, 2) for address in restored_addresses]
    restored_funding_txs = [tx_from_node("U1", txid) for txid in restored_funding]
    first_active = mine_final("reactivated-cap-starts-from-zero", [post_cap] + restored_funding_txs)
    first_recount = block_recount("P1", first_active.hash, {})
    require("new ACTIVE branch counts only its own PQ weight from zero",
            first_recount["weight"] == independent_weight(ToHex(post_cap))
            and first_recount["pq"] == [post_cap.hash], repr(first_recount))
    current = next(item for item in rpc("P2", "listunspent", 1)
                   if item["txid"] == restored_funding[0] and item.get("pq_protection") == "active")
    post_reorg_txid, post_reorg_tx = wallet_spend("P2", [(current["txid"], current["vout"])], "only")
    last_original_spend = mine_final("pq-spend-works-after-reactivation", (post_reorg_tx,))
    final_tip = last_original_spend.hash
    record_deployment("final ACTIVE chain", "active", ("P1", "P2", "U1", "B"))

    start("fresh-U", "U", 5)
    start("fresh-P", "P", 6)
    require("fresh U and P start at genesis", rpc("fresh-U", "getblockcount") == 0
            and rpc("fresh-P", "getblockcount") == 0)
    pq.add_peer("fresh-U", "P1")
    pq.add_peer("fresh-P", "P1")
    agree(final_tip, ("fresh-U", "fresh-P"))
    compare_snapshots("P1", ("U1", "P2", "B", "fresh-U", "fresh-P"), "fresh-sync")

    final_hashes = [rpc("P1", "getblockhash", height) for height in range(1, rpc("P1", "getblockcount") + 1)]
    for node in ("fresh-U", "fresh-P"):
        pq.drop_peer(node, "P1")
        rpc(node, "invalidateblock", final_hashes[111])
        require(f"{node} returns to shared height 111 before side-history validation",
                rpc(node, "getblockcount") == 111)
        for height in range(112, original_height + 1):
            raw = ORIGINAL_RAW[height]
            original_hash = original_hashes[height - 112]
            ack = base.deliver_block(node, SimpleNamespace(hex=raw))
            log(f"SIDE HISTORY node={node} height={height} hash={original_hash} ack={ack}")
            require(f"{node} validates original block {height} on the temporary active branch",
                    base.block_status(node, original_hash) == "active")
        require(f"{node} reaches the original tip before restoring the heavier final branch",
                rpc(node, "getbestblockhash") == original_tip)
        rpc(node, "reconsiderblock", final_hashes[111])
        agree(final_tip, (node,))
        require(f"{node} retains the disconnected original branch without selecting it",
                rpc(node, "getblockheader", original_tip)["confirmations"] < 0
                and rpc(node, "getbestblockhash") == final_tip)
        pq.add_peer(node, "P1")
    compare_snapshots("P1", ("fresh-U", "fresh-P"), "side-history-return")

    reference_final = recount_branch("P1", final_hashes, final_active_from, "final")
    reference_original = recount_branch("P1", original_hashes, 120, "disconnected-original")
    for node in ("fresh-U", "fresh-P"):
        final_rows = recount_branch(node, final_hashes, final_active_from, "final")
        original_rows = recount_branch(node, original_hashes, 120, "disconnected-original")
        shape = lambda rows: [(r["height"], r["hash"], r["weight"], r["pq"], r["classical"]) for r in rows]
        require(f"{node} final per-block PQ recount exactly matches P1", shape(final_rows) == shape(reference_final))
        require(f"{node} disconnected per-block PQ recount exactly matches P1", shape(original_rows) == shape(reference_original))
    (base.RUN / "cap-recount.json").write_text(json.dumps(RECOUNT_ROWS, indent=2, sort_keys=True) + "\n")
    lines = ["node\tbranch\theight\tactive\tpq_wu\tpq_count\tclassical_count\thash"]
    lines += [f"{r['node']}\t{r['branch']}\t{r['height']}\t{str(r['active']).lower()}\t{r['weight']}\t"
              f"{len(r['pq'])}\t{len(r['classical'])}\t{r['hash']}" for r in RECOUNT_ROWS]
    (base.RUN / "cap-recount.tsv").write_text("\n".join(lines) + "\n")

    stop("P1")
    start("P1", "P", 2, restart=True, extra_args=("-reindex-chainstate",))
    pq.add_peer("P1", "U1")
    pq.add_peer("fresh-U", "P1")
    pq.add_peer("fresh-P", "P1")
    agree(final_tip, ("P1", "fresh-U", "fresh-P"))
    compare_snapshots("P1", ("fresh-U", "fresh-P"), "reindex-chainstate")
    reindexed_final = recount_branch("P1", final_hashes, final_active_from, "final-reindexed")
    require("reindex preserves every per-block PQ weight",
            [(r["height"], r["weight"], r["pq"]) for r in reindexed_final]
            == [(r["height"], r["weight"], r["pq"]) for r in reference_final])

    backup = base.RUN / "synthetic-e2e-encrypted-wallet.bdb"
    rpc("P2", "backupwallet", str(backup))
    require("encrypted backup is private", backup.stat().st_mode & 0o077 == 0)
    start("R", "P", 7, backup=backup)
    require("restore node starts with a fresh chain", rpc("R", "getblockcount") == 0)
    pq.add_peer("R", "P1")
    agree(final_tip, ("R",))
    compare_snapshots("P1", ("R",), "encrypted-restore-sync")
    unlock("R")
    restored_coin = next(item for item in rpc("R", "listunspent", 1)
                         if item.get("pq_protection") == "active" and item["spendable"])
    restored_txid, restored_tx = wallet_spend("R", [(restored_coin["txid"], restored_coin["vout"])], "only")
    restored_block = cap.make_block(final_tip, "encrypted-restored-pq-spend", (restored_tx,))
    pq.send_block("P1", restored_block)
    agree(restored_block.hash, ("P1", "P2", "U1", "B", "fresh-U", "fresh-P", "R"))
    require("encrypted fresh-node restore spends and confirms a protected PQ output",
            rpc("R", "gettransaction", restored_txid)["confirmations"] == 1)
    require("restored wallet still reports ACTIVE protection",
            rpc("R", "getwalletinfo")["pq_protection"] == "active")

    record_deployment("end", "active", ("P1", "P2", "B", "fresh-P", "R"))
    pq.peers("end", running())
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("E2E namespace still has loopback only at end",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    write_deployment_table()
    summary = {"profile": pq.PROFILE_NAME, "cap_weight": CAP_WEIGHT,
               "original_tip": original_tip, "delayed_tip": delayed_tip,
               "final_tip_before_restore": final_tip, "final_active_from": final_active_from,
               "exact_cap_block": cap_data["hash"], "disconnected_pq": sorted(DISCONNECTED_PQ),
               "pure_classical_restored": PURE_CLASSICAL,
               "checks": len(base.results), "log": "harness.log"}
    (base.RUN / "scenario-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    log("E2E COMPLETE " + json.dumps(summary, sort_keys=True))


def on_timeout(signum, frame):
    raise TimeoutError(f"E2E run interrupted by signal {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")
    signal.signal(signal.SIGTERM, on_timeout)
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
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            pgrep = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True)
            count = int(pgrep.stdout.strip() or 0) if pgrep.returncode in (0, 1) else -1
            status |= count != 0
            log(f"leftover daemons tracked by harness: {leftovers}; pgrep={count}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
