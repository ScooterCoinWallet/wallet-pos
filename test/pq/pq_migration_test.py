#!/usr/bin/env python3
# Run directly inside the PQ loopback namespace: PQ_WORKDIR=<fresh> python3 -B -u pq_migration_test.py run-01 --profile mldsa65
"""Exercise guided, key-complete migration to protected PQ outputs on isolated regtest."""

import argparse
from decimal import Decimal
import os
import re
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pq_wallet_test as wallet
import pq_wallet_keystore_test as keystore
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, ToHex
from test_framework.script import CScript, OP_0, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
COIN = pq.COIN
FEE = COIN // 1000
PASSPHRASE = "synthetic-pq-migration-passphrase"
ACTIVE_REFUSAL = (
    "Refusing to create a PQ output before the PQ deployment is ACTIVE: "
    "such an output is anyone-can-spend at consensus level"
)


def rpc_error(node, code, method, *params):
    try:
        result = rpc(node, method, *params, quiet=True)
    except base.RPCError as error:
        require(f"{node} {method} returns RPC code {code}", error.code == code,
                f"actual={error.code} message={error.message!r}")
        return error.message
    require(f"{node} {method} is refused with RPC code {code}", False, repr(result))
    return ""


def script_for(node, address):
    return CScript(bytes.fromhex(rpc(node, "getaddressinfo", address)["scriptPubKey"]))


def raw_tx(inputs, outputs):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), b"", 0xFFFFFFFF) for txid, vout in inputs]
    tx.vout = [CTxOut(amount, script) for amount, script in outputs]
    tx.rehash()
    return tx


def sign_and_send(tx):
    signed = rpc("P", "signrawtransactionwithwallet", ToHex(tx))
    require("raw migration fixture signs completely", signed["complete"], repr(signed))
    txid = rpc("P", "sendrawtransaction", signed["hex"])
    return txid, wallet.tx_from_pool("P", txid)


def funding_tx(coin, outputs):
    total = sum(amount for amount, _ in outputs)
    change = coin[2] - total - FEE
    require("synthetic migration funding leaves external change", change > COIN)
    external = rpc("U", "getnewaddress", "migration-external-change", "legacy")
    return sign_and_send(raw_tx([coin[:2]], outputs + [(change, script_for("U", external))]))


def confirm(tip, txs=(), label="migration", signal=False):
    height = rpc("P", "getblockcount") + 1
    new_tip = pq.extend(tip, height, "P", f"{label}-{height}", txs, signal=signal)
    # Recycle each new synthetic coinstake as a future kernel. This keeps the
    # long maturity fixture self-sustaining without creating PoW blocks.
    stake = rpc("P", "getblock", new_tip, 2)["tx"][1]
    for out in stake["vout"][1:]:
        coin = stake["txid"], out["n"], round(out["value"] * COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, new_tip)
    return new_tip


def create_base_chain():
    owned = []
    scripts = {}
    addresses = {}
    for height in range(1, 6):
        address = rpc("P", "getnewaddress", f"migration-base-{height}", "legacy")
        public_key = rpc("P", "getaddressinfo", address)["pubkey"]
        descriptor = rpc("U", "getdescriptorinfo", f"pk({public_key})")["descriptor"]
        block_hash, = rpc("U", "generatetodescriptor", 1, descriptor)
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
        owned.append(coin)
        scripts[coin[:2]] = out["scriptPubKey"]["hex"]
        addresses[coin[:2]] = address
        base.stake_heights[coin[:2]] = (height, block_hash)
    descriptor = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("U", "generatetodescriptor", 105, descriptor)
    for height, block_hash in enumerate(hashes, 6):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    tip = hashes[-1]
    pq.agree(tip)
    require("five mixed-fixture P2PK coinbases are mature",
            all(rpc("P", "gettransaction", coin[0])["confirmations"] >= 100 for coin in owned))
    return tip, owned, scripts, addresses


def group_by_class(plan, name):
    matches = [group for group in plan["groups"] if group["class"] == name]
    require(f"plan has exactly one {name} group where expected", len(matches) == 1,
            repr([(group["class"], group["group_id"]) for group in plan["groups"]]))
    return matches[0]


def outpoints(items):
    return {(item["txid"], item["vout"]) for item in items}


def group_outpoints(group):
    return {(item["txid"], item["vout"]) for batch in group["batches"] for item in batch["outputs"]}


def next_change_index(node):
    address = rpc(node, "getrawchangeaddress", "legacy")
    path = rpc(node, "getaddressinfo", address)["hdkeypath"]
    return int(path.rsplit("/", 1)[1].rstrip("'"))


def migrated_pq_coins(node):
    return [item for item in rpc(node, "listunspent", 1)
            if item.get("pq_protection") == "active" and item.get("spendable")]


def spend_one_pq(node, label):
    coin = migrated_pq_coins(node)[0]
    destination = rpc("U", "getnewaddress", label, "legacy")
    result = rpc(node, "sendtoaddress", destination, "0.01", "", "", False, True,
                 2, "UNSET", True, "only")
    require(f"{node} migrated funds spend through the ordinary PQ path",
            result["pq_class"] is True and result["fee_lane"] == "pq" and result["backup_required"] is True,
            repr(result))
    tx = wallet.tx_from_pool(node, result["txid"])
    require(f"{node} PQ spend has a large profile witness",
            len(tx.wit.vtxinwit[0].scriptWitness.stack) == 3)
    return result["txid"], tx


BATCHED_UTXOS = 720
MAX_STANDARD_TX_WEIGHT = 400000


def batched_and_shared_phase(tip):
    """A key whose UTXOs exceed one standard transaction, sharing a 2-of-2 bare multisig with a partner key."""
    batched_address = rpc("P", "getnewaddress", "migration-batched", "legacy")
    partner_address = rpc("P", "getnewaddress", "migration-partner", "legacy")
    batched_pub = rpc("P", "getaddressinfo", batched_address)["pubkey"]
    partner_pub = rpc("P", "getaddressinfo", partner_address)["pubkey"]
    shared_script = CScript(bytes.fromhex(rpc("P", "createmultisig", 2, [batched_pub, partner_pub])["redeemScript"]))
    outputs = [(COIN // 500, script_for("P", batched_address)) for _ in range(BATCHED_UTXOS)]
    outputs += [(COIN // 2, shared_script), (COIN // 2, script_for("P", partner_address))]
    unfunded = raw_tx([], outputs)
    funded = rpc("U", "fundrawtransaction", ToHex(unfunded), {"changePosition": len(outputs)})
    signed = rpc("U", "signrawtransactionwithwallet", funded["hex"])
    require("U signs the batched/shared migration fixture", signed["complete"], repr(signed)[:200])
    fixture_txid = rpc("U", "sendrawtransaction", signed["hex"])
    base.relay_wait(fixture_txid, "P")
    tip = confirm(tip, (wallet.tx_from_pool("P", fixture_txid),), "batched-shared-fixture")
    batched = {(fixture_txid, index) for index in range(BATCHED_UTXOS)}
    shared = (fixture_txid, BATCHED_UTXOS)
    partner = (fixture_txid, BATCHED_UTXOS + 1)

    plan = rpc("P", "planpqmigration", {"feeRate": "0.0002"})
    by_outpoint = {}
    for group in plan["groups"]:
        for outpoint in group_outpoints(group):
            by_outpoint.setdefault(outpoint, []).append(group)
    batched_groups = by_outpoint.get(min(batched), [])
    partner_groups = by_outpoint.get(partner, [])
    require("plan has one group for the batched key and one for its partner",
            len(batched_groups) == 1 and len(partner_groups) == 1 and
            batched_groups[0]["group_id"] != partner_groups[0]["group_id"],
            repr([(group["group_id"], group["utxo_count"], group["batch_count"]) for group in plan["groups"]])[:400])
    batched_group, partner_group = batched_groups[0], partner_groups[0]
    batched_id, partner_id = batched_group["group_id"], partner_group["group_id"]
    log(f"BATCHED plan utxos={batched_group['utxo_count']} batches={batched_group['batch_count']} "
        f"weights={[batch['estimated_weight'] for batch in batched_group['batches']]}")
    require("the batched key needs several standard-weight batches",
            batched_group["batch_count"] >= 2 and batched_group["batch_count"] == len(batched_group["batches"]) and
            all(batch["estimated_weight"] <= MAX_STANDARD_TX_WEIGHT for batch in batched_group["batches"]))
    batch_sets = [outpoints(batch["outputs"]) for batch in batched_group["batches"]]
    require("batches are disjoint and together empty exactly the batched key",
            sum(len(item) for item in batch_sets) == len(set().union(*batch_sets)) and
            set().union(*batch_sets) == batched | {shared} and
            sum(batch["utxo_count"] for batch in batched_group["batches"]) == batched_group["utxo_count"] ==
            BATCHED_UTXOS + 1)
    require("shared output is listed in both groups and in shared_outputs as migratable",
            group_outpoints(partner_group) == {partner, shared} and
            batched_group["shared_utxo_count"] == 1 and partner_group["shared_utxo_count"] == 1 and
            batched_group["key_complete"] is True and partner_group["key_complete"] is True and
            any((item["txid"], item["vout"]) == shared and item["migratable"] is True and
                set(item["group_ids"]) == {batched_id, partner_id} for item in plan["shared_outputs"]),
            repr(plan["shared_outputs"])[:400])

    # Selecting only the partner must not move the batched key's shared output.
    partner_only = rpc("P", "migratetopq", {"group_ids": [partner_id], "dry_run": True, "feeRate": "0.0002"})
    require("partner-only migration defers the shared output and is marked not key-complete",
            partner_only["transaction_count"] == 1 and
            outpoints(partner_only["transactions"][0]["inputs"]) == {partner} and
            partner_only["transactions"][0]["key_complete"] is False,
            repr([(entry["group_id"], sorted(outpoints(entry["inputs"]))) for entry in partner_only["transactions"]]))
    batched_only = rpc("P", "migratetopq", {"group_ids": [batched_id], "dry_run": True, "feeRate": "0.0002"})
    batched_only_inputs = set().union(*(outpoints(entry["inputs"]) for entry in batched_only["transactions"]))
    require("batched-only migration also defers the shared output",
            batched_only_inputs == batched and
            all(entry["key_complete"] is False for entry in batched_only["transactions"]))

    migrated = rpc("P", "migratetopq", {"group_ids": [batched_id, partner_id], "feeRate": "0.0002"})
    all_inputs = [outpoint for entry in migrated["transactions"] for outpoint in outpoints(entry["inputs"])]
    require("joint migration completes and spends every outpoint of both keys exactly once",
            migrated["complete"] is True and len(all_inputs) == len(set(all_inputs)) and
            set(all_inputs) == batched | {shared, partner},
            f"inputs={len(all_inputs)} unique={len(set(all_inputs))}")
    batch_txs = []
    for entry in migrated["transactions"]:
        decoded = rpc("P", "decoderawtransaction", entry["hex"])
        mempool = rpc("P", "getmempoolentry", entry["txid"])
        require("each migration batch is standard weight with one PQ output and no classical change",
                entry["status"] == "committed" and entry["broadcast"] is True and
                len(decoded["vout"]) == 1 and decoded["vout"][0]["scriptPubKey"]["hex"].startswith("5120") and
                entry["classical_change"] is False and decoded["weight"] <= MAX_STANDARD_TX_WEIGHT and
                entry["estimated_vsize"] >= mempool["vsize"] and mempool["pqclass"] is False,
                f"weight={decoded['weight']} vsize={mempool['vsize']} estimated={entry['estimated_vsize']}")
        batch_txs.append(wallet.tx_from_pool("P", entry["txid"]))
    batched_entries = [entry for entry in migrated["transactions"] if entry["group_id"] == batched_id]
    require("batch metadata matches the executed batches",
            len(batched_entries) >= 2 and
            all(entry["batch_count"] == len(batched_entries) for entry in batched_entries) and
            sorted(entry["batch_index"] for entry in batched_entries) == list(range(len(batched_entries))))
    tip = confirm(tip, batch_txs, "batched-shared-migration")
    require("both keys are empty at chain level after the joint migration",
            all(rpc("P", "gettxout", txid, vout, False) is None for txid, vout in batched | {shared, partner}))
    return tip


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("migration namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("migration namespace loopback is up", "<LOOPBACK,UP" in interfaces)
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29601)
    wallet.start("P", "P", 29602)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    tip, owned, owned_scripts, owned_addresses = create_base_chain()

    bare_address = rpc("P", "getnewaddress", "migration-bare", "legacy")
    bare_pub = rpc("P", "getaddressinfo", bare_address)["pubkey"]
    bare_script = CScript(bytes.fromhex(rpc("P", "createmultisig", 1, [bare_pub])["redeemScript"]))
    reused = rpc("P", "getnewaddress", "migration-reused", "legacy")
    reused_pub = bytes.fromhex(rpc("P", "getaddressinfo", reused)["pubkey"])
    reused_hash = script_for("P", reused)[3:23]
    reused_witness = CScript([OP_0, reused_hash])
    nested_descriptor = rpc("P", "getdescriptorinfo", f"sh(wpkh({reused_pub.hex()}))")["descriptor"]
    nested_address = rpc("P", "deriveaddresses", nested_descriptor)[0]
    nested_script = script_for("P", nested_address)
    message_address = rpc("P", "getnewaddress", "migration-message", "legacy")
    hidden_legacy = rpc("P", "getnewaddress", "migration-hidden-legacy", "legacy")
    hidden_witness = rpc("P", "getnewaddress", "migration-hidden-witness", "bech32")
    dust_address = rpc("P", "getnewaddress", "migration-dust", "legacy")

    fixture_txid, fixture = funding_tx(owned[1], [
        (2 * COIN, bare_script),                 # 0
        (2 * COIN, script_for("P", reused)),      # 1: spent to reveal the key
        (2 * COIN, script_for("P", reused)),      # 2
        (2 * COIN, script_for("P", reused)),      # 3
        (2 * COIN, reused_witness),               # 4
        (2 * COIN, nested_script),                # 5
        (2 * COIN, script_for("P", message_address)), # 6
        (2 * COIN, script_for("P", hidden_legacy)),   # 7
        (2 * COIN, script_for("P", hidden_witness)),  # 8
        (1000, script_for("P", dust_address)),         # 9: relay-valid, but below migration fee
    ])
    tip = confirm(tip, (fixture,), "mixed-fixtures")
    external = rpc("U", "getnewaddress", "migration-reveal-destination", "legacy")
    reveal_txid, reveal = sign_and_send(raw_tx([(fixture_txid, 1)],
        [(2 * COIN - FEE, script_for("U", external))]))
    tip = confirm(tip, (reveal,), "reveal-reused-key")
    rpc("P", "signmessage", message_address, "synthetic migration exposure", True)

    expected_reused = {(fixture_txid, index) for index in (2, 3, 4, 5)}
    require("mixed fixture retains four script forms on the revealed key",
            all(rpc("P", "gettxout", txid, vout, False) for txid, vout in expected_reused))

    # Account for every funding key: retire two unused coinbases externally and
    # turn the fifth into the required classical coinstake fixture.
    for index in (2, 3):
        retired_txid, retired = funding_tx(owned[index], [])
        tip = confirm(tip, (retired,), f"retire-funding-{index}")
    stake_tip = wallet.wallet_stake("P", "guided migration stake", [owned[4]])
    stake_block = rpc("P", "getblock", stake_tip, 2)
    coinstake = stake_block["tx"][1]
    stake_outpoints = {(coinstake["txid"], out["n"]) for out in coinstake["vout"][1:]}
    tip = stake_tip
    for _ in range(100):
        tip = confirm(tip, label="mature-stake")
    require("synthetic coinstake outputs are mature and wallet-owned",
            stake_outpoints and all(rpc("P", "gettxout", txid, vout, False)["confirmations"] >= 100
                                    for txid, vout in stake_outpoints))
    ordinary_p2pk = [coin for coin in (owned[0], owned[4])
                     if rpc("P", "gettxout", coin[0], coin[1], False)]
    require("native staker leaves exactly one ordinary P2PK coinbase fixture",
            len(ordinary_p2pk) == 1, repr(ordinary_p2pk))
    ordinary_p2pk = ordinary_p2pk[0]

    before_info = rpc("P", "getwalletinfo")
    before_inventory = rpc("P", "listexposure")
    before_mempool = rpc("P", "getrawmempool")
    before_change_index = next_change_index("P")
    preactive = rpc("P", "planpqmigration")
    require("planning works before ACTIVE", preactive["pq_active"] is False and preactive["side_effect_free"] is True)
    expected_order = ["p2pk", "bare_multisig", "revealed_key", "message_signed",
                      "stake_key", "hidden", "hidden"]
    require("pre-ACTIVE priority includes the gated stake class in its exact position",
            [group["class"] for group in preactive["groups"]] == expected_order,
            repr([(group["class"], group["reason"]) for group in preactive["groups"]]))
    after_change_index = next_change_index("P")
    require("planning consumes no internal keypool index",
            after_change_index == before_change_index + 1,
            f"before={before_change_index} after={after_change_index}")
    require("planning repeats without keypool, inventory or mempool changes",
            rpc("P", "planpqmigration") == preactive and
            rpc("P", "getwalletinfo")["keypoolsize"] == before_info["keypoolsize"] and
            rpc("P", "listexposure") == before_inventory and rpc("P", "getrawmempool") == before_mempool)
    reused_group = group_by_class(preactive, "revealed_key")
    require("one key groups P2PKH, P2WPKH and nested P2SH-P2WPKH UTXOs",
            group_outpoints(reused_group) == expected_reused and reused_group["utxo_count"] == 4,
            repr(reused_group))
    require("migration estimates use the classical lane and positive weight",
            all(group["fee_lane"] == "classical" and group["estimated_weight"] > 0 and
                Decimal(str(group["estimated_fee"])) > 0 for group in preactive["groups"]))
    require("dust key is skipped rather than partially migrated",
            any("dust" in item["reason"] and outpoints(item["outputs"]) == {(fixture_txid, 9)}
                for item in preactive["skipped"]), repr(preactive["skipped"]))
    first_group = preactive["groups"][0]["group_id"]
    message = rpc_error("P", -4, "migratetopq", {"group_ids": [first_group], "dry_run": True})
    require("execution before ACTIVE uses the agreed anyone-can-spend refusal", ACTIVE_REFUSAL in message, message)

    for _ in range(8):
        if rpc("P", "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"] == "active":
            break
        tip = confirm(tip, label="migration-activation", signal=True)
    pq.deployment("active")

    pq_address = rpc("P", "getnewpqaddress")["address"]
    pq_funding = rpc("U", "sendtoaddress", pq_address, "1.5")
    base.relay_wait(pq_funding, "P")
    tip = confirm(tip, (wallet.tx_from_pool("P", pq_funding),), "existing-pq")
    plan = rpc("P", "planpqmigration")
    require("full plan follows Fas 4 priority exactly",
            [group["class"] for group in plan["groups"]] == expected_order,
            repr([(group["class"], group["selected"]) for group in plan["groups"]]))
    require("old P2PK coinbase precedes ordinary bare multisig",
            plan["groups"][0]["historical_priority"] is True and
            group_outpoints(plan["groups"][0]) == {ordinary_p2pk[:2]},
            f"expected={ordinary_p2pk[:2]} actual={group_outpoints(plan['groups'][0])} "
            f"historical={plan['groups'][0]['historical_priority']}")
    stake_group = group_by_class(plan, "stake_key")
    require("stake class is listed but not selected by default",
            stake_group["selected"] is False and stake_group["requires_stake_opt_in"] is True and
            group_outpoints(stake_group) == stake_outpoints and "Keep staking and stay exposed" in plan["stake_choice"])
    require("already-PQ output is skipped and never selected for classical restoration",
            any("Already a PQ output" in item["reason"] for item in plan["skipped"]))

    rpc("P", "encryptwallet", PASSPHRASE)
    locked_plan = rpc("P", "planpqmigration")
    require("locked wallet can still plan", [group["class"] for group in locked_plan["groups"]] == expected_order)
    rpc_error("P", -13, "migratetopq", {"group_ids": [reused_group["group_id"]], "dry_run": True})
    rpc("P", "walletpassphrase", PASSPHRASE, 60, True)
    rpc_error("P", -13, "migratetopq", {"group_ids": [reused_group["group_id"]], "dry_run": True})
    rpc("P", "walletlock")
    rpc("P", "walletpassphrase", PASSPHRASE, 300)

    before_info = rpc("P", "getwalletinfo")
    before_pq = rpc("P", "listexposure")["classes"]["pq"]["count"]
    before_mempool = rpc("P", "getrawmempool")
    dry = rpc("P", "migratetopq", {"group_ids": [reused_group["group_id"]], "dry_run": True})
    require("dry run returns exactly one unsigned key-complete transaction",
            dry["transaction_count"] == 1 and dry["transactions"][0]["signed"] is False and
            dry["transactions"][0]["key_complete"] is True and
            outpoints(dry["transactions"][0]["inputs"]) == expected_reused, repr(dry))
    dry_decoded = rpc("P", "decoderawtransaction", dry["transactions"][0]["hex"])
    require("dry run has one PQ output, no classical change and the classical fee lane",
            len(dry_decoded["vout"]) == 1 and dry_decoded["vout"][0]["scriptPubKey"]["hex"].startswith("5120") and
            dry["transactions"][0]["classical_change"] is False and
            dry["transactions"][0]["fee_lane"] == "classical" and
            dry["transactions"][0]["pq_class"] is False)
    require("dry run consumes no keypool/PQ key and changes no UTXO or mempool entry",
            rpc("P", "getwalletinfo")["keypoolsize"] == before_info["keypoolsize"] and
            rpc("P", "listexposure")["classes"]["pq"]["count"] == before_pq and
            rpc("P", "getrawmempool") == before_mempool and
            all(rpc("P", "gettxout", txid, vout, False) for txid, vout in expected_reused))

    stake_id = stake_group["group_id"]
    rpc_error("P", -4, "migratetopq", {"group_ids": [stake_id], "dry_run": True})
    rpc_error("P", -4, "migratetopq", {"group_ids": [stake_id], "include_stake": True, "dry_run": True})
    stake_dry = rpc("P", "migratetopq", {"group_ids": [stake_id], "include_stake": True,
                                         "confirm_stake": True, "dry_run": True})
    require("stake dry run requires and succeeds with both explicit confirmations",
            stake_dry["transaction_count"] == 1 and
            outpoints(stake_dry["transactions"][0]["inputs"]) == stake_outpoints)

    migrated = rpc("P", "migratetopq", {"feeRate": "0.0002"})
    require("execution migrates every non-stake group in exact priority order",
            [entry["class"] for entry in migrated["transactions"]] == expected_order[:4] + expected_order[5:],
            repr([(entry["class"], entry["group_id"]) for entry in migrated["transactions"]]))
    require("migration creates one fresh backup-required PQ address per transaction",
            migrated["backup_required"] is True and migrated["stake_migrated"] is False and
            len(set(migrated["new_addresses"])) == len(migrated["transactions"]) == 6)
    migration_txs = []
    for entry in migrated["transactions"]:
        require("broadcast migration has no classical change and uses the actual classical mempool lane",
                entry["broadcast"] is True and entry["classical_change"] is False and
                entry["fee_lane"] == "classical" and entry["pq_class"] is False and
                rpc("P", "getmempoolentry", entry["txid"])["pqclass"] is False, repr(entry))
        decoded = rpc("P", "decoderawtransaction", entry["hex"])
        require("broadcast migration has exactly one PQ output and matching value minus fee",
                len(decoded["vout"]) == 1 and decoded["vout"][0]["scriptPubKey"]["hex"].startswith("5120") and
                Decimal(str(entry["input_amount"])) - Decimal(str(entry["output_amount"])) == Decimal(str(entry["fee"])))
        require("maximum signed migration estimate covers final size",
                entry["estimated_vsize"] >= rpc("P", "getmempoolentry", entry["txid"])["vsize"])
        migration_txs.append(wallet.tx_from_pool("P", entry["txid"]))
    tip = confirm(tip, migration_txs, "guided-nonstake-migration")

    remaining = rpc("P", "listexposure")
    remaining_outputs = {outpoint for group in remaining["classes"].values() for outpoint in outpoints(group["outputs"])}
    for group in plan["groups"]:
        if group["class"] == "stake_key":
            continue
        require(f"{group['class']} source key has no remaining UTXO after one key-complete migration",
                not (group_outpoints(group) & remaining_outputs))
        require(f"{group['class']} source outpoints are spent at chain level",
                all(rpc("P", "gettxout", txid, vout, False) is None for txid, vout in group_outpoints(group)))
    require("stake remains untouched without opt-in",
            all(rpc("P", "gettxout", txid, vout, False) for txid, vout in stake_outpoints))
    require("new migration outputs are active protected PQ class",
            all(any(item["txid"] == entry["txid"] and "pq" in item["classes"] and
                    item.get("pq_protection") == "active"
                    for item in remaining["classes"]["pq"]["outputs"])
                for entry in migrated["transactions"]))

    stake_migrated = rpc("P", "migratetopq", {"group_ids": [stake_id], "include_stake": True,
                                               "confirm_stake": True, "feeRate": "0.0002"})
    require("explicit stake opt-in migrates the complete stake group",
            stake_migrated["stake_migrated"] is True and stake_migrated["transaction_count"] == 1 and
            outpoints(stake_migrated["transactions"][0]["inputs"]) == stake_outpoints)
    tip = confirm(tip, (wallet.tx_from_pool("P", stake_migrated["transactions"][0]["txid"]),), "guided-stake-migration")
    require("stake source is empty only after explicit migration",
            all(rpc("P", "gettxout", txid, vout, False) is None for txid, vout in stake_outpoints))

    tip = batched_and_shared_phase(tip)

    spend_txid, spend_tx = spend_one_pq("P", "post-migration-spend")
    tip = confirm(tip, (spend_tx,), "post-migration-spend")
    require("P and U follow the chain after migrated PQ spending",
            rpc("P", "gettransaction", spend_txid)["confirmations"] == 1 and
            rpc("U", "getbestblockhash") == tip)

    backup = base.RUN / "synthetic-post-migration-encrypted.bdb"
    rpc("P", "backupwallet", str(backup))
    rpc("P", "unloadwallet", "")
    require("original wallet is unloaded before restored-node signing", rpc("P", "listwallets") == [])
    keystore.start_restored("R", 7, backup, tip)
    require("restored node owns active migrated PQ outputs", bool(migrated_pq_coins("R")))
    rpc("R", "walletpassphrase", PASSPHRASE, 300)
    restored_txid, restored_tx = spend_one_pq("R", "restored-migration-spend")
    require("original wallet remains unavailable during restored PQ spend", rpc("P", "listwallets") == [])
    tip = confirm(tip, (restored_tx,), "restored-migration-spend")
    pq.agree(tip, ("R",))
    require("backup and fresh-node restore preserve PQ spending after migration",
            rpc("R", "gettransaction", restored_txid)["confirmations"] == 1 and
            rpc("P", "getbestblockhash") == tip and rpc("U", "getbestblockhash") == tip)
    pq.peers("end", tuple(pq.NODES))
    log("MIGRATION COMPLETE: mixed keys emptied in Fas 4 order; stake opt-in, dry-run, PQ spend and restore verified")


def on_timeout(signum, frame):
    raise TimeoutError(f"migration run interrupted by signal {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")
    signal.signal(signal.SIGTERM, on_timeout)
    workdir = Path(os.environ.get("PQ_WORKDIR", pq.HERE)).resolve()
    base.RUN = workdir / "run" / args.run_id
    base.RUN.mkdir(mode=0o700, parents=True)
    status = 1
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            main()
            status = 0
        except Exception:
            log(traceback.format_exc())
        finally:
            for name in list(base.procs):
                wallet.stop(name)
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
