#!/usr/bin/env python3
"""Exercise ordinary-wallet multi-input PQ spends, lane fees, PQ change and RBF."""

import argparse
import base64
from decimal import Decimal
import os
import re
import signal
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pq_wallet_test as wallet
import pq_wallet_keystore_test as keystore

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
COIN = pq.COIN
PASSPHRASE = "synthetic-pq-spend-passphrase"
FEE_RATE = Decimal("0.0002")
FEE_RATE_SAT_KVB = int(FEE_RATE * COIN)


def rpc_error(node, code, method, *params):
    try:
        result = rpc(node, method, *params, quiet=True)
    except base.RPCError as error:
        require(f"{node} {method} returns RPC code {code}", error.code == code,
                f"actual={error.code} message={error.message!r}")
        return error.message
    require(f"{node} {method} is refused with RPC code {code}", False, repr(result))
    return ""


def output_for_address(node, txid, address):
    return wallet.output_in_wallet(node, txid, rpc(node, "getaddressinfo", address)["scriptPubKey"])


def read_compact_size(data, offset):
    first = data[offset]
    if first < 253:
        return first, offset + 1
    width = {253: 2, 254: 4, 255: 8}[first]
    end = offset + 1 + width
    return int.from_bytes(data[offset + 1:end], "little"), end


def write_compact_size(value):
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xffffffff:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def parse_psbt(encoded):
    raw = base64.b64decode(encoded)
    if not raw.startswith(b"psbt\xff"):
        raise ValueError("not a PSBT")
    offset = 5
    maps = []
    while offset < len(raw):
        pairs = []
        while True:
            key_size, offset = read_compact_size(raw, offset)
            if key_size == 0:
                break
            key = raw[offset:offset + key_size]
            offset += key_size
            value_size, offset = read_compact_size(raw, offset)
            value = raw[offset:offset + value_size]
            offset += value_size
            pairs.append((key, value))
        maps.append(pairs)
    return maps


def serialize_psbt(maps):
    raw = bytearray(b"psbt\xff")
    for pairs in maps:
        for key, value in pairs:
            raw += write_compact_size(len(key)) + key
            raw += write_compact_size(len(value)) + value
        raw += b"\x00"
    return base64.b64encode(raw).decode()


def replace_psbt_utxo(encoded, key_type, value):
    maps = parse_psbt(encoded)
    maps[1] = [(key, old_value) for key, old_value in maps[1] if key not in (b"\x00", b"\x01")]
    maps[1].insert(0, (bytes([key_type]), value))
    return serialize_psbt(maps)


def witness_utxo_value(txid, vout, amount=None):
    coin = rpc("P", "gettxout", txid, vout)
    value = coin["value"] if amount is None else amount
    satoshis = int(Decimal(str(value)) * COIN)
    script = bytes.fromhex(coin["scriptPubKey"]["hex"])
    return struct.pack("<q", satoshis) + write_compact_size(len(script)) + script


def fund_and_send(inputs, mode="only", amount=Decimal("0.25"), fee_rate=FEE_RATE,
                  replaceable=True, broadcast=True, conf_target=None):
    before_unspent = rpc("P", "listunspent", 0, 9999999)
    source_addresses = {item["address"] for item in before_unspent
                        if any(item["txid"] == txid and item["vout"] == index for txid, index in inputs)}
    destination = rpc("U", "getnewaddress", "pq-spend-recipient", "legacy")
    raw = rpc("P", "createrawtransaction",
              [{"txid": txid, "vout": index} for txid, index in inputs],
              {destination: str(amount)}, 0, replaceable)
    options = {"pq_inputs": mode, "replaceable": replaceable}
    if fee_rate is not None:
        options["feeRate"] = str(fee_rate)
    if conf_target is not None:
        options["conf_target"] = conf_target
    funded = rpc("P", "fundrawtransaction", raw, options)
    signed = rpc("P", "signrawtransactionwithwallet", funded["hex"])
    require("ordinary wallet signing completes every selected input", signed["complete"], repr(signed))
    if not broadcast:
        return funded, signed, destination
    txid = rpc("P", "sendrawtransaction", signed["hex"])
    entry = rpc("P", "getmempoolentry", txid)
    require("every PQ-input transaction is PQ-classed in the mempool", entry["pqclass"] is True)
    decoded = rpc("P", "decoderawtransaction", signed["hex"])
    require("manual coin control retains exactly the requested input count",
            len(decoded["vin"]) == len(inputs), f"expected={len(inputs)} actual={len(decoded['vin'])}")
    if fee_rate is not None:
        paid_sat_kvb = int(Decimal(str(entry["fees"]["base"])) * COIN * 1000 / entry["vsize"])
        require("paid PQ feerate meets the requested target",
                paid_sat_kvb >= int(fee_rate * COIN),
                f"paid={paid_sat_kvb} target={int(fee_rate * COIN)}")
    require("maximum signed estimate covers final signed vsize with little overshoot",
            funded["estimated_vsize"] >= entry["vsize"] and funded["estimated_vsize"] - entry["vsize"] <= 2,
            f"inputs={len(inputs)} estimated={funded['estimated_vsize']} final={entry['vsize']}")
    require("PQ spend reports PQ lane metadata and backup requirement",
            funded["fee_lane"] == "pq" and funded["pq_class"] is True and funded["backup_required"] is True,
            repr(funded))
    change_indexes = [out["n"] for out in decoded["vout"]
                      if out["scriptPubKey"]["hex"].startswith("5120")]
    require("PQ spend creates exactly one PQ output for its fresh change", len(change_indexes) == 1,
            repr(decoded["vout"]))
    change_index = change_indexes[0]
    listed = rpc("P", "listunspent", 0, 9999999)
    change = next(item for item in listed if item["txid"] == txid and item["vout"] == change_index)
    require("fresh PQ change is owned, spendable and not a source address",
            change["spendable"] and change["solvable"] and change.get("pq_protection") == "active" and
            change["address"] != destination and change["address"] not in source_addresses,
            repr(change))
    return funded, signed, destination, txid, entry, (txid, change_index)


def confirm(tip, txid, label):
    tx = wallet.tx_from_pool("P", txid)
    new_tip = keystore.confirm(tip, (tx,), label)
    require("P and U both accept the block containing the wallet PQ spend",
            rpc("P", "gettransaction", txid)["confirmations"] == 1 and
            rpc("U", "getblockcount") == rpc("P", "getblockcount"))
    return new_tip


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("spend namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("spend namespace loopback is up", "<LOOPBACK,UP" in interfaces)
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29501)
    wallet.start("P", "P", 29502)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    tip = keystore.create_active_chain()

    addresses = []
    funding = []
    for index in range(20):
        created = rpc("P", "getnewpqaddress")
        addresses.append(created["address"])
        funding.append(rpc("P", "sendtoaddress", created["address"], 2))
    transactions = [wallet.tx_from_pool("P", txid) for txid in funding]
    tip = keystore.confirm(tip, transactions, "spend-funding")
    coins = [(txid, output_for_address("P", txid, address))
             for txid, address in zip(funding, addresses)]
    require("all synthetic PQ funding outputs are confirmed and spendable",
            all(item["spendable"] and item["solvable"] for item in rpc("P", "listunspent", 1)
                if item["txid"] in funding))

    # A PQ spend cannot be redirected to classical change through raw options.
    destination = rpc("U", "getnewaddress", "pq-change-refusal", "legacy")
    raw = rpc("P", "createrawtransaction",
              [{"txid": coins[0][0], "vout": coins[0][1]}], {destination: "0.25"})
    message = rpc_error("P", -4, "fundrawtransaction", raw,
                        {"pq_inputs": "only", "changeAddress": destination})
    require("PQ spend refuses explicit classical change",
            "PQ change must be a fresh wallet-generated PQ address" in message, message)

    # No estimator history: the wallet reports its configured fallback explicitly.
    funded, signed, destination, txid, entry, change = fund_and_send(
        [coins.pop(0)], fee_rate=None, conf_target=2)
    require("empty PQ estimator history reports fallback rather than exact-target certainty",
            funded["fee_reason"] == "Fallback fee", repr(funded))
    tip = confirm(tip, txid, "spend-fallback")

    automatic = rpc("P", "sendtoaddress", destination, 0.01, "", "", False, True, 2, "UNSET", True, "only")
    require("automatic sendtoaddress PQ mode returns txid, size and fee metadata",
            automatic["pq_class"] and automatic["fee_lane"] == "pq" and automatic["backup_required"] and
            automatic["estimated_vsize"] > 0 and automatic["fee"] > 0, repr(automatic))
    tip = confirm(tip, automatic["txid"], "spend-automatic")

    automatic_many = rpc("P", "sendmany", "", {destination: "0.01"}, 1, "", [], True, 2, "UNSET", "only")
    require("sendmany exposes the same explicit PQ mode and result metadata",
            automatic_many["pq_class"] and automatic_many["fee_lane"] == "pq" and
            automatic_many["backup_required"], repr(automatic_many))
    tip = confirm(tip, automatic_many["txid"], "spend-automatic-many")

    psbt_coin = next(item for item in rpc("P", "listunspent", 0)
                     if item["txid"] == automatic_many["txid"] and item.get("pq_protection") == "active")
    psbt = rpc("P", "walletcreatefundedpsbt",
               [{"txid": psbt_coin["txid"], "vout": psbt_coin["vout"]}],
               [{destination: "0.01"}], 0,
               {"pq_inputs": "only", "feeRate": str(FEE_RATE), "replaceable": True})
    require("walletcreatefundedpsbt uses PQ sizing, lane fee and fresh PQ change",
            psbt["pq_class"] and psbt["fee_lane"] == "pq" and psbt["backup_required"] and
            psbt["estimated_vsize"] > 0, repr(psbt))

    # C1: a PSBT cannot choose a different amount or transaction for a PQ coin.
    honest_witness = replace_psbt_utxo(
        psbt["psbt"], 1, witness_utxo_value(psbt_coin["txid"], psbt_coin["vout"]))
    lying_witness = replace_psbt_utxo(
        psbt["psbt"], 1, witness_utxo_value(psbt_coin["txid"], psbt_coin["vout"], Decimal("0.00000001")))
    message = rpc_error("P", -8, "walletprocesspsbt", lying_witness, True)
    require("PQ PSBT rejects a witness_utxo amount that disagrees with mapWallet",
            "witness_utxo disagrees with the wallet's prevout" in message, message)

    wrong_transaction = bytes.fromhex(rpc("P", "gettransaction", automatic["txid"])["hex"])
    wrong_non_witness = replace_psbt_utxo(psbt["psbt"], 0, wrong_transaction)
    message = rpc_error("P", -22, "walletprocesspsbt", wrong_non_witness, True)
    require("PQ PSBT rejects a non_witness_utxo with the wrong outpoint hash",
            "Non-witness UTXO does not match outpoint hash" in message, message)

    # A hash-matching full transaction passes PSBT parsing but cannot make P
    # sign another wallet's PQ coin. This exercises FillPSBT, not decodepsbt on
    # the caller's unchanged input string.
    wallet.start("R", "P", 29503)
    pq.add_peer("R", "P")
    pq.agree(tip, ("R", "P"))
    pq.peers("foreign", ("R",))
    foreign_address = rpc("R", "getnewpqaddress")["address"]
    foreign_script = base.CScript(bytes.fromhex(rpc("R", "getaddressinfo", foreign_address)["scriptPubKey"]))
    foreign_source = base.stake_pool.pop(0)
    foreign_tx = base.make_tx(
        [(foreign_source[0], foreign_source[1], base.P2PK)],
        [(2 * COIN, foreign_script), (foreign_source[2] - 2 * COIN - 100_000, base.P2PK)])
    foreign_tx.rehash()
    foreign_txid = rpc("U", "sendrawtransaction", base.ToHex(foreign_tx))
    foreign_vout = 0
    tip = keystore.confirm(tip, (foreign_tx,), "spend-foreign-pq-funding")
    pq.agree(tip, ("U", "P", "R"))
    rpc_error("P", -5, "gettransaction", foreign_txid)
    foreign_raw = rpc("P", "createrawtransaction",
                      [{"txid": foreign_txid, "vout": foreign_vout}], {destination: "1"})
    foreign_psbt = replace_psbt_utxo(
        rpc("P", "converttopsbt", foreign_raw), 0,
        bytes.fromhex(rpc("R", "gettransaction", foreign_txid)["hex"]))
    message = rpc_error("P", -8, "walletprocesspsbt", foreign_psbt, True)
    require("FillPSBT refuses a hash-matching non_witness_utxo without a usable PQ key",
            "No usable key for this PQ output" in message, message)
    pq.peers("foreign end", ("R",))
    wallet.stop("R")
    pq.NODES.pop("R")

    processed_witness = rpc("P", "walletprocesspsbt", honest_witness, True)
    require("honest witness-only PQ PSBT still signs against the wallet's own coin",
            processed_witness["complete"], repr(processed_witness))
    processed = rpc("P", "walletprocesspsbt", psbt["psbt"], True)
    require("walletprocesspsbt produces the stored-profile PQ witness", processed["complete"], repr(processed))
    finalized = rpc("P", "finalizepsbt", processed["psbt"])
    require("PQ PSBT finalizes to a complete transaction", finalized["complete"], repr(finalized))
    psbt_txid = rpc("P", "sendrawtransaction", finalized["hex"])
    psbt_entry = rpc("P", "getmempoolentry", psbt_txid)
    require("finalized PQ PSBT is PQ-classed and matches its size estimate",
            psbt_entry["pqclass"] and psbt["estimated_vsize"] >= psbt_entry["vsize"] and
            psbt["estimated_vsize"] - psbt_entry["vsize"] <= 2)
    tip = confirm(tip, psbt_txid, "spend-psbt")

    size_rows = []
    for count in (1, 2, 4, 8):
        funded, signed, destination, txid, entry, change = fund_and_send(
            [coins.pop(0) for _ in range(count)])
        size_rows.append((count, funded["estimated_vsize"], entry["vsize"]))
        log(f"SIZE inputs={count} estimated={funded['estimated_vsize']} final={entry['vsize']} "
            f"fee={entry['fees']['base']}")
        tip = confirm(tip, txid, f"spend-{count}-inputs")
    require("size matrix covers 1, 2, 4 and 8 PQ inputs", [row[0] for row in size_rows] == [1, 2, 4, 8])

    # Explicit mixed input selection: one classical coin plus one PQ coin.
    classical = next(item for item in rpc("P", "listunspent", 1) if not item.get("pq_protection"))
    mixed_inputs = [(classical["txid"], classical["vout"]), coins.pop(0)]
    funded, signed, destination, txid, entry, mixed_change = fund_and_send(mixed_inputs, mode="allow")
    decoded = rpc("P", "decoderawtransaction", signed["hex"])
    require("mixed spend carries both classical and PQ input forms",
            any(vin.get("txinwitness") for vin in decoded["vin"]) and
            any("scriptSig" in vin and vin["scriptSig"].get("hex") for vin in decoded["vin"]),
            repr(decoded["vin"]))
    tip = confirm(tip, txid, "spend-mixed")

    # Default classical funding covers all classical coins without selecting PQ,
    # then fails rather than dipping into PQ when one more coin is requested.
    unspent = rpc("P", "listunspent", 1)
    classical_coins = [item for item in unspent if not item.get("pq_protection")]
    classical_total = sum((Decimal(str(item["amount"])) for item in classical_coins), Decimal(0))
    raw = rpc("P", "createrawtransaction", [], {destination: str(classical_total)})
    classical_funded = rpc("P", "fundrawtransaction", raw,
                           {"subtractFeeFromOutputs": [0], "pq_inputs": "exclude"})
    funded_inputs = {item["txid"] for item in rpc("P", "decoderawtransaction", classical_funded["hex"])["vin"]}
    require("default classical selection never mixes a PQ coin",
            funded_inputs and funded_inputs.issubset({item["txid"] for item in classical_coins}) and
            classical_funded["pq_class"] is False and classical_funded["fee_lane"] == "classical")
    raw = rpc("P", "createrawtransaction", [], {destination: str(classical_total + Decimal(1))})
    message = rpc_error("P", -4, "fundrawtransaction", raw,
                        {"subtractFeeFromOutputs": [0], "pq_inputs": "exclude"})
    require("default classical flow fails with insufficient funds instead of mixing PQ",
            "Insufficient funds" in message, message)

    # Build real PQ confirmation history with repeated spends of confirmed PQ change.
    history_change = mixed_change
    for index in range(30):
        funded, signed, destination, txid, entry, history_change = fund_and_send(
            [history_change], amount=Decimal("0.01"), fee_rate=Decimal("0.001"), replaceable=False)
        tip = confirm(tip, txid, f"spend-fee-history-{index:02d}")
    estimate = rpc("P", "estimatesmartfee", 2, "CONSERVATIVE", "pq")
    require("seeded PQ lane has an actual confirmation estimate", "feerate" in estimate, repr(estimate))
    funded, signed, destination, txid, entry, estimated_change = fund_and_send(
        [history_change], amount=Decimal("0.01"), fee_rate=None, conf_target=2, replaceable=False)
    require("PQ wallet uses estimator history instead of fallback when available",
            funded["fee_reason"] != "Fallback fee", repr(funded))
    paid_sat_kvb = int(Decimal(str(entry["fees"]["base"])) * COIN * 1000 / entry["vsize"])
    target_sat_kvb = int(Decimal(str(estimate["feerate"])) * COIN)
    require("estimator-driven spend pays at least the PQ estimate",
            paid_sat_kvb >= target_sat_kvb, f"paid={paid_sat_kvb} target={target_sat_kvb}")
    tip = confirm(tip, txid, "spend-estimated")

    # RBF retains PQ change and recomputes against the PQ lane.
    funded, signed, destination, original_txid, original_entry, bump_change = fund_and_send(
        [estimated_change], amount=Decimal("0.01"), fee_rate=FEE_RATE, replaceable=True)
    bumped = rpc("P", "bumpfee", original_txid)
    bumped_txid = bumped["txid"]
    bumped_entry = rpc("P", "getmempoolentry", bumped_txid)
    require("bumpfee keeps a PQ spend PQ-classed and raises its absolute fee",
            bumped_entry["pqclass"] is True and bumped["fee"] > bumped["origfee"], repr(bumped))
    bumped_decoded = rpc("P", "decoderawtransaction", rpc("P", "getrawtransaction", bumped_txid))
    require("bumpfee keeps change on a PQ output",
            sum(out["scriptPubKey"]["hex"].startswith("5120") for out in bumped_decoded["vout"]) == 1)
    tip = confirm(tip, bumped_txid, "spend-bumped")

    # The fee class follows the PQ inputs, not whether change was needed: a
    # changeless PQ spend still reports and pays the PQ lane.
    exact_coin = coins.pop(0)
    exact_value = next(Decimal(str(item["amount"])) for item in rpc("P", "listunspent", 1)
                       if item["txid"] == exact_coin[0] and item["vout"] == exact_coin[1])
    destination = rpc("U", "getnewaddress", "pq-spend-no-change", "legacy")
    raw = rpc("P", "createrawtransaction", [{"txid": exact_coin[0], "vout": exact_coin[1]}],
              {destination: str(exact_value)})
    exact = rpc("P", "fundrawtransaction", raw,
                {"pq_inputs": "only", "subtractFeeFromOutputs": [0], "feeRate": str(FEE_RATE)})
    exact_decoded = rpc("P", "decoderawtransaction", exact["hex"])
    require("changeless PQ spend has no change output",
            exact["changepos"] == -1 and len(exact_decoded["vout"]) == 1, repr(exact_decoded["vout"]))
    require("changeless PQ spend reports the PQ fee lane and PQ class",
            exact["fee_lane"] == "pq" and exact["pq_class"] is True, repr(exact))
    exact_signed = rpc("P", "signrawtransactionwithwallet", exact["hex"])
    exact_txid = rpc("P", "sendrawtransaction", exact_signed["hex"])
    exact_entry = rpc("P", "getmempoolentry", exact_txid)
    require("changeless PQ spend is PQ-classed in the mempool and pays the requested PQ rate",
            exact_entry["pqclass"] is True and
            int(Decimal(str(exact_entry["fees"]["base"])) * COIN * 1000 / exact_entry["vsize"]) >= FEE_RATE_SAT_KVB,
            repr(exact_entry))
    tip = confirm(tip, exact_txid, "spend-no-change")

    rpc("P", "encryptwallet", PASSPHRASE)
    rpc_error("P", -13, "sendtoaddress", destination, 0.01, "", "", False, True, 2, "UNSET", True, "only")
    rpc("P", "walletpassphrase", PASSPHRASE, 60, True)
    rpc_error("P", -13, "sendtoaddress", destination, 0.01, "", "", False, True, 2, "UNSET", True, "only")
    rpc("P", "walletlock")
    rpc("P", "walletpassphrase", PASSPHRASE, 60)
    require("full unlock restores PQ signing authorization", rpc("P", "getwalletinfo")["unlocked_until"] > 0)

    pq.peers("end", ("U", "P"))
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("spend namespace still has loopback only at end",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


def on_timeout(signum, frame):
    raise TimeoutError(f"wallet spend run interrupted by signal {signum}")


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
            leftovers = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True)
            count = int(leftovers.stdout.strip() or 0) if leftovers.returncode in (0, 1) else -1
            log(f"ISOLATION pgrep={count} exit={leftovers.returncode}")
            status |= count != 0
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
