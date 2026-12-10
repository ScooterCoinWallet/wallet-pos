#!/usr/bin/env python3
# Run isolated phase-0 exposure checks; see doc/pq-phase0-exposure.md for the exact invocation.
"""Exercise wallet-local exposure inventory, same-key sweep and receive warnings."""

import argparse
import os
import re
import signal
import subprocess
import sys
import time
import traceback
import base64
import http.client
import json
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote

import pq_softfork_test as pq
import pq_wallet_test as wallet
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, FromHex, ToHex, ser_uint256
from test_framework.script import (
    CScript, OP_0, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY,
    OP_HASH160,
)

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
COIN = pq.COIN
FEE = COIN // 1000
WARNING = "received to an address whose public key is already revealed"
PASSPHRASE = "synthetic-regtest-passphrase"


def script_hex(address):
    return rpc("P", "getaddressinfo", address)["scriptPubKey"]


def script_for(address):
    return CScript(bytes.fromhex(script_hex(address)))


def raw_tx(inputs, outputs):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), b"", 0xFFFFFFFF) for txid, vout in inputs]
    tx.vout = [CTxOut(amount, script) for amount, script in outputs]
    tx.rehash()
    return tx


def sign_and_send(tx):
    signed = rpc("P", "signrawtransactionwithwallet", ToHex(tx))
    require("raw fixture is completely signed by the wallet", signed["complete"], repr(signed))
    txid = rpc("P", "sendrawtransaction", signed["hex"])
    decoded = FromHex(CTransaction(), signed["hex"])
    decoded.rehash()
    return txid, decoded


def funding_tx(coin, outputs):
    total = sum(amount for amount, _ in outputs)
    change = coin[2] - total - FEE
    require("synthetic funding leaves a positive change output", change > COIN)
    change_address = rpc("P", "getnewaddress", "", "legacy")
    return sign_and_send(raw_tx([(coin[0], coin[1])], outputs + [(change, script_for(change_address))]))


def output(tx, index):
    return tx.vout[index].nValue, tx.vout[index].scriptPubKey


def rpc_error(method, *params):
    ok, message = base.rpc_try("P", method, *params)
    require(f"{method} is refused: {params[0] if params else ''}", not ok, str(message))
    return message


def named_rpc(node, wallet_name, method, *params):
    cfg = pq.NODES[node]
    conn = http.client.HTTPConnection("127.0.0.1", cfg["rpc"], timeout=120)
    auth = base64.b64encode(f"poc:{cfg['password']}".encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
    uri = "/wallet/" + quote(wallet_name, safe="")
    conn.request("POST", uri, body, {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    response = json.loads(conn.getresponse().read().decode())
    conn.close()
    if response.get("error"):
        raise base.RPCError(response["error"])
    return response["result"]


def class_map(inventory, name):
    return inventory["classes"][name]


def check_class_consistency(inventory):
    for name, summary in inventory["classes"].items():
        outputs = summary["outputs"]
        require(f"{name} class count and amount match its output list",
                summary["count"] == len(outputs) and
                Decimal(str(summary["amount"])) == sum((Decimal(str(item["amount"])) for item in outputs), Decimal(0)),
                repr(summary))


def exposure_outputs(inventory):
    seen = {}
    for summary in inventory["classes"].values():
        for item in summary["outputs"]:
            seen[(item["txid"], item["vout"])] = item
    return seen


def confirm(tip, txs=(), signal_bit=False):
    height = rpc("P", "getblockcount") + 1
    return pq.extend(tip, height, "P", f"exposure-{height}", txs, signal=signal_bit)


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("network namespace has only loopback", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("loopback is up", "<LOOPBACK,UP" in interfaces)
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29301)
    wallet.start("P", "P", 29302)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    require("new fixture wallet has avoid_reuse enabled by default", rpc("P", "getwalletinfo")["avoid_reuse"])

    owned = []
    owned_scripts = {}
    owned_addresses = {}
    addresses = {}
    pubs = {}

    def make_owned(height, label, raw_pubkey=False):
        address = rpc("P", "getnewaddress", label, "legacy")
        pub = rpc("P", "getaddressinfo", address)["pubkey"]
        addresses[label] = address
        pubs[label] = pub
        descriptor = rpc("U", "getdescriptorinfo", f"{'pk' if raw_pubkey else 'pkh'}({pub})")["descriptor"]
        block_hash, = rpc("U", "generatetodescriptor", 1, descriptor)
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = (coinbase["txid"], out["n"], round(out["value"] * COIN))
        owned.append(coin)
        owned_scripts[coin[:2]] = out["scriptPubKey"]["hex"]
        owned_addresses[coin[:2]] = address
        base.stake_heights[coin[:2]] = (height, block_hash)
        return block_hash

    tip = None
    for height, label in enumerate(("coinbase-p2pk", "fund-a", "fund-b", "stake-a", "stake-b"), 1):
        tip = make_owned(height, label, raw_pubkey=height == 1)
    pow_hashes = rpc("U", "generatetodescriptor", 104, rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"])
    for height, block_hash in enumerate(pow_hashes, 6):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = (coinbase["txid"], out["n"], round(out["value"] * COIN))
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    tip = make_owned(110, "immature")
    pq.agree(tip)
    require("P owns all five mature synthetic coinbase fixtures",
            all(rpc("P", "gettransaction", txid)["confirmations"] >= 100 for txid, _, _ in owned[:5]))

    reuse = rpc("P", "getnewaddress", "reuse", "legacy")
    hidden = rpc("P", "getnewaddress", "hidden", "legacy")
    fresh = rpc("P", "getnewaddress", "fresh", "legacy")
    locked = rpc("P", "getnewaddress", "locked", "legacy")
    sweep = rpc("P", "getnewaddress", "sweep", "legacy")
    sweep_pub = bytes.fromhex(rpc("P", "getaddressinfo", sweep)["pubkey"])
    sweep_hash = script_for(sweep)[3:23]
    sweep_p2pk = CScript([sweep_pub, OP_CHECKSIG])
    sweep_p2pkh = CScript([OP_DUP, OP_HASH160, sweep_hash, OP_EQUALVERIFY, OP_CHECKSIG])
    sweep_p2wpkh = CScript([OP_0, sweep_hash])
    nested_descriptor = rpc("P", "getdescriptorinfo", f"sh(wpkh({sweep_pub.hex()}))")["descriptor"]
    nested_address = rpc("P", "deriveaddresses", nested_descriptor)[0]
    sweep_nested = script_for(nested_address)
    sweep_info = rpc("P", "getaddressinfo", sweep)
    require("sweep P2PKH script and private key are wallet-owned",
            sweep_p2pkh == script_for(sweep) and sweep_info["ismine"] and sweep_info["solvable"] and not sweep_info["iswatchonly"], repr(sweep_info))
    extra_p2pk = CScript([bytes.fromhex(pubs["coinbase-p2pk"]), OP_CHECKSIG])
    # Keep the hidden fixture independent: an unspent bare-multisig output also
    # reveals every participant key to its sibling hash-committed outputs.
    multisig_address = rpc("P", "getnewaddress", "multisig-participant", "legacy")
    multi_pub = rpc("P", "getaddressinfo", multisig_address)["pubkey"]
    bare_multisig = CScript(bytes.fromhex(rpc("P", "createmultisig", 1, [pubs["coinbase-p2pk"], multi_pub])["redeemScript"]))

    fixture_outputs = [
        (2 * COIN, extra_p2pk),                 # 0
        (2 * COIN, bare_multisig),              # 1
        (2 * COIN, script_for(reuse)),           # 2: spent below
        (2 * COIN, script_for(reuse)),           # 3: remains revealed
        (2 * COIN, script_for(hidden)),          # 4
        (2 * COIN, script_for(fresh)),           # 5
        (2 * COIN, script_for(locked)),          # 6
        (2 * COIN, sweep_p2pk),                  # 7
        (2 * COIN, sweep_p2pkh),                 # 8: spent below
        (2 * COIN, sweep_p2pkh),                 # 9: remains and is marked used
        (2 * COIN, sweep_p2wpkh),                # 10
        (2 * COIN, sweep_nested),                # 11
    ]
    fixture_txid, fixture = funding_tx(owned[1], fixture_outputs)
    tip = confirm(tip, (fixture,))

    spend_destination = rpc("P", "getnewaddress", "spend-destination", "legacy")
    reveal_txid, reveal = sign_and_send(raw_tx(
        [(fixture_txid, 2)],
        [(2 * COIN - FEE, script_for(spend_destination))]))
    sweep_reveal_txid, sweep_reveal = sign_and_send(raw_tx(
        [(fixture_txid, 8)],
        [(2 * COIN - FEE, script_for(spend_destination))]))
    tip = confirm(tip, (reveal, sweep_reveal))

    # A new receipt to the already spent address must warn; a fresh address must not.
    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    receipt_txid, receipt = funding_tx(owned[2], [
        (3 * COIN, script_for(reuse)),
        (3 * COIN, script_for(fresh)),
    ])
    tip = confirm(tip, (receipt,))
    with debug.open() as stream:
        stream.seek(offset)
        warning_lines = [line for line in stream if "Exposure warning:" in line]
    require("receive to revealed key logs exactly one txid:vout warning",
            sum(f"{receipt_txid}:0" in line and WARNING in line for line in warning_lines) == 1,
            repr(warning_lines))
    require("receive to fresh key has no log warning",
            not any(f"{receipt_txid}:1" in line for line in warning_lines))

    details = rpc("P", "gettransaction", receipt_txid)["details"]
    warned = next(item for item in details if item.get("vout") == 0 and item["category"] == "receive")
    unwarned = next(item for item in details if item.get("vout") == 1 and item["category"] == "receive")
    require("gettransaction carries receive-to-revealed warning", warned.get("exposure_warning") == WARNING, repr(details))
    require("gettransaction fresh receive omits warning", "exposure_warning" not in unwarned)
    listed = rpc("P", "listtransactions", "*", 100, 0)
    listed_receipt = [item for item in listed if item["txid"] == receipt_txid and item["category"] == "receive"]
    require("listtransactions warning is limited to the revealed output",
            any(item.get("vout") == 0 and item.get("exposure_warning") == WARNING for item in listed_receipt) and
            any(item.get("vout") == 1 and "exposure_warning" not in item for item in listed_receipt))
    unspent_reuse = rpc("P", "listunspent", 1, 9999999, [reuse])
    unspent_hidden = rpc("P", "listunspent", 1, 9999999, [hidden])
    require("listunspent marks every unspent output on the revealed address",
            len(unspent_reuse) == 2 and all(item.get("exposure_warning") == WARNING and item["reused"] for item in unspent_reuse))
    require("listunspent hidden output has no warning", len(unspent_hidden) == 1 and "exposure_warning" not in unspent_hidden[0])

    before_wallet = rpc("P", "getwalletinfo")
    before_unspent = rpc("P", "listunspent", 0)
    inventory = rpc("P", "listexposure")
    after_wallet = rpc("P", "getwalletinfo")
    after_unspent = rpc("P", "listunspent", 0)
    require("listexposure is read-only", before_wallet == after_wallet and before_unspent == after_unspent)
    require("listexposure repeats deterministically", inventory == rpc("P", "listexposure"))
    check_class_consistency(inventory)
    all_outputs = exposure_outputs(inventory)
    require("p2pk class includes coinbase and raw-transaction outputs",
            all((txid, vout) in all_outputs and "p2pk" in all_outputs[(txid, vout)]["classes"]
                for txid, vout in [(owned[0][0], 0), (fixture_txid, 0), (fixture_txid, 7)]))
    require("bare_multisig class reports the one raw fixture with its amount",
            class_map(inventory, "bare_multisig")["count"] == 1 and
            class_map(inventory, "bare_multisig")["amount"] == 2 and
            class_map(inventory, "bare_multisig")["outputs"][0]["txid"] == fixture_txid,
            repr(class_map(inventory, "bare_multisig")))
    require("revealed_key class detects address reuse after first spend",
            "revealed_key" in all_outputs[(fixture_txid, 3)]["classes"] and
            all_outputs[(fixture_txid, 3)]["revealed_by"] == reveal_txid)
    require("same key is revealed across P2PKH, P2WPKH and P2SH-P2WPKH",
            all("revealed_key" in all_outputs[(fixture_txid, index)]["classes"] for index in (9, 10, 11)))
    require("hidden class contains only unrevealed hash commitments",
            "hidden" in all_outputs[(fixture_txid, 4)]["classes"] and
            "revealed_key" not in all_outputs[(fixture_txid, 4)]["classes"])
    no_details = rpc("P", "listexposure", False, 1)
    require("include_outputs=false suppresses only output lists",
            all("outputs" not in summary for summary in no_details["classes"].values()) and
            no_details["output_count"] == inventory["output_count"])
    require("minconf filters the complete inventory", rpc("P", "listexposure", True, 999999)["output_count"] == 0)

    locked_outpoint = {"txid": fixture_txid, "vout": 6}
    rpc("P", "lockunspent", False, [locked_outpoint])
    message = rpc_error("sweepkeyoutputs", locked, fresh, {"broadcast": False})
    require("sweep names a locked output", "Locked output" in message and f"{fixture_txid}:6" in message, message)
    rpc("P", "lockunspent", True, [locked_outpoint])
    message = rpc_error("sweepkeyoutputs", addresses["immature"], fresh, {"broadcast": False})
    require("sweep names an immature coinbase output", "Immature output" in message, message)
    message = rpc_error("sweepkeyoutputs", sweep, reuse, {"broadcast": False})
    require("sweep refuses an already revealed destination", "already revealed or used" in message, message)

    # Activate the existing regtest-only prototype using the established harness path.
    for _ in range(6):
        tip = confirm(tip, signal_bit=True)
    for _ in range(16):
        if rpc("P", "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"] == "active":
            break
        tip = confirm(tip)
    pq.deployment("active")
    pq_address = rpc("P", "getnewpqaddress")["address"]
    pq_funding, pq_tx = funding_tx(owned[4], [(5 * COIN // 4, script_for(pq_address))])
    tip = confirm(tip, (pq_tx,))
    pq_info = rpc("P", "getaddressinfo", pq_address)
    pq_vout = next(out["n"] for out in rpc("P", "decoderawtransaction", rpc("P", "gettransaction", pq_funding)["hex"])["vout"]
                   if out["scriptPubKey"]["hex"] == pq_info["scriptPubKey"])
    message = rpc_error("sweepkeyoutputs", pq_address, fresh, {"broadcast": False})
    require("sweep explicitly refuses a PQ source", "not classical-key outputs" in message, message)

    mature_owned = [coin for coin in owned[:5]
                    if rpc("P", "gettxout", coin[0], coin[1], False) and
                    rpc("P", "gettxout", coin[0], coin[1], False)["confirmations"] >= 100]
    tip = wallet.wallet_stake("P", "phase-0 exposure", mature_owned)
    stake_block = rpc("P", "getblock", tip, 2)
    coinstake = stake_block["tx"][1]
    stake_input = coinstake["vin"][0]
    stake_source = owned_addresses[(stake_input["txid"], stake_input["vout"])]
    message = rpc_error("sweepkeyoutputs", stake_source, fresh, {"broadcast": False})
    require("sweep refuses the immature coinstake as stake-locked", "Stake-locked output" in message, message)

    inventory = rpc("P", "listexposure")
    check_class_consistency(inventory)
    all_outputs = exposure_outputs(inventory)
    stake_outputs = class_map(inventory, "stake_key")["outputs"]
    coinstake_outpoints = {(coinstake["txid"], out["n"]) for out in coinstake["vout"][1:]}
    reported_stake_outpoints = {(item["txid"], item["vout"]) for item in stake_outputs}
    require("stake_key is determined from this wallet's signed coinstake inputs",
            coinstake_outpoints and coinstake_outpoints.issubset(reported_stake_outpoints) and
            all(item.get("revealed_by") == coinstake["txid"] for item in stake_outputs
                if (item["txid"], item["vout"]) in coinstake_outpoints) and
            all("p2pk" in item["classes"] for item in stake_outputs if (item["txid"], item["vout"]) in coinstake_outpoints),
            repr(stake_outputs))
    require("pq class reports the v1/32 output separately with count and amount",
            class_map(inventory, "pq")["count"] == 1 and class_map(inventory, "pq")["amount"] == 1.25 and
            class_map(inventory, "pq")["outputs"][0]["txid"] == pq_funding and
            class_map(inventory, "pq")["outputs"][0]["vout"] == pq_vout)

    sweep_destination = rpc("P", "getnewaddress", "sweep-destination", "legacy")
    expected = {(fixture_txid, index) for index in (7, 9, 10, 11)}
    before_mempool = rpc("P", "getrawmempool")
    dryrun = rpc("P", "sweepkeyoutputs", sweep, sweep_destination, {"broadcast": False})
    dry_tx = FromHex(CTransaction(), dryrun["hex"])
    dry_inputs = {(ser_uint256(vin.prevout.hash)[::-1].hex(), vin.prevout.n) for vin in dry_tx.vin}
    require("dryrun selects all four remaining forms on the key in one signed transaction",
            len(dryrun["inputs"]) == 4 and not dryrun["broadcast"] and len(dry_tx.vout) == 1 and dry_inputs == expected,
            f"expected={sorted(expected)} actual={sorted(dry_inputs)}")
    require("dryrun leaves wallet UTXOs and mempool unchanged",
            rpc("P", "getrawmempool") == before_mempool and all(rpc("P", "gettxout", txid, vout, False) for txid, vout in expected))

    swept = rpc("P", "sweepkeyoutputs", sweep, sweep_destination)
    require("broadcast sweep spends every used and unused same-key output",
            swept["broadcast"] and {(item["txid"], item["vout"]) for item in swept["inputs"]} == expected)
    sweep_tx = FromHex(CTransaction(), rpc("P", "getrawtransaction", swept["txid"]))
    sweep_tx.rehash()
    tip = confirm(tip, (sweep_tx,))
    remaining = exposure_outputs(rpc("P", "listexposure"))
    require("same-key exposure counts drop to zero after the confirmed sweep",
            not any(outpoint in remaining for outpoint in expected) and
            not rpc("P", "listunspent", 0, 9999999, [sweep]))
    require("sweep destination is a fresh hidden output",
            any(item["txid"] == swept["txid"] and "hidden" in item["classes"] for item in remaining.values()))

    # The prototype deliberately refuses encryption after a PQ key exists. Use a
    # separate encrypted wallet for lock authorization, then unload the default.
    default_wallet_name = rpc("P", "getwalletinfo")["walletname"]
    created = rpc("P", "createwallet", "locktest", False, False, PASSPHRASE, True)
    require("separate encrypted avoid_reuse wallet is created", created["name"] == "locktest", repr(created))
    lock_address = named_rpc("P", "locktest", "getnewaddress", "lock-test", "legacy")
    lock_funding = named_rpc("P", default_wallet_name, "sendtoaddress", lock_address, 2)
    named_rpc("P", default_wallet_name, "unloadwallet")
    lock_tx = wallet.tx_from_pool("P", lock_funding)
    tip = confirm(tip, (lock_tx,))
    require("encrypted wallet owns its confirmed sweep fixture",
            len(rpc("P", "listunspent", 1, 9999999, [lock_address])) == 1)
    rpc("P", "walletlock")
    message = rpc_error("sweepkeyoutputs", lock_address, fresh, {"broadcast": False})
    require("locked wallet is refused before sweep construction", "Please enter the wallet passphrase" in message, message)
    rpc("P", "walletpassphrase", PASSPHRASE, 60, True)
    message = rpc_error("sweepkeyoutputs", lock_address, fresh, {"broadcast": False})
    require("staking-only unlock cannot authorize a sweep", "unlocked for staking only" in message, message)
    rpc("P", "walletpassphrase", PASSPHRASE, 60, False)
    unlocked_dryrun = rpc("P", "sweepkeyoutputs", lock_address, fresh, {"broadcast": False})
    require("normal unlock permits a legitimate signed dryrun", not unlocked_dryrun["broadcast"] and len(unlocked_dryrun["inputs"]) == 1)
    rpc("P", "walletlock")

    pq.peers("end", ("U", "P"))
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("network namespace still has only loopback at end", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


def on_timeout(signum, frame):
    raise TimeoutError(f"exposure run interrupted by signal {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    run_id = args.run_id
    if not re.fullmatch(r"run-[0-9]+", run_id):
        sys.exit("expected a fresh run-NN")
    signal.signal(signal.SIGTERM, on_timeout)
    workdir = Path(os.environ.get("PQ_WORKDIR", pq.HERE)).resolve()
    base.RUN = workdir / "run" / run_id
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
            own_pattern = str(base.RUN) + "/.*scootercoind"
            left = subprocess.run(["pgrep", "-f", own_pattern], capture_output=True, text=True).stdout.split()
            base.check("no scootercoind from this exposure run remains", not left, f"pgrep={left}")
            global_left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip()
            log(f"pgrep: 0 daemons from this run; global namespace count including parallel jobs={global_left or '0'}")
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
