#!/usr/bin/env python3
# Run the phase-0 wallet policy checks with explicit P/U binaries and an isolated fresh workdir.
"""Exercise safe wallet defaults and public-key exposure guards on isolated regtest."""

import argparse
import base64
import http.client
import json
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
from test_framework.messages import CTransaction, CTxOut, ToHex

base = pq.base
rpc = pq.rpc
require = pq.require


def wallet_rpc(node, wallet_name, method, *params):
    """Call a named wallet without depending on process-global wallet selection."""
    cfg = pq.NODES[node]
    conn = http.client.HTTPConnection("127.0.0.1", cfg["rpc"], timeout=120)
    auth = base64.b64encode(f"poc:{cfg['password']}".encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
    conn.request("POST", f"/wallet/{wallet_name}", body,
                 {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    response = json.loads(conn.getresponse().read().decode())
    conn.close()
    if response.get("error"):
        raise base.RPCError(response["error"])
    return response["result"]


def raw_with_script(script, amount=base.COIN):
    tx = CTransaction()
    tx.vout = [CTxOut(amount, script)]
    return ToHex(tx)


def script_for_address(node, address):
    return bytes.fromhex(rpc(node, "validateaddress", address)["scriptPubKey"])


def output_address(tx, position):
    return tx["vout"][position]["scriptPubKey"]["addresses"][0]


def fund_raw(script, options=None):
    return rpc("P", "fundrawtransaction", raw_with_script(script), options or {})


def expect_funding_refusal(label, script, options, option_name):
    ok, message = base.rpc_try("P", "fundrawtransaction", raw_with_script(script), options)
    require(label, not ok and option_name in message and "Refusing" in message, message)


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("phase-0 namespace has only loopback", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29401)
    wallet.start("P", "P", 29402)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))

    require("automatically created default wallet has avoid_reuse", rpc("P", "getwalletinfo")["avoid_reuse"])
    require("avoidpartialspends defaults to enabled in getwalletinfo",
            rpc("P", "getwalletinfo")["avoidpartialspends"])
    rpc("P", "createwallet", "created-default")
    require("createwallet defaults avoid_reuse to true", wallet_rpc("P", "created-default", "getwalletinfo")["avoid_reuse"])
    rpc("P", "unloadwallet", "created-default")

    rpc("P", "createwallet", "explicit-opt-out", False, False, "", False)
    require("createwallet preserves explicit avoid_reuse=false",
            not wallet_rpc("P", "explicit-opt-out", "getwalletinfo")["avoid_reuse"])
    rpc("P", "unloadwallet", "explicit-opt-out")
    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    rpc("P", "loadwallet", "explicit-opt-out")
    with debug.open() as stream:
        stream.seek(offset)
        load_lines = stream.read()
    require("loading an existing wallet without avoid_reuse logs one recommendation",
            load_lines.count("setwalletflag avoid_reuse") == 1 and "existing wallet" in load_lines)
    require("loading an existing wallet does not silently enable avoid_reuse",
            not wallet_rpc("P", "explicit-opt-out", "getwalletinfo")["avoid_reuse"])
    rpc("P", "unloadwallet", "explicit-opt-out")

    known_addresses = set()
    owned = []
    reused = rpc("P", "getnewaddress", "", "legacy")
    known_addresses.add(reused)
    reused_script = script_for_address("P", reused)
    tip = None
    for height in range(1, 111):
        address = reused if height <= 2 else rpc("P", "getnewaddress", "", "legacy")
        known_addresses.add(address)
        script = script_for_address("P", address)
        tip, = rpc("P", "generatetoaddress", 1, address)
        coinbase = rpc("P", "getblock", tip, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == script.hex():
                coin = coinbase["txid"], output["n"], round(output["value"] * base.COIN)
                owned.append(coin)
                base.stake_heights[coin[:2]] = (height, tip)
                break
        else:
            raise RuntimeError(f"owned coinbase output missing at height {height}")
    pq.agree(tip)
    require("two mature UTXOs share the test address", rpc("P", "getblockcount") == 110 and len(owned) == 110)

    duplicate = owned[:2]
    for coin in owned[2:]:
        rpc("P", "lockunspent", False, [{"txid": coin[0], "vout": coin[1]}])
    recipient = rpc("U", "getnewaddress", "", "legacy")
    spend_txid = rpc("P", "sendtoaddress", recipient, 1)
    rpc("P", "lockunspent", True)
    spend = rpc("P", "decoderawtransaction", rpc("P", "gettransaction", spend_txid)["hex"])
    spent_outpoints = {(vin["txid"], vin["vout"]) for vin in spend["vin"]}
    require("avoidpartialspends default spends both UTXOs on the address",
            {coin[:2] for coin in duplicate}.issubset(spent_outpoints), repr(spent_outpoints))

    change_addresses = []
    for _ in range(2):
        funded = fund_raw(script_for_address("U", rpc("U", "getnewaddress", "", "legacy")))
        decoded = rpc("P", "decoderawtransaction", funded["hex"])
        require("default wallet funding creates change", funded["changepos"] >= 0)
        change = output_address(decoded, funded["changepos"])
        require("default change is a fresh internal wallet destination",
                change not in known_addresses and wallet_rpc("P", "", "getaddressinfo", change)["ismine"])
        known_addresses.add(change)
        change_addresses.append(change)
    require("successive default change destinations are distinct", change_addresses[0] != change_addresses[1])

    payment_script = script_for_address("U", rpc("U", "getnewaddress", "", "legacy"))
    expect_funding_refusal("fundrawtransaction refuses an explicitly reused change key",
                           payment_script, {"changeAddress": reused}, "allow_reused_change")
    reused_ok = fund_raw(payment_script, {"changeAddress": reused, "allow_reused_change": True})
    reused_decoded = rpc("P", "decoderawtransaction", reused_ok["hex"])
    require("fundrawtransaction allow_reused_change opt-in works",
            output_address(reused_decoded, reused_ok["changepos"]) == reused)

    fresh_explicit = rpc("P", "getnewaddress", "", "legacy")
    known_addresses.add(fresh_explicit)
    fresh_ok = fund_raw(payment_script, {"changeAddress": fresh_explicit})
    require("an explicit unrevealed change destination remains allowed", fresh_ok["changepos"] >= 0)

    psbt_ok, psbt_message = base.rpc_try("P", "walletcreatefundedpsbt", [], [{recipient: 1}], 0,
                                        {"changeAddress": reused})
    require("walletcreatefundedpsbt refuses an explicitly reused change key",
            not psbt_ok and "allow_reused_change" in psbt_message, psbt_message)
    psbt_ok, psbt_message = base.rpc_try("P", "walletcreatefundedpsbt", [], [{recipient: 1}], 0,
                                        {"changeAddress": reused, "allow_reused_change": True})
    require("walletcreatefundedpsbt allow_reused_change opt-in works", psbt_ok, repr(psbt_message))

    public_key = bytes.fromhex(rpc("P", "getaddressinfo", reused)["pubkey"])
    p2pk = bytes([len(public_key)]) + public_key + b"\xac"
    expect_funding_refusal("fundrawtransaction refuses a raw P2PK recipient", p2pk, {}, "allow_pubkey_outputs")
    p2pk_ok, p2pk_message = base.rpc_try("P", "fundrawtransaction", raw_with_script(p2pk),
                                        {"allow_pubkey_outputs": True})
    require("fundrawtransaction allow_pubkey_outputs opt-in works for P2PK", p2pk_ok, repr(p2pk_message))

    other_address = rpc("P", "getnewaddress", "", "legacy")
    other_pubkey = rpc("P", "getaddressinfo", other_address)["pubkey"]
    multisig = rpc("P", "createmultisig", 2, [public_key.hex(), other_pubkey])
    bare_multisig = bytes.fromhex(multisig["redeemScript"])
    expect_funding_refusal("fundrawtransaction refuses a bare-multisig recipient",
                           bare_multisig, {}, "allow_pubkey_outputs")
    multisig_ok, multisig_message = base.rpc_try("P", "fundrawtransaction", raw_with_script(bare_multisig),
                                                {"allow_pubkey_outputs": True})
    require("fundrawtransaction allow_pubkey_outputs opt-in works for bare multisig", multisig_ok, repr(multisig_message))
    wrapped_ok, wrapped_message = base.rpc_try("P", "fundrawtransaction",
                                              raw_with_script(script_for_address("P", multisig["address"])), {})
    require("P2SH-wrapped multisig remains allowed without an opt-in", wrapped_ok, repr(wrapped_message))

    # Staking has its own selector and does not consult avoid_reuse. Its existing
    # P2PK coinstake output is a consensus-required exception to recipient policy.
    require("avoid_reuse remains enabled before staking", rpc("P", "getwalletinfo")["avoid_reuse"])
    tip = wallet.wallet_stake("P", "with avoid_reuse", owned[:10])
    staked = rpc("P", "getblock", tip, 2)
    require("avoid_reuse wallet produced a P2PK coinstake output",
            staked["flags"] == "proof-of-stake" and
            staked["tx"][1]["vout"][1]["scriptPubKey"]["type"] == "pubkey")
    pq.peers("end", ("U", "P"))


def on_timeout(signum, frame):
    raise TimeoutError(f"phase-0 policy run interrupted by signal {signum}")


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
            pq.log(traceback.format_exc())
        finally:
            for name in list(base.procs):
                wallet.stop(name)
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            pq.log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
