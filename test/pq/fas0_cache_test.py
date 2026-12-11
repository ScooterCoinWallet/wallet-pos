#!/usr/bin/env python3
# Run isolated phase-0 exposure-cache regression checks in a fresh workdir.
"""Exercise import invalidation, out-of-order inserts and exposure edge cases."""

import argparse
import os
import re
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

import fas0_exposure_test as exposure
import pq_softfork_test as pq
import pq_wallet_test as wallet
from test_framework.address import byte_to_base58

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
COIN = pq.COIN
FEE = exposure.FEE
WARNING = exposure.WARNING


def script_for(address):
    return exposure.script_for(address)


def raw_tx(inputs, outputs):
    return exposure.raw_tx(inputs, outputs)


def sign_and_send(tx):
    return exposure.sign_and_send(tx)


def funding_tx(coin, outputs):
    return exposure.funding_tx(coin, outputs)


def confirm(tip, txs=()):
    return exposure.confirm(tip, txs)


def named_rpc(wallet_name, method, *params):
    return exposure.named_rpc("P", wallet_name, method, *params)


def expect_error(method, *params, text, wallet_name=None):
    if wallet_name is None:
        ok, message = base.rpc_try("P", method, *params)
    else:
        try:
            named_rpc(wallet_name, method, *params)
            ok, message = True, "unexpected success"
        except base.RPCError as error:
            ok, message = False, error.message
    require(f"{method} refuses the exposed destination", not ok and text in message, str(message))


def exposure_entry(inventory, txid, vout):
    entries = [item for item in exposure.exposure_outputs(inventory).values()
               if item["txid"] == txid and item["vout"] == vout]
    return entries[0] if len(entries) == 1 else None


def create_blank_wallet(name):
    created = rpc("P", "createwallet", name, False, True, "", True)
    require(f"blank synthetic wallet {name} is created", created["name"] == name, repr(created))


def make_initial_chain(reserve_external=False):
    owned = []
    tip = None
    for height in (1, 2):
        address = rpc("P", "getnewaddress", f"cache-fund-{height}", "legacy")
        script = rpc("P", "getaddressinfo", address)["scriptPubKey"]
        tip, = rpc("U", "generatetoaddress", 1, address)
        coinbase = rpc("U", "getblock", tip, 2)["tx"][0]
        out = next(item for item in coinbase["vout"] if item["scriptPubKey"]["hex"] == script)
        coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
        owned.append(coin)
        base.stake_heights[coin[:2]] = (height, tip)

    descriptor = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    for height, block_hash in enumerate(rpc("U", "generatetodescriptor", 108, descriptor), 3):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
        tip = block_hash
    pq.agree(tip)
    base.last_time = rpc("P", "getblockheader", tip)["time"]

    external = None
    if reserve_external:
        # Reserve the earliest mature synthetic staker coin for a blank wallet.
        # Its in-memory key is unknown to both node wallets until explicitly imported.
        external_coin = base.stake_pool.pop(0)
        external_block = base.stake_heights[external_coin[:2]][1]
        external = {
            "coin": external_coin,
            "block": external_block,
            "proof": rpc("P", "gettxoutproof", [external_coin[0]], external_block),
            "pub": base.PUB.hex(),
            "secret": byte_to_base58(base.KEY.get_bytes() + b"\x01", 130),
        }
    expected_stake_coins = 107 if reserve_external else 108
    require("cache fixtures have two mature wallet coins and a synthetic staker",
            len(owned) == 2 and len(base.stake_pool) == expected_stake_coins and
            all(rpc("P", "gettransaction", coin[0])["confirmations"] >= 100 for coin in owned))
    if reserve_external:
        return tip, owned, external
    return tip, owned


def exposure_rebuilds_since(debug, offset):
    with debug.open() as stream:
        stream.seek(offset)
        return [line for line in stream if "Exposure history rebuilt" in line]


def prove_keypool_rebuilds(wallet_name, coin):
    debug = base.RUN / "P" / "regtest" / "debug.log"
    named_rpc(wallet_name, "listexposure")  # Warm the cache before generating keys.

    offset = debug.stat().st_size
    fresh = named_rpc(wallet_name, "getnewaddress", "fresh-keypool-receive", "legacy")
    funding_tx(coin, [(2 * COIN, script_for(fresh))])
    named_rpc(wallet_name, "listexposure")
    rebuilds = exposure_rebuilds_since(debug, offset)
    require("fresh keypool generation and receive do not rebuild exposure history",
            len(rebuilds) == 0, repr(rebuilds))

    imported = rpc("U", "getnewaddress", "cache-explicit-import", "legacy")
    secret = rpc("U", "dumpprivkey", imported)
    offset = debug.stat().st_size
    named_rpc(wallet_name, "importprivkey", secret, "explicit-import", False)
    named_rpc(wallet_name, "listexposure")
    rebuilds = exposure_rebuilds_since(debug, offset)
    require("explicit key import still causes exactly one lazy exposure rebuild",
            len(rebuilds) == 1, repr(rebuilds))


def make_fixtures(tip, owned, key_a, key_b):
    parent_txid, parent = funding_tx(owned[0], [
        (2 * COIN, script_for(key_b)),  # 0: spent by the child
        (2 * COIN, script_for(key_b)),  # 1: sibling whose exposure is checked
        (COIN, script_for(key_a)),      # 2: lets an A-only wallet import the parent
    ])
    child_txid, child = sign_and_send(raw_tx(
        [(parent_txid, 0)], [(2 * COIN - FEE, script_for(key_a))]))
    tip = confirm(tip, (parent, child))
    proof = rpc("P", "gettxoutproof", [parent_txid, child_txid], tip)

    external = rpc("U", "getnewaddress", "external-multisig-participant", "legacy")
    external_pub = rpc("U", "getaddressinfo", external)["pubkey"]
    key_b_pub = rpc("P", "getaddressinfo", key_b)["pubkey"]
    bare = rpc("P", "createmultisig", 1, [key_b_pub, external_pub])["redeemScript"]
    multisig_txid, multisig = funding_tx(owned[1], [
        (2 * COIN, exposure.CScript(bytes.fromhex(bare))),
        (2 * COIN, script_for(key_b)),
    ])
    tip = confirm(tip, (multisig,))
    multisig_proof = rpc("P", "gettxoutproof", [multisig_txid], tip)
    require("synthetic parent/child and partial-multisig fixtures are confirmed",
            rpc("P", "gettransaction", child_txid)["confirmations"] >= 1 and
            rpc("P", "gettransaction", multisig_txid)["confirmations"] >= 1)
    return tip, parent, child, proof, bare, multisig, multisig_proof


def prove_import_invalidation(key_b, secret_a, secret_b, parent, child, proof):
    name = "cache-import"
    create_blank_wallet(name)
    named_rpc(name, "importprivkey", secret_a, "only-a", False)
    parent_hex = exposure.ToHex(parent)
    child_hex = exposure.ToHex(child)
    named_rpc(name, "importprunedfunds", parent_hex, proof)
    named_rpc(name, "importprunedfunds", child_hex, proof)
    named_rpc(name, "listexposure")  # Build the cache while B is unknown.

    named_rpc(name, "importprivkey", secret_b, "imported-b", False)
    inventory = named_rpc(name, "listexposure")
    sibling = exposure_entry(inventory, parent.hash, 1)
    require("importing a spent key invalidates cached history and reveals its sibling output",
            sibling is not None and "revealed_key" in sibling["classes"] and
            "hidden" not in sibling["classes"] and sibling.get("revealed_by") == child.hash,
            repr(sibling))
    expect_error("sweepkeyoutputs", key_b, key_b, {"broadcast": False},
                 text="already revealed or used", wallet_name=name)


def prove_out_of_order_insert(key_b, secret_a, secret_b, parent, child, proof):
    name = "cache-order"
    create_blank_wallet(name)
    named_rpc(name, "importprivkey", secret_a, "ordered-a", False)
    named_rpc(name, "importprivkey", secret_b, "ordered-b", False)

    # The child is wallet-relevant through A and is cached while its parent is
    # absent. Importing the parent must revisit the already-processed child.
    named_rpc(name, "importprunedfunds", exposure.ToHex(child), proof)
    named_rpc(name, "listexposure")
    named_rpc(name, "importprunedfunds", exposure.ToHex(parent), proof)
    inventory = named_rpc(name, "listexposure")
    sibling = exposure_entry(inventory, parent.hash, 1)
    require("adding a parent reprocesses its cached child and records the spend reveal",
            sibling is not None and "revealed_key" in sibling["classes"] and
            "hidden" not in sibling["classes"] and sibling.get("revealed_by") == child.hash,
            repr(sibling))
    expect_error("sweepkeyoutputs", key_b, key_b, {"broadcast": False},
                 text="already revealed or used", wallet_name=name)


def prove_partial_multisig_and_warning(secret_b, bare, multisig, proof):
    name = "cache-watch"
    create_blank_wallet(name)
    named_rpc(name, "importprivkey", secret_b, "partial-participant", False)
    named_rpc(name, "importaddress", bare, "watch-bare", False)
    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    txid = multisig.hash
    named_rpc(name, "importprunedfunds", exposure.ToHex(multisig), proof)
    inventory = named_rpc(name, "listexposure")
    sibling = exposure_entry(inventory, txid, 1)
    bare_entry = exposure_entry(inventory, txid, 0)
    require("partial and watch-only bare multisig publishes owned participant keys",
            sibling is not None and "revealed_key" in sibling["classes"] and
            "hidden" not in sibling["classes"] and sibling.get("revealed_by") == txid and
            bare_entry is not None and "revealed_key" in bare_entry["classes"], repr((bare_entry, sibling)))
    with debug.open() as stream:
        stream.seek(offset)
        lines = [line for line in stream if "Exposure warning:" in line]
    require("watch-only bare multisig is not suppressed by the receive-warning prefilter",
            sum(f"{txid}:0" in line and WARNING in line for line in lines) == 1, repr(lines))


def prove_wholly_owned_multisig_warning(external):
    name = "cache-owned-multisig"
    create_blank_wallet(name)
    other = rpc("U", "getnewaddress", "owned-multisig-other-key", "legacy")
    other_info = rpc("U", "getaddressinfo", other)
    other_secret = rpc("U", "dumpprivkey", other)
    coin = external["coin"]
    parent_hex = rpc("P", "getrawtransaction", coin[0], False, external["block"])
    named_rpc(name, "importprivkey", external["secret"], "owned-input", False)
    named_rpc(name, "importprivkey", other_secret, "owned-multisig-key", False)
    named_rpc(name, "importprunedfunds", parent_hex, external["proof"])

    # Spend the blank wallet's mature input to a single bare-multisig output.
    # Both keys are private keys in that wallet, the script is not imported as
    # watch-only, and there is no standard owned sibling output.
    bare = rpc("P", "createmultisig", 1, [external["pub"], other_info["pubkey"]])["redeemScript"]
    tx = raw_tx([(coin[0], coin[1])], [(coin[2] - FEE, exposure.CScript(bytes.fromhex(bare)))])
    signed = named_rpc(name, "signrawtransactionwithwallet", exposure.ToHex(tx))
    require("wholly-owned bare-multisig fixture is completely signed", signed["complete"], repr(signed))
    decoded = exposure.FromHex(exposure.CTransaction(), signed["hex"])
    decoded.rehash()
    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    txid = rpc("P", "sendrawtransaction", signed["hex"])
    confirm(rpc("P", "getbestblockhash"), (decoded,))
    inventory = named_rpc(name, "listexposure")
    bare_entry = exposure_entry(inventory, txid, 0)
    require("transaction has only a wholly-owned unwatched bare-multisig output",
            len(decoded.vout) == 1 and txid == decoded.hash and bare_entry is not None and
            "bare_multisig" in bare_entry["classes"] and "revealed_key" in bare_entry["classes"],
            repr(bare_entry))
    with debug.open() as stream:
        stream.seek(offset)
        lines = [line for line in stream if "Exposure warning:" in line]
    require("wholly-owned bare multisig alone triggers the receive warning",
            sum(f"{txid}:0" in line and WARNING in line for line in lines) == 1, repr(lines))


def prove_unfunded_message_destination(wallet_name, key_b):
    identity = named_rpc(wallet_name, "getnewaddress", "unfunded-signed-identity", "legacy")
    signature = named_rpc(wallet_name, "signmessage", identity, "unfunded identity signature")
    require("fresh unfunded identity key signs and verifies without a wallet output",
            rpc("P", "verifymessage", identity, signature, "unfunded identity signature"))
    expect_error("sweepkeyoutputs", key_b, identity, {"broadcast": False},
                 text="already revealed or used", wallet_name=wallet_name)


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("exposure-cache namespace has only loopback",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29601)
    wallet.start("P", "P", 29602)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))

    default_wallet_name = rpc("P", "getwalletinfo")["walletname"]
    tip, owned, external = make_initial_chain(reserve_external=True)
    key_a = rpc("P", "getnewaddress", "cache-key-a", "legacy")
    key_b = rpc("P", "getnewaddress", "cache-key-b", "legacy")
    secret_a = rpc("P", "dumpprivkey", key_a)
    secret_b = rpc("P", "dumpprivkey", key_b)
    tip, parent, child, proof, bare, multisig, multisig_proof = make_fixtures(tip, owned, key_a, key_b)
    change_index = len(multisig.vout) - 1
    change_coin = multisig.hash, change_index, multisig.vout[change_index].nValue
    prove_keypool_rebuilds(default_wallet_name, change_coin)

    prove_import_invalidation(key_b, secret_a, secret_b, parent, child, proof)
    prove_out_of_order_insert(key_b, secret_a, secret_b, parent, child, proof)
    prove_wholly_owned_multisig_warning(external)
    prove_partial_multisig_and_warning(secret_b, bare, multisig, multisig_proof)
    prove_unfunded_message_destination(default_wallet_name, key_b)

    pq.peers("end", ("U", "P"))
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("exposure-cache namespace still has only loopback at end",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


def on_timeout(signum, frame):
    raise TimeoutError(f"exposure-cache run interrupted by signal {signum}")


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
            base.check("no scootercoind from this exposure-cache run remains", not left, f"pgrep={left}")
            global_left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip()
            log(f"pgrep: 0 daemons from this run; namespace total={global_left or '0'}")
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
