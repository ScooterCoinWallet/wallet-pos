#!/usr/bin/env python3
# Run the integrated phase-0 checks with explicit P/U binaries in an isolated fresh workdir.
"""Exercise cross-package phase-0 behavior and its review regressions on isolated regtest."""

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
from test_framework.messages import CTransaction, FromHex
from test_framework.script import CScript, OP_CHECKSIG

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
    new_tip = exposure.confirm(tip, txs)
    # Recycle the synthetic staker's new outputs into the fixture pool. Their
    # recorded birth heights preserve the normal maturity check, and the longer
    # integration run does not exhaust its initial one hundred PoW outputs.
    height = rpc("P", "getblockcount")
    block = rpc("P", "getblock", new_tip, 2)
    for out in block["tx"][1]["vout"][1:]:
        if out["scriptPubKey"]["hex"] != base.P2PK.hex():
            continue
        coin = block["tx"][1]["txid"], out["n"], round(out["value"] * COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, new_tip)
    return new_tip


def change_coin(txid, tx):
    out = tx.vout[-1]
    return txid, len(tx.vout) - 1, out.nValue


def expect_error(method, *params, text):
    ok, message = base.rpc_try("P", method, *params)
    require(f"{method} refused with its phase-0 explanation", not ok and text in message, str(message))


def output_entries(inventory, txid):
    return [item for item in exposure.exposure_outputs(inventory).values() if item["txid"] == txid]


def make_initial_chain():
    """Create five owned coins per wallet and a separate synthetic staking pool."""
    owned = []
    tip = None
    for height in range(1, 11):
        node = "P" if height <= 5 else "U"
        address = rpc(node, "getnewaddress", f"initial-{height}", "legacy")
        script = rpc(node, "getaddressinfo", address)["scriptPubKey"]
        tip, = rpc("U", "generatetoaddress", 1, address)
        coinbase = rpc("U", "getblock", tip, 2)["tx"][0]
        out = next(item for item in coinbase["vout"] if item["scriptPubKey"]["hex"] == script)
        if node == "P":
            coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
            owned.append(coin)
            base.stake_heights[coin[:2]] = (height, tip)

    descriptor = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    for height, block_hash in enumerate(rpc("U", "generatetodescriptor", 100, descriptor), 11):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = coinbase["vout"][0]
        coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
        tip = block_hash
    pq.agree(tip)
    base.last_time = rpc("P", "getblockheader", tip)["time"]
    require("initial chain has five mature coins for each wallet and a synthetic staker",
            len(owned) == 5 and len(base.stake_pool) == 100 and
            all(rpc("P", "gettransaction", coin[0])["confirmations"] >= 100 for coin in owned))
    return tip, owned


def prove_multi_stake(tip, owned):
    """After every other legacy coin leaves, only the reused coinstake key has weight."""
    require("new default wallet enables both phase-0 coin-selection defaults",
            rpc("P", "getwalletinfo")["avoid_reuse"] and rpc("P", "getwalletinfo")["avoidpartialspends"])
    first_height = rpc("P", "getblockcount") + 1
    first_tip = wallet.wallet_stake("P", "first integrated phase-0 stake", [owned[0]])
    first_block = rpc("P", "getblock", first_tip, 2)
    first_coinstake = first_block["tx"][1]
    first_coins = []
    for out in first_coinstake["vout"][1:]:
        coin = first_coinstake["txid"], out["n"], round(out["value"] * COIN)
        first_coins.append(coin)
        base.stake_heights[coin[:2]] = (first_height, first_tip)
    require("first coinstake uses the existing P2PK stake output",
            first_block["flags"] == "proof-of-stake" and bool(first_coins) and
            all(out["scriptPubKey"]["type"] == "pubkey" for out in first_coinstake["vout"][1:]))

    # Remove every other mature P2PKH coin without creating wallet change. After
    # this transaction only the first coinstake can contribute wallet stake weight.
    recipient = rpc("U", "getnewaddress", "retire-other-stake-coins", "legacy")
    remaining_amount = rpc("P", "getbalance", "*", 1, False, False)
    retire_txid = rpc("P", "sendtoaddress", recipient, remaining_amount, "", "", True)
    retire_tx = wallet.tx_from_pool("P", retire_txid)
    tip = confirm(first_tip, (retire_tx,))
    for _ in range(99):
        tip = confirm(tip)

    remaining_utxos = rpc("P", "listunspent", 1)
    require("mature coinstake is the wallet's only remaining classical UTXO",
            len(remaining_utxos) == len(first_coins) and all(item["reused"] for item in remaining_utxos) and
            all(rpc("P", "gettxout", *coin[:2], False)["confirmations"] >= 100 for coin in first_coins),
            f"first_coins={first_coins!r} remaining={remaining_utxos!r}")
    weight = rpc("P", "getstakinginfo")["weight"]
    require("avoid_reuse does not remove the matured coinstake from stake weight", weight > 0, f"weight={weight}")

    second_tip = wallet.wallet_stake("P", "second stake on the same exposed key", first_coins)
    second_block = rpc("P", "getblock", second_tip, 2)
    second_coinstake = second_block["tx"][1]
    first_scripts = {out["scriptPubKey"]["hex"] for out in first_coinstake["vout"][1:]}
    second_inputs = {(vin["txid"], vin["vout"]) for vin in second_coinstake["vin"]}
    require("second PoS block re-stakes the first coinstake output on the same key",
            second_block["flags"] == "proof-of-stake" and
            any((first_coinstake["txid"], coin[1]) in second_inputs for coin in first_coins) and
            all(out["scriptPubKey"]["hex"] in first_scripts for out in second_coinstake["vout"][1:]))
    return second_tip


def fund_integration_wallet(tip):
    address = rpc("P", "getnewaddress", "integration-fixture-fund", "legacy")
    txid = rpc("U", "sendtoaddress", address, 60)
    require("U fixture funding relays to P", base.relay_wait(txid, "P"))
    tx = wallet.tx_from_pool("P", txid)
    tip = confirm(tip, (tx,))
    decoded = rpc("P", "decoderawtransaction", rpc("P", "gettransaction", txid)["hex"])
    script = rpc("P", "getaddressinfo", address)["scriptPubKey"]
    out = next(item for item in decoded["vout"] if item["scriptPubKey"]["hex"] == script)
    require("U funds the integrated P fixtures after the isolated staking proof",
            out["value"] == 60 and rpc("P", "gettransaction", txid)["confirmations"] == 1)
    return tip, (txid, out["n"], round(out["value"] * COIN))


def prove_cross_package_rules(tip, fund_coin):
    cross = rpc("P", "getnewaddress", "cross-form-signing", "legacy")
    cross_pub = rpc("P", "getaddressinfo", cross)["pubkey"]
    bech32 = rpc("P", "deriveaddresses", rpc("P", "getdescriptorinfo", f"wpkh({cross_pub})")["descriptor"])[0]
    nested = rpc("P", "deriveaddresses", rpc("P", "getdescriptorinfo", f"sh(wpkh({cross_pub}))")["descriptor"])[0]
    sweep = rpc("P", "getnewaddress", "integrated-sweep", "legacy")

    direct = rpc("P", "getnewaddress", "direct-publication", "legacy")
    direct_pub = bytes.fromhex(rpc("P", "getaddressinfo", direct)["pubkey"])
    direct_p2pk = CScript([direct_pub, OP_CHECKSIG])
    bare = rpc("P", "getnewaddress", "bare-publication", "legacy")
    bare_pub = rpc("P", "getaddressinfo", bare)["pubkey"]
    bare_script = CScript(bytes.fromhex(rpc("P", "createmultisig", 1, [bare_pub])["redeemScript"]))

    outputs = [
        (2 * COIN, script_for(bech32)),       # 0: cross-form signing only
        (2 * COIN, script_for(nested)),       # 1: cross-form signing only
        (2 * COIN, script_for(sweep)),        # 2: spent to mark the key used
        (2 * COIN, script_for(sweep)),        # 3: swept while marked used
        (2 * COIN, direct_p2pk),              # 4
        (2 * COIN, script_for(direct)),       # 5
        (2 * COIN, script_for(bare)),         # 6
        (2 * COIN, bare_script),              # 7
    ]
    fixture_txid, fixture = funding_tx(fund_coin, outputs)
    next_coin = change_coin(fixture_txid, fixture)
    tip = confirm(tip, (fixture,))

    expect_error("signmessage", cross, "cross-form funded key", text="currently protects funds")
    signature = rpc("P", "signmessage", cross, "cross-form opt-in", True)
    require("cross-form opt-in still signs and verifies",
            rpc("P", "verifymessage", cross, signature, "cross-form opt-in"))

    inventory = rpc("P", "listexposure")
    cross_entries = [item for item in output_entries(inventory, fixture_txid) if item["vout"] in (0, 1)]
    require("message_signed is reported with count, amount and outputs for every script form",
            len(cross_entries) == 2 and
            all({"message_signed", "revealed_key"}.issubset(item["classes"]) and "hidden" not in item["classes"]
                for item in cross_entries) and
            inventory["classes"]["message_signed"]["count"] == 2 and
            inventory["classes"]["message_signed"]["amount"] == 4,
            repr(cross_entries))
    expect_error("sweepkeyoutputs", sweep, cross, {"broadcast": False}, text="already revealed or used")

    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    receipt_txid, receipt = funding_tx(next_coin, [(3 * COIN, script_for(cross))])
    next_coin = change_coin(receipt_txid, receipt)
    tip = confirm(tip, (receipt,))
    with debug.open() as stream:
        stream.seek(offset)
        lines = [line for line in stream if "Exposure warning:" in line]
    require("message-signed key triggers exactly one receive warning",
            sum(f"{receipt_txid}:0" in line and WARNING in line for line in lines) == 1, repr(lines))
    details = rpc("P", "gettransaction", receipt_txid)["details"]
    require("message-signed receive warning reaches gettransaction",
            any(item.get("vout") == 0 and item.get("exposure_warning") == WARNING for item in details))
    listed = rpc("P", "listunspent", 1, 9999999, [cross])
    require("message-signed receive warning reaches listunspent",
            len(listed) == 1 and listed[0].get("exposure_warning") == WARNING)

    inventory = rpc("P", "listexposure")
    entries = {(item["txid"], item["vout"]): item for item in output_entries(inventory, fixture_txid)}
    require("unspent P2PK reveals its sibling P2PKH output",
            "p2pk" in entries[(fixture_txid, 4)]["classes"] and
            "revealed_key" in entries[(fixture_txid, 5)]["classes"] and
            "hidden" not in entries[(fixture_txid, 5)]["classes"])
    require("unspent bare multisig reveals its sibling P2PKH output",
            "bare_multisig" in entries[(fixture_txid, 7)]["classes"] and
            "revealed_key" in entries[(fixture_txid, 6)]["classes"] and
            "hidden" not in entries[(fixture_txid, 6)]["classes"])

    spend_destination = rpc("U", "getnewaddress", "mark-sweep-key-used", "legacy")
    reveal_txid, reveal = sign_and_send(raw_tx(
        [(fixture_txid, 2)], [(2 * COIN - FEE, script_for(spend_destination))]))
    tip = confirm(tip, (reveal,))
    remaining = rpc("P", "listunspent", 1, 9999999, [sweep])
    require("sweep still includes a used output with avoid_reuse and avoidpartialspends enabled",
            len(remaining) == 1 and remaining[0]["txid"] == fixture_txid and remaining[0]["vout"] == 3 and
            remaining[0]["reused"] and rpc("P", "getwalletinfo")["avoid_reuse"] and
            rpc("P", "getwalletinfo")["avoidpartialspends"], repr(remaining))

    destination = rpc("P", "getnewaddress", "integrated-sweep-destination", "legacy")
    before = rpc("P", "getwalletinfo")
    expected = {(fixture_txid, 3)}
    dryrun = None
    for _ in range(3):
        dryrun = rpc("P", "sweepkeyoutputs", sweep, destination, {"broadcast": False})
        actual = {(item["txid"], item["vout"]) for item in dryrun["inputs"]}
        require("signed dry run selects the used output without creating a public-key output",
                actual == expected and len(dryrun["hex"]) > 0 and
                all(out["scriptPubKey"]["type"] not in ("pubkey", "multisig")
                    for out in rpc("P", "decoderawtransaction", dryrun["hex"])["vout"]))
    require("repeated dry runs leave keypool and complete wallet metadata unchanged",
            rpc("P", "getwalletinfo") == before,
            f"before={before!r} after={rpc('P', 'getwalletinfo')!r}")
    expect_error("sweepkeyoutputs", sweep, direct_p2pk.hex(), {"broadcast": False}, text="Invalid source or destination")
    expect_error("sweepkeyoutputs", sweep, bare_script.hex(), {"broadcast": False}, text="Invalid source or destination")

    swept = rpc("P", "sweepkeyoutputs", sweep, destination)
    require("real sweep still broadcasts after side-effect-free dry runs",
            swept["broadcast"] and {(item["txid"], item["vout"]) for item in swept["inputs"]} == expected)
    swept_tx = FromHex(CTransaction(), rpc("P", "getrawtransaction", swept["txid"]))
    swept_tx.rehash()
    tip = confirm(tip, (swept_tx,))
    require("confirmed real sweep leaves no source UTXO",
            not rpc("P", "listunspent", 0, 9999999, [sweep]))
    return tip, (swept["txid"], 0, swept_tx.vout[0].nValue)


def prove_incremental_history(tip, initial_coin):
    # More than two hundred new wallet transactions make repeated full-history
    # reconstruction both observable in the log and measurable in RPC timings.
    require("performance fixture starts with a confirmed spendable output",
            rpc("P", "gettxout", *initial_coin[:2], False) is not None)
    # Avoid measuring intentional invalidation when a tiny harness keypool is
    # topped up. New keys still invalidate history; this refill happens before
    # the zero-rebuild insertion window and leaves enough keys for the fixture.
    rpc("P", "keypoolrefill", 300)
    rpc("P", "listexposure")  # warm the cache before measuring insertions
    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    started = time.monotonic()
    current = initial_coin
    batch = []
    for _ in range(220):
        address = rpc("P", "getnewaddress", "history-scale", "legacy")
        amount = current[2] - FEE
        txid, tx = sign_and_send(raw_tx([current[:2]], [(amount, script_for(address))]))
        current = txid, 0, amount
        batch.append(tx)
        if len(batch) == 20:
            tip = confirm(tip, batch)
            batch = []
    if batch:
        tip = confirm(tip, batch)
    generation_seconds = time.monotonic() - started
    with debug.open() as stream:
        stream.seek(offset)
        insertion_lines = stream.read()
    insertion_rebuilds = insertion_lines.count("Exposure history rebuilt")
    require("large-wallet fixture contains more than two hundred wallet transactions",
            rpc("P", "getwalletinfo")["txcount"] >= 220)
    log(f"TIMING incremental_insertions=220 seconds={generation_seconds:.6f} rebuilds={insertion_rebuilds}")

    offset = debug.stat().st_size
    started = time.monotonic()
    listed = rpc("P", "listtransactions", "*", 500, 0)
    list_seconds = time.monotonic() - started
    require("listtransactions 500 returns the large-wallet history", len(listed) >= 200, f"entries={len(listed)}")
    rpc("P", "listtransactions", "*", 500, 0)
    rpc("P", "listsinceblock")
    rpc("P", "listunspent", 0)
    rpc("P", "listexposure")
    rpc("P", "gettransaction", current[0])
    with debug.open() as stream:
        stream.seek(offset)
        rpc_lines = stream.read()
    rpc_rebuilds = rpc_lines.count("Exposure history rebuilt")
    log(f"TIMING listtransactions_500 seconds={list_seconds:.6f} rebuilds={rpc_rebuilds}")

    offset = debug.stat().st_size
    started = time.monotonic()
    rescan = rpc("P", "rescanblockchain")
    rescan_seconds = time.monotonic() - started
    with debug.open() as stream:
        stream.seek(offset)
        rescan_lines = stream.read()
    rescan_rebuilds = rescan_lines.count("Exposure history rebuilt")
    require("rescan completes at the current tip",
            rescan["stop_height"] == rpc("P", "getblockcount"), repr(rescan))
    log(f"TIMING rescan seconds={rescan_seconds:.6f} rebuilds={rescan_rebuilds}")
    require("incremental inserts, transaction RPCs and rescan share exposure history without full rebuilds",
            insertion_rebuilds == 0 and rpc_rebuilds == 0 and rescan_rebuilds == 0,
            f"insertions={insertion_rebuilds} rpc={rpc_rebuilds} rescan={rescan_rebuilds}")

    # A signed-message marker deliberately invalidates the cache. Requiring one
    # subsequent rebuild makes this check fail even if the cache and its log line
    # are removed altogether, not only when every insertion forces a rebuild.
    identity = rpc("P", "getnewaddress", "history-invalidation", "legacy")
    offset = debug.stat().st_size
    rpc("P", "signmessage", identity, "invalidate exposure history once")
    rpc("P", "listexposure")
    rpc("P", "listexposure")
    with debug.open() as stream:
        stream.seek(offset)
        invalidation_lines = stream.read()
    invalidation_rebuilds = invalidation_lines.count("Exposure history rebuilt")
    require("one signed-message invalidation causes exactly one lazy exposure-history rebuild",
            invalidation_rebuilds == 1, f"rebuilds={invalidation_rebuilds}")
    return tip


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("integrated phase-0 namespace has only loopback",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29501)
    wallet.start("P", "P", 29502)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))

    tip, owned = make_initial_chain()
    tip = prove_multi_stake(tip, owned)
    tip, fund_coin = fund_integration_wallet(tip)
    tip, sweep_coin = prove_cross_package_rules(tip, fund_coin)
    tip = prove_incremental_history(tip, sweep_coin)

    pq.peers("end", ("U", "P"))
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("integrated phase-0 namespace still has only loopback at end",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


def on_timeout(signum, frame):
    raise TimeoutError(f"integrated phase-0 run interrupted by signal {signum}")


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
            base.check("no scootercoind from this integrated run remains", not left, f"pgrep={left}")
            global_left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip()
            log(f"pgrep: 0 daemons from this run; namespace total={global_left or '0'}")
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
