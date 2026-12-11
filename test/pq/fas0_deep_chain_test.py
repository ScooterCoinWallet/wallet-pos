#!/usr/bin/env python3
# Run the bounded child-first exposure-cache regression in an isolated regtest namespace.
"""Require linear, parent-before-child processing for a deep multi-output chain."""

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

import fas0_cache_test as cache
import fas0_exposure_test as exposure
import pq_softfork_test as pq
import pq_wallet_test as wallet
from test_framework.messages import CTransaction, FromHex, ToHex
from test_framework.script import CScript, OP_CHECKSIG

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
COIN = pq.COIN
FEE = exposure.FEE
CHAIN_LENGTH = 30
IMPORT_DEADLINE_SECONDS = 20


def named_rpc(wallet_name, method, *params):
    return exposure.named_rpc("P", wallet_name, method, *params)


def bounded_stop(node):
    """Best-effort RPC shutdown with a bounded fallback after a red timeout."""
    process = base.procs[node]
    stopped = False
    if process.poll() is None:
        cfg = pq.NODES[node]
        try:
            conn = http.client.HTTPConnection("127.0.0.1", cfg["rpc"], timeout=3)
            auth = base64.b64encode(f"poc:{cfg['password']}".encode()).decode()
            body = json.dumps({"jsonrpc": "1.0", "id": "stop", "method": "stop", "params": []})
            conn.request("POST", "/", body, {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
            response = json.loads(conn.getresponse().read().decode())
            conn.close()
            stopped = not response.get("error")
            log(f"STOP {node} bounded RPC exit={int(stopped)}")
        except (OSError, ValueError, base.RPCError) as error:
            log(f"STOP {node} bounded RPC failed: {error}")
    try:
        code = process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            code = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait(timeout=5)
    del base.procs[node]
    base.check(f"{node} stopped after bounded red run", stopped and code == 0, f"process exit={code}")


def sign_only(tx, previous):
    prevtxs = [{"txid": previous.hash, "vout": vout,
                "scriptPubKey": previous.vout[vout].scriptPubKey.hex()} for vout in (0, 1)]
    signed = rpc("P", "signrawtransactionwithwallet", ToHex(tx), prevtxs)
    require("deep-chain raw fixture is completely signed", signed["complete"], repr(signed))
    decoded = FromHex(CTransaction(), signed["hex"])
    decoded.rehash()
    return decoded


def make_deep_chain(tip, owned):
    address = rpc("P", "getnewaddress", "deep-chain-key", "legacy")
    secret = rpc("P", "dumpprivkey", address)
    public_key = bytes.fromhex(rpc("P", "getaddressinfo", address)["pubkey"])
    script = CScript([public_key, OP_CHECKSIG])

    # Every link spends two outputs of its parent. The third output remains as
    # an unspent sibling whose reveal metadata is checked after reverse import.
    sibling_value = 1000
    _, root = exposure.funding_tx(owned[0], [
        (10 * COIN, script), (10 * COIN, script), (sibling_value, script),
    ])
    chain = [root]
    previous = root
    for _ in range(CHAIN_LENGTH):
        input_total = previous.vout[0].nValue + previous.vout[1].nValue
        output_total = input_total - FEE
        amount = (output_total - sibling_value) // 2
        outputs = [(amount, script), (amount, script), (sibling_value, script)]
        current = sign_only(exposure.raw_tx(
            [(previous.hash, 0), (previous.hash, 1)], outputs), previous)
        chain.append(current)
        previous = current

    require("deep-chain fixture has 30 two-input child links",
            len(chain) == CHAIN_LENGTH + 1 and
            all(len(tx.vin) == 2 for tx in chain[1:]) and
            all(tx.vin[0].prevout.hash == int(chain[index].hash, 16) and
                tx.vin[1].prevout.hash == int(chain[index].hash, 16)
                for index, tx in enumerate(chain[1:])))
    tip = exposure.confirm(tip, chain)
    proof = rpc("P", "gettxoutproof", [tx.hash for tx in chain], tip)
    require("deep-chain fixture is confirmed with one proof",
            all(rpc("P", "gettransaction", tx.hash)["confirmations"] >= 1 for tx in chain))
    return secret, proof, chain


def prove_bounded_child_first_import(secret, proof, chain):
    name = "deep-chain"
    cache.create_blank_wallet(name)
    named_rpc(name, "importprivkey", secret, "deep-chain-only", False)
    named_rpc(name, "listexposure")

    started = time.monotonic()
    signal.alarm(IMPORT_DEADLINE_SECONDS)
    try:
        for tx in reversed(chain):
            named_rpc(name, "importprunedfunds", ToHex(tx), proof)
    finally:
        signal.alarm(0)
    elapsed = time.monotonic() - started
    require("31 child-first imports complete within the linear-work deadline",
            elapsed < IMPORT_DEADLINE_SECONDS, f"elapsed={elapsed:.3f}s deadline={IMPORT_DEADLINE_SECONDS}s")

    incremental = named_rpc(name, "listexposure")
    rpc("P", "unloadwallet", name)
    rpc("P", "loadwallet", name)
    rebuilt = named_rpc(name, "listexposure")
    require("incremental child-first history exactly equals a full rebuild",
            incremental == rebuilt, "listexposure differs before and after wallet reload")

    outputs = exposure.exposure_outputs(rebuilt)
    expected = {(chain[index].hash, 2) for index in range(CHAIN_LENGTH)}
    expected.update((chain[-1].hash, vout) for vout in range(3))
    chain_outputs = {outpoint: item for outpoint, item in outputs.items()
                     if outpoint[0] in {tx.hash for tx in chain}}
    require("all 33 unspent deep-chain outputs are present after reverse import",
            set(chain_outputs) == expected, repr(sorted(set(chain_outputs) ^ expected)))
    require("first child spend is remembered for the reused P2PK script",
            all(item.get("revealed_by") == chain[1].hash for item in chain_outputs.values()),
            repr({"expected": chain[1].hash,
                  "actual": {outpoint: item.get("revealed_by") for outpoint, item in chain_outputs.items()}}))
    require("deep-chain outputs retain both P2PK and revealed-key classes",
            all("p2pk" in item["classes"] and "revealed_key" in item["classes"]
                for item in chain_outputs.values()),
            repr({outpoint: item["classes"] for outpoint, item in chain_outputs.items()}))


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("deep-chain namespace has only loopback",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29701)
    wallet.start("P", "P", 29702)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))

    tip, owned = cache.make_initial_chain()
    secret, proof, chain = make_deep_chain(tip, owned)
    prove_bounded_child_first_import(secret, proof, chain)

    pq.peers("end", ("U", "P"))
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("deep-chain namespace still has only loopback at end",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


def on_timeout(signum, frame):
    raise TimeoutError(f"deep-chain import exceeded {IMPORT_DEADLINE_SECONDS}s (signal {signum})")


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
    signal.signal(signal.SIGALRM, on_timeout)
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
                if status == 0:
                    wallet.stop(name)
                else:
                    bounded_stop(name)
            own_pattern = str(base.RUN) + "/.*scootercoind"
            left = subprocess.run(["pgrep", "-f", own_pattern], capture_output=True, text=True).stdout.split()
            base.check("no scootercoind from this deep-chain run remains", not left, f"pgrep={left}")
            global_left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip()
            log(f"pgrep: 0 daemons from this run; namespace total={global_left or '0'}")
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
