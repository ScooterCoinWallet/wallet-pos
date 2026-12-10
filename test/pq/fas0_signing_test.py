#!/usr/bin/env python3
# Run directly with PQ_U_DAEMON/PQ_P_DAEMON and their CLI variables in an isolated namespace.
"""Exercise phase-0 message-signing exposure controls and staking-only limits."""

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
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, ToHex

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
PASSPHRASE = "synthetic phase zero test passphrase"


def expect_error(node, method, *params, code, text):
    try:
        result = rpc(node, method, *params, quiet=True)
    except base.RPCError as error:
        require(f"{node} {method} refused with code={code} and expected explanation",
                error.code == code and text in error.message,
                f"code={error.code} message={error.message!r}")
        return error.message
    require(f"{node} {method} refused as expected", False, f"unexpected success result={result!r}")


def rpc_named(node, method, params):
    cfg = pq.NODES[node]
    conn = http.client.HTTPConnection("127.0.0.1", cfg["rpc"], timeout=60)
    auth = base64.b64encode(f"poc:{cfg['password']}".encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": params})
    conn.request("POST", "/", body, {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    response = json.loads(conn.getresponse().read().decode())
    conn.close()
    if response.get("error"):
        raise base.RPCError(response["error"])
    return response["result"]


def interfaces(when):
    output = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    names = [line.split(": ")[1] for line in output.splitlines()]
    require(f"network namespace has only loopback {when}", names == ["lo"], repr(names))


def mine_funded(address, count, candidates):
    hashes = rpc("U", "generatetoaddress", count, address)
    script = rpc("P", "getaddressinfo", address)["scriptPubKey"]
    first_height = rpc("U", "getblockcount") - count + 1
    for height, block_hash in enumerate(hashes, first_height):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == script:
                coin = coinbase["txid"], output["n"], round(output["value"] * pq.COIN)
                candidates.append(coin)
                base.stake_heights[coin[:2]] = (height, block_hash)
    pq.agree(hashes[-1])
    base.last_time = rpc("U", "getblockheader", hashes[-1])["time"]
    return hashes[-1]


def output_index(node, txid, script):
    raw = rpc(node, "gettransaction", txid)["hex"]
    decoded = rpc(node, "decoderawtransaction", raw)
    return next(out["n"] for out in decoded["vout"] if out["scriptPubKey"]["hex"] == script)


def fund_from_one_coin(coin, address):
    """Keep other same-address coinbases mature despite avoidpartialspends."""
    change = rpc("P", "getrawchangeaddress", "legacy")
    change_script = bytes.fromhex(rpc("P", "getaddressinfo", change)["scriptPubKey"])
    identity_script = bytes.fromhex(rpc("P", "getaddressinfo", address)["scriptPubKey"])
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(coin[0], 16), coin[1]), b"", 0xFFFFFFFF)]
    tx.vout = [CTxOut(pq.COIN, identity_script),
               CTxOut(coin[2] - pq.COIN - pq.COIN // 1000, change_script)]
    signed = rpc("P", "signrawtransactionwithwallet", ToHex(tx))
    require("single-coin identity funding is completely signed", signed["complete"], repr(signed))
    return rpc("P", "sendrawtransaction", signed["hex"])


def stake_while_staking_only(candidates, funded, identity):
    rpc("P", "encryptwallet", PASSPHRASE)
    wallet.stop("P")
    wallet.start("P", "P", 29402, staking=True)
    pq.add_peer("P", "U")
    pq.agree(rpc("U", "getbestblockhash"))
    rpc("P", "walletpassphrase", PASSPHRASE, 300, True)

    expect_error("P", "sendtoaddress", identity, 1, code=-13, text="staking only")
    expect_error("P", "signmessage", funded, "blocked during staking-only unlock",
                 code=-13, text="staking only")

    parent = rpc("P", "getbestblockhash")
    height = rpc("P", "getblockcount")
    header = rpc("P", "getblockheader", parent)
    now = max(header["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in candidates if rpc("P", "gettxout", *coin[:2], False)]
    require("P has mature synthetic wallet coins for staking", bool(available))
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            break
        now += 16
    else:
        raise RuntimeError("no test timestamp for the staking-only wallet kernel")
    base.last_time = now
    base.set_time(now)
    debug = base.RUN / "P" / "regtest" / "debug.log"
    offset = debug.stat().st_size
    log(f"staking-only balance={rpc('P', 'getbalance', '*', 1, False, False)} "
        f"utxos={len(rpc('P', 'listunspent', 100))} wallet={rpc('P', 'getwalletinfo')}")
    log(f"staking-only state before PoS wait: {rpc('P', 'getstakinginfo')}")
    require("staking-only unlock produces a real PoS block",
            base.wait_for("staking-only PoS", lambda: rpc("P", "getblockcount", quiet=True) > height,
                          laps=240, pause=0.25))
    tip = rpc("P", "getblockhash", height + 1)
    pq.agree(tip)
    block = rpc("P", "getblock", tip, 2)
    coinstake = block["tx"][1]
    require("staking-only block has a coinstake and P2PK stake output",
            block["flags"] == "proof-of-stake" and
            coinstake["vout"][1]["scriptPubKey"]["type"] == "pubkey",
            f"height={height + 1} flags={block['flags']}")
    with debug.open() as stream:
        stream.seek(offset)
        lines = stream.read()
    require("staking-only wallet logged kernel and accepted block",
            "CreateCoinStake : added kernel" in lines and
            "CheckStake() : new proof-of-stake block found" in lines and tip in lines)
    expect_error("P", "sendtoaddress", identity, 1, code=-13, text="staking only")


def main():
    interfaces("at start")
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29401)
    wallet.start("P", "P", 29402)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))

    funded = rpc("P", "getnewaddress", "", "legacy")
    identity = rpc("P", "getnewaddress", "", "legacy")
    candidates = []
    mine_funded(funded, 1, candidates)

    help_expectations = {
        "signmessage": ("allow_funded_key", "reveals the public key"),
        "getaddressinfo": ("message_signed", "insecure channels"),
        "walletpassphrase": ("not cold staking", "P2PKH stake output to P2PK"),
        "dumpwallet": ("sensitive public and private key material",),
        "signmessagewithprivkey": ("reveals the public key",),
        "walletprocesspsbt": ("derivation data are sensitive",),
        "walletcreatefundedpsbt": ("derivation data are sensitive",),
    }
    for method, phrases in help_expectations.items():
        help_text = rpc("P", "help", method)
        require(f"{method} help contains phase-0 warnings", all(p in help_text for p in phrases))

    identity_info = rpc("P", "getaddressinfo", identity)
    require("unfunded identity starts without a message marker", identity_info["message_signed"] is False)
    identity_sig = rpc("P", "signmessage", identity, "unfunded identity")
    require("unfunded signing keeps the plain string result and verifies",
            isinstance(identity_sig, str) and rpc("P", "verifymessage", identity, identity_sig, "unfunded identity"))
    require("unfunded signing records the marker", rpc("P", "getaddressinfo", identity)["message_signed"] is True)

    funded_info = rpc("P", "getaddressinfo", funded)
    require("funded key starts without a message marker", funded_info["message_signed"] is False)
    expect_error("P", "signmessage", funded, "funded immature key", code=-4,
                 text="separate, empty identity address")
    expect_error("P", "signmessage", funded, "explicit false", False, code=-4,
                 text="allow_funded_key=true")
    funded_sig = rpc("P", "signmessage", funded, "funded opt-in", True)
    require("positional opt-in signs a funded key and verifies",
            rpc("P", "verifymessage", funded, funded_sig, "funded opt-in"))
    named_sig = rpc_named("P", "signmessage",
                          {"address": funded, "message": "named opt-in", "allow_funded_key": True})
    require("named opt-in signs a funded key and verifies",
            rpc("P", "verifymessage", funded, named_sig, "named opt-in"))
    require("funded opt-in records the marker", rpc("P", "getaddressinfo", funded)["message_signed"] is True)

    tip = mine_funded(funded, 109, candidates)
    require("funded coinbase is mature for the later staking check",
            rpc("P", "gettransaction", candidates[0][0])["confirmations"] >= 100)
    received_txid = fund_from_one_coin(candidates[0], identity)
    identity_script = rpc("P", "getaddressinfo", identity)["scriptPubKey"]
    received_index = output_index("P", received_txid, identity_script)
    received = rpc("P", "gettxout", received_txid, received_index, True)
    require("receiving to an already message-signed address is allowed at zero confirmations",
            received is not None and rpc("P", "gettransaction", received_txid)["confirmations"] == 0)
    expect_error("P", "signmessage", identity, "now funded", code=-4,
                 text="currently protects funds")

    wallet.stop("P")
    wallet.start("P", "P", 29402)
    pq.add_peer("P", "U")
    pq.agree(tip)
    require("message_signed markers survive a node restart",
            rpc("P", "getaddressinfo", funded)["message_signed"] is True and
            rpc("P", "getaddressinfo", identity)["message_signed"] is True)
    expect_error("P", "signmessage", identity, "still funded after restart", code=-4,
                 text="currently protects funds")

    stake_while_staking_only(candidates, funded, identity)
    pq.peers("end", ("U", "P"))
    interfaces("at end")


def on_timeout(signum, frame):
    raise TimeoutError(f"phase-0 signing run interrupted by signal {signum}")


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
            left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip()
            base.check("no scootercoind remains after the phase-0 signing run", left == "0", f"pgrep={left}")
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
