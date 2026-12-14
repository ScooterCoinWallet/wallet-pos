#!/usr/bin/env python3
# Run in an isolated loopback-only namespace with the same environment run.sh exports for the wallet suites:
#   PQ_WORKDIR=WORK python3 -B -u pq_preactive_test.py run-01 --profile mldsa65
"""Refuse PQ outputs before ACTIVE on every wallet/RPC/mempool path and mark unprotected PQ outputs.

Phases:
  0  P with an always-active deployment creates its PQ key and a replaceable
     wallet payment to it (the should-accept direction of the wallet guard).
  1  P restarted with a defined, not yet ACTIVE deployment: every builder,
     funder and signer refuses; the mempool refuses PQ outputs and spends;
     a raw PoS block places PQ outputs in the chain anyway, the wallet marks
     them unprotected, and an unsigned spend of one is accepted in a block.
     The deployment then activates and the remaining output becomes "active".
  2  A FAILED deployment and an undefined deployment (nTimeout == 0): both
     mark "unprotected_permanent" and the mempool refuses outputs, native
     spends and P2SH-wrapped spends with "pqmldsa-not-active".
"""

import argparse
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
from test_framework.messages import ToHex
from test_framework.script import CScript
from test_framework import segwit_addr

base = pq.base
rpc = pq.rpc
log = pq.log
check = base.check
require = pq.require
COIN = pq.COIN
P2PK = pq.P2PK

VB_DEFINED = f"pqmldsa:1:{pq.MAX_TIME}"
VB_ALWAYS = "pqmldsa:-1:-1"
# getblockchaininfo hides deployments whose timeout is before 2009, so pick one just after.
VB_FAILED = "pqmldsa:1:1230768001"
VB_UNDEFINED = "pqmldsa:0:0"
REFUSAL = ("Refusing to create a PQ output before the PQ deployment is ACTIVE: "
           "such an output is anyone-can-spend at consensus level")
WARN_UNTIL = "anyone-can-spend at consensus level until the PQ deployment is ACTIVE"
WARN_PERMANENT = "permanently if the deployment fails or times out"
WARN_PERMANENT_NOW = "permanently unprotected"
HELP_WARNING = "anyone-can-spend at consensus level, even on a patched node"
RPC_WALLET_ERROR = -4
RPC_INVALID_PARAMETER = -8
FEE = 100_000


def start(node, kind, port, vbparams=None, backup=None):
    datadir = base.RUN / node
    first = not datadir.exists()
    datadir.mkdir(mode=0o700, exist_ok=True)
    wallets = datadir / "regtest" / "wallets"
    wallets.mkdir(mode=0o700, parents=True, exist_ok=True)
    if backup and first:
        shutil.copyfile(backup, wallets / "wallet.dat")
    cfg = {"bin": pq.daemon_for(kind), "cli": pq.cli_for(kind),
           "p2p": port, "rpc": port + 10, "password": secrets.token_hex(24),
           "now": base.last_time, "label": kind}
    pq.NODES[node] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        "-rpcallowip=127.0.0.1", "-rpcbind=127.0.0.1", f"-rpcport={cfg['rpc']}",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", "-staking=0",
        "-wallet=", "-fallbackfee=0.0001", "-debug=validation", "-debug=mempool",
        "-debug=mempoolrej", "-debug=net",
    ]
    if kind == "P":
        args.append(f"-vbparams={vbparams}")
        args.append(f"-pqprofile={pq.PROFILE_NAME}")
    log(f"START {node} {kind} loopback p2p={port} rpc={cfg['rpc']} vbparams={vbparams if kind == 'P' else 'none'}")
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

    require(f"{node} wallet RPC ready", base.wait_for("wallet RPC", ready, laps=200, pause=0.25))
    if kind == "P":
        pq.enable_pq_wallet(node)


def stop(node):
    process = base.procs[node]
    stopped = False
    if process.poll() is None:
        try:
            rpc(node, "stop", quiet=True)
            log(f"STOP {node} RPC exit=0")
            stopped = True
        except (OSError, base.RPCError):
            log(f"STOP {node} RPC exit=1")
            process.terminate()
    try:
        code = process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        code = process.wait(timeout=5)
    del base.procs[node]
    pq.NODES.pop(node, None)
    check(f"{node} stopped by RPC and exited", stopped and code == 0, f"process exit={code}")


def refuses(node, label, method, *params, code, text=REFUSAL, exact=False):
    """One independent CHECK per path: the call fails with the agreed code and text."""
    try:
        result = rpc(node, method, *params, quiet=True)
        check(f"{node} {label}: {method} refuses before ACTIVE", False, f"unexpected success {str(result)[:120]}")
    except base.RPCError as error:
        log(f"  rpc {node} {method} -> error code={error.code} message={error.message!r}")
        message_matches = error.message == text if exact else text in error.message
        check(f"{node} {label}: {method} refuses before ACTIVE (code {code})",
              error.code == code and message_matches, f"code={error.code} message={error.message!r}")


def succeeds(node, label, method, *params):
    try:
        result = rpc(node, method, *params, quiet=True)
        check(f"{node} {label}: {method} succeeds", True)
        return result
    except base.RPCError as error:
        check(f"{node} {label}: {method} succeeds", False, f"code={error.code} message={error.message!r}")
        return None


def mempool_reason(node, tx):
    result = rpc(node, "testmempoolaccept", [ToHex(tx)])[0]
    return "accepted" if result["allowed"] else result.get("reject-reason", "")


def expect_reason(node, label, tx, reason):
    actual = mempool_reason(node, tx)
    check(f"{node} mempool {label}: {reason}", actual == reason, f"actual={actual!r}")
    return actual


def pq_address(hrp, script):
    program = bytes(script)[2:]
    return segwit_addr.encode(hrp, 1, list(program))


def descriptor(node, inner):
    return rpc(node, "getdescriptorinfo", inner)["descriptor"]


def coinbase_coin(node, block_hash, script):
    cb = rpc(node, "getblock", block_hash, 2)["tx"][0]
    for out in cb["vout"]:
        if out["scriptPubKey"]["hex"] == bytes(script).hex():
            return cb["txid"], out["n"], round(out["value"] * COIN)
    raise RuntimeError(f"no coinbase output for {bytes(script).hex()} in {block_hash}")


def wallet_marks(node, outpoints, expected, moment):
    """listunspent, gettransaction details and listexposure all carry pq_protection."""
    listed = {(entry["txid"], entry["vout"]): entry for entry in rpc(node, "listunspent", 0)}
    for txid, index in outpoints:
        entry = listed.get((txid, index))
        check(f"{node} {moment}: listunspent {txid[:16]}:{index} pq_protection={expected}",
              entry is not None and entry.get("pq_protection") == expected,
              repr(entry and {key: entry.get(key) for key in ("pq_protection", "pq_profile", "spendable")}))
        details = [d for d in rpc(node, "gettransaction", txid)["details"] if d["vout"] == index]
        check(f"{node} {moment}: gettransaction details {txid[:16]}:{index} pq_protection={expected}",
              bool(details) and all(d.get("pq_protection") == expected for d in details),
              repr([{key: d.get(key) for key in ("category", "pq_protection")} for d in details]))
    exposure = rpc(node, "listexposure", True, 0)["classes"]["pq"]
    found = {(out["txid"], out["vout"]): out for out in exposure["outputs"]}
    check(f"{node} {moment}: listexposure class pq marks {len(outpoints)} output(s) {expected}",
          all(found.get(op, {}).get("pq_protection") == expected for op in outpoints),
          repr([out.get("pq_protection") for out in exposure["outputs"]]))
    unrelated = [out for out in rpc(node, "listunspent", 0) if not out["scriptPubKey"].startswith("5120")]
    check(f"{node} {moment}: classical listunspent entries carry no pq_protection",
          all("pq_protection" not in out for out in unrelated), f"classical={len(unrelated)}")


def wallet_summary(node, protection, count, amount, moment, permanent=False):
    info = rpc(node, "getwalletinfo")
    shown = {key: info.get(key) for key in ("pq_protection", "pq_unprotected_outputs", "pq_unprotected_amount", "warnings")}
    ok = (info["pq_protection"] == protection and info["pq_unprotected_outputs"] == count and
          round(info["pq_unprotected_amount"] * COIN) == amount)
    if count:
        warning = info.get("warnings", "")
        ok = ok and WARN_UNTIL in warning and WARN_PERMANENT in warning and (WARN_PERMANENT_NOW in warning) == permanent
    else:
        ok = ok and "warnings" not in info
    check(f"{node} {moment}: getwalletinfo pq_protection={protection} unprotected={count}", ok, repr(shown))


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("network namespace has only loopback", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16

    # ---- phase 0: key creation and a wallet PQ payment while ACTIVE
    start("P", "P", 29302, VB_ALWAYS)
    created = rpc("P", "getnewpqaddress")
    address = created["address"]
    script = CScript(bytes.fromhex(rpc("P", "getaddressinfo", address)["scriptPubKey"]))
    require("P owns a v1/32 PQ address", bytes(script)[:2] == b"\x51\x20" and len(script) == 34)
    hrp = address[:address.rfind("1")]
    external = pq_address(hrp, pq.MlDsaKey().script())
    key_backup = base.RUN / "synthetic-key-wallet.bdb"
    rpc("P", "backupwallet", str(key_backup))
    check("P always-active: getwalletinfo pq_protection=active", rpc("P", "getwalletinfo")["pq_protection"] == "active")

    # The pre-ACTIVE RPC gate opens after ACTIVE. Zero blocks isolate that gate
    # from the separate, unchanged consensus ban on native PQ PoW coinbases.
    external_script = CScript(bytes.fromhex(rpc("P", "getaddressinfo", external)["scriptPubKey"]))
    active_address = succeeds("P", "ACTIVE coinbase recipient gate", "generatetoaddress", 0, external)
    active_descriptor = succeeds("P", "ACTIVE coinbase descriptor gate", "generatetodescriptor", 0,
                                 descriptor("P", f"raw({bytes(external_script).hex()})"))
    check("ACTIVE generatetoaddress passes the pre-ACTIVE gate", active_address == [])
    check("ACTIVE generatetodescriptor passes the pre-ACTIVE gate", active_descriptor == [])

    legacy = rpc("P", "getnewaddress", "", "legacy")
    rpc("P", "generatetoaddress", 5, legacy)
    pow_hashes = rpc("P", "generatetodescriptor", 105, descriptor("P", f"pk({base.PUB.hex()})"))
    for height, block_hash in enumerate(pow_hashes, 6):
        coin = coinbase_coin("P", block_hash, P2PK)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    require("P reached the PoW cutoff", rpc("P", "getblockcount") == 110)
    bump_txid = succeeds("P", "always-active wallet payment", "sendtoaddress", external, 1, "", "", False, True)
    succeeds("P", "always-active builder", "createrawtransaction",
             [{"txid": "11" * 32, "vout": 0}], {external: 1})
    require("replaceable PQ payment is in P's mempool", bump_txid in rpc("P", "getrawmempool"))
    bump_hex = rpc("P", "gettransaction", bump_txid)["hex"]
    stop("P")

    # ---- phase 1: defined, not yet ACTIVE
    start("P", "P", 29302, VB_DEFINED)
    start("U", "U", 29301)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    pq.agree(pow_hashes[-1])
    require("U has no PQ deployment", "pqmldsa" not in rpc("U", "getblockchaininfo")["softforks"])
    pq.deployment("started")
    wallet_summary("P", "unprotected", 0, 0, "defined, no PQ output yet")

    preactive_tip = rpc("P", "getbestblockhash")
    refuses("P", "coinbase recipient", "generatetoaddress", 1, address,
            code=RPC_INVALID_PARAMETER, exact=True)
    refuses("P", "coinbase descriptor", "generatetodescriptor", 1,
            descriptor("P", f"raw({bytes(script).hex()})"), code=RPC_INVALID_PARAMETER, exact=True)
    check("refused PQ generate RPCs did not extend the chain", rpc("P", "getbestblockhash") == preactive_tip)

    # Wallet broadcast and the senders: the reloaded payment is refused by policy.
    check("P wallet reload did not re-admit its pre-ACTIVE PQ payment",
          bump_txid not in rpc("P", "getrawmempool") and rpc("P", "gettransaction", bump_txid)["confirmations"] == 0)
    reason = rpc("P", "testmempoolaccept", [bump_hex])[0].get("reject-reason")
    check("P testmempoolaccept: wallet PQ payment pqmldsa-not-active", reason == "pqmldsa-not-active", repr(reason))
    refuses("P", "sender", "sendrawtransaction", bump_hex, code=-26, text="pqmldsa-not-active")

    # Confirmed classical wallet coins keep the refusals independent of coinbase
    # maturity. Several coins, and a separate larger sweep source, keep every
    # path independent when a mutation lets one of them spend a coin.
    def wallet_script(label):
        new = rpc("P", "getnewaddress", label, "legacy")
        return new, bytes.fromhex(rpc("P", "getaddressinfo", new)["scriptPubKey"])

    sweep_source, sweep_script = wallet_script("sweep-source")
    classical_outputs = [(10 * COIN, wallet_script("coin")[1]) for _ in range(6)] + [(20 * COIN, sweep_script)]
    wallet_coin = base.stake_pool.pop(0)
    spent = sum(value for value, _ in classical_outputs)
    wallet_funding = base.make_tx([(wallet_coin[0], wallet_coin[1], P2PK)],
                                  classical_outputs + [(wallet_coin[2] - spent - FEE, P2PK)])
    tip = pq.extend(pow_hashes[-1], 111, "P", "classical-wallet-funding-111", (wallet_funding,))
    log(f"P balances before the refusals: {rpc('P', 'getbalances')['mine']}")

    # Wallet builders and signers.
    pq_pay = {address: 1}
    raw_u = rpc("U", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}], {external: 1})
    psbt_u = rpc("U", "createpsbt", [{"txid": "11" * 32, "vout": 0}], {external: 1})
    psbt_u2 = rpc("U", "createpsbt", [{"txid": "22" * 32, "vout": 1}], {external: 1})
    plain = rpc("U", "getnewaddress", "", "legacy")
    raw_plain = rpc("U", "createrawtransaction", [], {plain: 1})
    wif = rpc("P", "dumpprivkey", legacy)
    refuses("P", "recipient", "sendtoaddress", address, 1, code=RPC_WALLET_ERROR)
    refuses("P", "recipient", "sendmany", "", pq_pay, code=RPC_WALLET_ERROR)
    raw_u_unfunded = rpc("U", "createrawtransaction", [], {external: 1})
    refuses("P", "recipient", "fundrawtransaction", raw_u_unfunded, code=RPC_WALLET_ERROR)
    refuses("P", "change address", "fundrawtransaction", raw_plain, {"changeAddress": address}, code=RPC_WALLET_ERROR)
    refuses("P", "recipient", "walletcreatefundedpsbt", [], pq_pay, code=RPC_WALLET_ERROR)
    refuses("P", "existing PQ payment", "bumpfee", bump_txid, code=RPC_WALLET_ERROR)
    refuses("P", "PQ destination", "sweepkeyoutputs", sweep_source, external, {"broadcast": False}, code=RPC_WALLET_ERROR)
    refuses("P", "signer", "signrawtransactionwithwallet", raw_u, code=RPC_WALLET_ERROR)
    refuses("P", "signer", "walletprocesspsbt", psbt_u, code=RPC_WALLET_ERROR)
    # Non-wallet builders and signers.
    refuses("P", "builder", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}], {external: 1}, code=RPC_INVALID_PARAMETER)
    refuses("P", "builder", "createpsbt", [{"txid": "11" * 32, "vout": 0}], {external: 1}, code=RPC_INVALID_PARAMETER)
    refuses("P", "builder", "converttopsbt", raw_u, code=RPC_INVALID_PARAMETER)
    refuses("P", "signer", "signrawtransactionwithkey", raw_u, [wif], code=RPC_INVALID_PARAMETER)
    refuses("P", "signer", "combinerawtransaction", [raw_u], code=RPC_INVALID_PARAMETER)
    refuses("P", "PSBT", "finalizepsbt", psbt_u, code=RPC_INVALID_PARAMETER)
    refuses("P", "PSBT", "combinepsbt", [psbt_u, psbt_u], code=RPC_INVALID_PARAMETER)
    refuses("P", "PSBT", "joinpsbts", [psbt_u, psbt_u2], code=RPC_INVALID_PARAMETER)
    refuses("P", "PSBT", "utxoupdatepsbt", psbt_u, code=RPC_INVALID_PARAMETER)
    analysis = rpc("P", "analyzepsbt", psbt_u)
    check("P analyzepsbt reports the refusal", analysis.get("error") == REFUSAL, repr(analysis.get("error")))
    # Classical controls stay usable before ACTIVE.
    succeeds("P", "classical control", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}], {plain: 1})
    succeeds("P", "classical control", "createpsbt", [{"txid": "11" * 32, "vout": 0}], {plain: 1})
    succeeds("P", "classical control", "fundrawtransaction", raw_plain)
    succeeds("P", "classical control", "walletcreatefundedpsbt", [], {plain: 1})
    check("refusals left both mempools empty", not rpc("P", "getrawmempool") and not rpc("U", "getrawmempool"))
    rpc("P", "abandontransaction", bump_txid)

    # Raw-block path: an unpatched builder creates PQ outputs; P's policy refuses
    # them, U relays them, and consensus accepts them in a block.
    funding_coin = base.stake_pool.pop(0)
    wrapped = pq.p2sh_script(script)
    outputs = [(2 * COIN, script), (3 * COIN, script), (COIN, wrapped)]
    funding = base.make_tx([(funding_coin[0], funding_coin[1], P2PK)],
                           outputs + [(funding_coin[2] - 6 * COIN - FEE, P2PK)])
    expect_reason("P", "external PQ funding", funding, "pqmldsa-not-active")
    expect_reason("U", "external PQ funding", funding, "accepted")
    refuses("P", "sender", "sendrawtransaction", ToHex(funding), code=-26, text="pqmldsa-not-active")
    check("U relays the creation of PQ outputs", rpc("U", "sendrawtransaction", ToHex(funding)) == funding.hash)
    time.sleep(1)
    check("P refused the relayed PQ funding", funding.hash not in rpc("P", "getrawmempool"))
    tip = pq.extend(tip, 112, "P", "pq-funding-112", (funding,), signal=True)
    wallet_outputs = [(funding.hash, 0), (funding.hash, 1)]
    wallet_marks("P", wallet_outputs, "unprotected", "STARTED")

    # The raw wallet signers produce no PQ signature before ACTIVE, even for a
    # wallet-owned PQ input paying a classical output.
    pq_input = [{"txid": funding.hash, "vout": 1}]
    pq_input_raw = rpc("P", "createrawtransaction", pq_input, {plain: 2.99})
    pq_input_psbt = rpc("P", "createpsbt", pq_input, {plain: 2.99})
    refuses("P", "PQ input signer", "signrawtransactionwithwallet", pq_input_raw, code=RPC_WALLET_ERROR, exact=True)
    refuses("P", "PQ input signer", "walletprocesspsbt", pq_input_psbt, code=RPC_WALLET_ERROR, exact=True)
    unsigned_psbt = succeeds("P", "PQ input fill without signing", "walletprocesspsbt", pq_input_psbt, False)
    check("P pre-ACTIVE walletprocesspsbt sign=false leaves the PQ input unsigned",
          unsigned_psbt is not None and unsigned_psbt["complete"] is False, repr(unsigned_psbt)[:160])
    wallet_summary("P", "unprotected", 2, 5 * COIN, "STARTED")
    help_info = rpc("P", "help", "getwalletinfo")
    help_unspent = rpc("P", "help", "listunspent")
    check("getwalletinfo help carries the consensus warning", HELP_WARNING in help_info and "pq_unprotected_outputs" in help_info)
    check("listunspent help carries the consensus warning on pq_protection",
          HELP_WARNING in help_unspent and "pq_protection" in help_unspent)

    # The warning is true: a spend WITHOUT any ML-DSA signature is valid at consensus level.
    theft = base.make_tx([(funding.hash, 0, None)], [(2 * COIN - FEE, P2PK)])
    expect_reason("P", "unsigned native PQ spend", theft, "pqmldsa-not-active")
    wrapped_theft = pq.wrapped_spend(pq.outpoint(funding, 2), script, FEE)
    expect_reason("P", "unsigned wrapped PQ spend", wrapped_theft, "pqmldsa-not-active")
    tip = pq.extend(tip, 113, "P", "unsigned-pq-spend-113", (theft, wrapped_theft), signal=True)
    check("patched P accepted a block spending an unprotected PQ output without ML-DSA signature",
          rpc("P", "gettxout", funding.hash, 0, False) is None and rpc("P", "getbestblockhash") == tip)
    wallet_summary("P", "unprotected", 1, 3 * COIN, "after the unsigned spend")
    for height in (114, 115):
        tip = pq.extend(tip, height, "P", f"signal-{height}", signal=True)
    pq.deployment("locked_in")
    wallet_marks("P", wallet_outputs[1:], "unprotected", "LOCKED_IN")
    wallet_summary("P", "unprotected", 1, 3 * COIN, "LOCKED_IN")
    refuses("P", "LOCKED_IN recipient", "sendtoaddress", address, 1, code=RPC_WALLET_ERROR)
    for height in range(116, 120):
        tip = pq.extend(tip, height, "P", f"locked-{height}")
    pq.deployment("active")

    # ---- ACTIVE: the marking flips and the guards allow (should-accept direction).
    wallet_marks("P", wallet_outputs[1:], "active", "ACTIVE")
    wallet_summary("P", "active", 0, 0, "ACTIVE")
    succeeds("P", "ACTIVE builder", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}], {external: 1})
    succeeds("P", "ACTIVE signer", "walletprocesspsbt", psbt_u, False)
    # Should-accept direction of the PQ input signer gate.
    signed_raw = succeeds("P", "ACTIVE PQ input signer", "signrawtransactionwithwallet", pq_input_raw)
    check("P ACTIVE signrawtransactionwithwallet completes the PQ input",
          signed_raw is not None and signed_raw["complete"] is True, repr(signed_raw)[:160])
    if signed_raw is not None:
        accepted = rpc("P", "testmempoolaccept", [signed_raw["hex"]])[0]
        check("P ACTIVE wallet-signed PQ input is valid for the mempool", accepted.get("allowed") is True, repr(accepted))
    signed_psbt = succeeds("P", "ACTIVE PQ input signer", "walletprocesspsbt", pq_input_psbt)
    check("P ACTIVE walletprocesspsbt completes the PQ input",
          signed_psbt is not None and signed_psbt["complete"] is True, repr(signed_psbt)[:160])
    active_coin = base.stake_pool.pop(0)
    active_funding = base.make_tx([(active_coin[0], active_coin[1], P2PK)],
                                  [(COIN, script), (active_coin[2] - COIN - FEE, P2PK)])
    expect_reason("P", "PQ funding after ACTIVE", active_funding, "accepted")
    log(f"P balances before the ACTIVE payment: {rpc('P', 'getbalances')['mine']}")
    paid = succeeds("P", "ACTIVE recipient", "sendtoaddress", address, 1)
    check("P admitted its own ACTIVE PQ payment", paid in rpc("P", "getrawmempool"))
    # Protection is real after ACTIVE: the same unsigned spend is now invalid.
    late_theft = base.make_tx([(funding.hash, 1, None)], [(3 * COIN - FEE, P2PK)])
    late_reason = mempool_reason("P", late_theft)
    check("P mempool: unsigned PQ spend after ACTIVE fails script checks, not the pre-ACTIVE rule",
          late_reason not in ("accepted", "pqmldsa-not-active"), late_reason)
    bad = pq.make_block(tip, 120, "unsigned-pq-spend-after-active", (late_theft,))
    pq.send_block("P", bad, expected="invalid", mandatory=True)
    pq.peers("end", ("U", "P"))
    stop("U")
    stop("P")

    # ---- phase 2: FAILED and undefined deployments are permanently unprotected.
    for node, port, vbparams in (("failed", 29303, VB_FAILED), ("undefined", 29304, VB_UNDEFINED)):
        base.last_time += 16
        start(node, "P", port, vbparams, backup=key_backup)
        refuses(node, "coinbase recipient", "generatetoaddress", 1, address,
                code=RPC_INVALID_PARAMETER, exact=True)
        refuses(node, "coinbase descriptor", "generatetodescriptor", 1,
                descriptor(node, f"raw({bytes(script).hex()})"), code=RPC_INVALID_PARAMETER, exact=True)
        check(f"{node}: refused PQ generate RPCs left the genesis tip", rpc(node, "getblockcount") == 0)

        # Consensus still accepts a pre-ACTIVE PQ coinbase. The unpatched node
        # supplies it over loopback P2P, rather than P's now-refused generate RPC.
        builder = f"{node}-U"
        start(builder, "U", port + 100)
        pq.add_peer(node, builder)
        pq.peers("phase 2", (node, builder))
        native_hash, = rpc(builder, "generatetoaddress", 1, address)
        pq.agree(native_hash, nodes=(node, builder))
        wrapped_hash, = rpc(node, "generatetodescriptor", 1, descriptor(node, f"raw({bytes(wrapped).hex()})"))
        classical_hash, = rpc(node, "generatetodescriptor", 1, descriptor(node, f"pk({base.PUB.hex()})"))
        rpc(node, "generatetodescriptor", 105, descriptor(node, f"pk({base.PUB.hex()})"))
        pq.agree(rpc(node, "getbestblockhash"), nodes=(node, builder))
        pq.drop_peer(node, builder)
        stop(builder)
        status = rpc(node, "getblockchaininfo")["softforks"].get("pqmldsa", {}).get("bip9", {}).get("status")
        log(f"{node}: pqmldsa bip9 status={status}")
        if node == "failed":
            check("failed: deployment reached FAILED", status == "failed", repr(status))
        native = coinbase_coin(node, native_hash, script)
        wrapped_coin = coinbase_coin(node, wrapped_hash, wrapped)
        classical = coinbase_coin(node, classical_hash, P2PK)
        wallet_marks(node, [native[:2]], "unprotected_permanent", vbparams)
        wallet_summary(node, "unprotected_permanent", 1, native[2], vbparams, permanent=True)
        creation = base.make_tx([(classical[0], classical[1], P2PK)], [(COIN, script), (classical[2] - COIN - FEE, P2PK)])
        expect_reason(node, "PQ output creation", creation, "pqmldsa-not-active")
        expect_reason(node, "native PQ spend", base.make_tx([(native[0], native[1], None)], [(native[2] - FEE, P2PK)]),
                      "pqmldsa-not-active")
        expect_reason(node, "P2SH-wrapped PQ spend", pq.wrapped_spend(wrapped_coin, script, FEE), "pqmldsa-not-active")
        refuses(node, "sender", "sendrawtransaction", ToHex(creation), code=-26, text="pqmldsa-not-active")
        refuses(node, "recipient", "sendtoaddress", address, 1, code=RPC_WALLET_ERROR)
        refuses(node, "builder", "createrawtransaction", [{"txid": "11" * 32, "vout": 0}], {external: 1},
                code=RPC_INVALID_PARAMETER)
        check(f"{node} has no peers at all", rpc(node, "getpeerinfo") == [])
        stop(node)


def on_timeout(signum, frame):
    raise TimeoutError(f"pre-ACTIVE run interrupted by signal {signum}")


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
                stop(name)
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
