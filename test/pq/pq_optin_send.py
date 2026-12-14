#!/usr/bin/env python3
# Run in an isolated loopback-only namespace with the environment run.sh exports for the wallet suites:
#   PQ_WORKDIR=WORK python3 -B -u pq_optin_send.py run-01 --profile mldsa65
"""Refuse PQ destinations before ACTIVE and never fall back silently from PQ to classical.

B4  Before the PQ deployment is ACTIVE, sendtoaddress, sendmany,
    fundrawtransaction and walletcreatefundedpsbt refuse a PQ destination with
    a message that names the deployment state, why (anyone-can-spend) and that
    nothing was created or sent, whether or not the wallet enabled PQ. No
    transaction reaches the wallet or the mempool.
B5  A PQ-only spend (pq_inputs="only") uses PQ inputs or fails with a reason:
    with insufficient, locked or unprotected PQ inputs it never selects
    classical inputs and broadcasts nothing. A sufficient PQ-only spend uses
    PQ inputs only (positive control).
Synthetic regtest keys and values only.
"""

import json
import sys

import pq_optin_wallet as ow
from test_framework import segwit_addr
from test_framework.messages import CTransaction, CTxOut, ToHex

pq = ow.pq
base = ow.base
rpc = ow.rpc
log = ow.log
check = ow.check
require = ow.require
COIN = ow.COIN

PQ_ONLY_FAILURE = ("Insufficient spendable PQ funds for a PQ-only spend",
                   "Classical inputs are never used as a fallback", "Nothing was sent")


def external_pq_address(node):
    """A synthetic PQ address whose key no wallet holds."""
    hrp_source = rpc(node, "getnewaddress", "", "bech32")
    hrp = hrp_source[:hrp_source.rfind("1")]
    program = bytes(pq.MlDsaKey().script())[2:]
    return segwit_addr.encode(hrp, 1, list(program)), pq.MlDsaKey


def raw_with_output(script, amount):
    tx = CTransaction()
    tx.vout = [CTxOut(amount, script)]
    return ToHex(tx)


def unchanged(node, label, before):
    after = ow.wallet_state(node)
    for key in before:
        same = json.dumps(before[key], sort_keys=True) == json.dumps(after[key], sort_keys=True)
        check(f"{label}: {key} unchanged", same,
              "" if same else f"before={json.dumps(before[key])[:240]} after={json.dumps(after[key])[:240]}")


def b4_refuse_pq_destination_before_active():
    ow.start("P", 29511, ow.VB_DEFINED)
    ow.loopback_and_peers("B4 start", ("P",))
    ow.mine("P", 105)
    status = rpc("P", "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"]
    log(f"B4: pqmldsa bip9 status={status}")
    require("B4: the PQ deployment is not ACTIVE", status != "active" and
            rpc("P", "getwalletinfo")["pq_protection"] == "unprotected")
    address, _ = external_pq_address("P")
    script = bytes.fromhex(rpc("P", "validateaddress", address)["scriptPubKey"])
    require("B4: synthetic external PQ address is a v1/32 program", script[:2] == b"\x51\x20" and len(script) == 34)
    texts = (ow.REFUSAL, ow.NOTHING_SENT, f"deployment state is {status}", "pq_protection=unprotected")

    for enabled in (False, True):
        if enabled:
            ow.succeeds("P", "B4", "enablepqwallet", ow.CONFIRM)
        label = "PQ-enabled" if enabled else "PQ-disabled"
        before = ow.wallet_state("P")
        ow.refuses("P", f"B4 {label}", "sendtoaddress", address, 1, code=ow.RPC_WALLET_ERROR, texts=texts)
        ow.refuses("P", f"B4 {label}", "sendmany", "", {address: 1}, code=ow.RPC_WALLET_ERROR, texts=texts)
        ow.refuses("P", f"B4 {label} subtractfee", "sendtoaddress", address, 1, "", "", True,
                   code=ow.RPC_WALLET_ERROR, texts=texts)
        ow.refuses("P", f"B4 {label}", "fundrawtransaction", raw_with_output(script, COIN),
                   code=ow.RPC_WALLET_ERROR, texts=texts)
        try:
            result = rpc("P", "walletcreatefundedpsbt", [], {address: 1}, quiet=True)
            check(f"B4 {label}: walletcreatefundedpsbt refuses", False, f"unexpected success {str(result)[:160]}")
        except base.RPCError as error:
            check(f"B4 {label}: walletcreatefundedpsbt refuses with the anyone-can-spend reason",
                  error.code in (ow.RPC_WALLET_ERROR, ow.RPC_INVALID_PARAMETER) and ow.REFUSAL in error.message,
                  f"code={error.code} message={error.message!r}")
        unchanged("P", f"B4 {label} nothing created or sent", before)
        check(f"B4 {label}: mempool is empty", rpc("P", "getrawmempool") == [])
    ow.loopback_and_peers("B4 end", ("P",))
    ow.stop("P")


def pq_only_refuses(node, label, amount, texts):
    """Every PQ-only send path fails with the reason; nothing is broadcast."""
    dest = rpc(node, "getnewaddress", "", "legacy")
    before = ow.wallet_state(node)
    ow.refuses(node, label, "sendtoaddress", dest, amount, "", "", False, False, None, "UNSET", False, "only",
               code=ow.RPC_WALLET_ERROR, texts=texts)
    message = ow.refuses(node, label, "sendmany", "", {dest: amount}, 1, "", [], False, None, "UNSET", "only",
                         code=-6, texts=texts)
    raw = rpc(node, "createrawtransaction", [], {dest: amount})
    ow.refuses(node, label, "fundrawtransaction", raw, {"pq_inputs": "only"}, code=ow.RPC_WALLET_ERROR, texts=texts)
    ow.refuses(node, label, "walletcreatefundedpsbt", [], {dest: amount}, 0, {"pq_inputs": "only"},
               code=ow.RPC_WALLET_ERROR, texts=texts)
    unchanged(node, f"{label} nothing broadcast", before)
    return message


def b5_no_silent_classical_fallback():
    ow.start("Q", 29521, ow.VB_ALWAYS)
    ow.loopback_and_peers("B5 start", ("Q",))
    ow.mine("Q", 105)
    ow.succeeds("Q", "B5", "enablepqwallet", ow.CONFIRM)
    pq_address = rpc("Q", "getnewpqaddress")["address"]
    pq_script = rpc("Q", "validateaddress", pq_address)["scriptPubKey"]
    funding = rpc("Q", "sendtoaddress", pq_address, 1)
    ow.mine("Q", 1)
    pq_coins = [u for u in rpc("Q", "listunspent") if u["scriptPubKey"] == pq_script]
    require("B5: one confirmed protected PQ coin of 1", len(pq_coins) == 1 and pq_coins[0]["amount"] == 1 and
            pq_coins[0]["pq_protection"] == "active" and pq_coins[0]["txid"] == funding)
    classical_total = sum(u["amount"] for u in rpc("Q", "listunspent") if not u["scriptPubKey"].startswith("5120"))
    require("B5: classical funds alone could pay 5", classical_total > 10, repr(classical_total))

    # Insufficient PQ inputs: 5 > 1 while classical funds are plentiful.
    pq_only_refuses("Q", "B5 insufficient PQ inputs", 5, PQ_ONLY_FAILURE)

    # Locked PQ input.
    coin = {"txid": pq_coins[0]["txid"], "vout": pq_coins[0]["vout"]}
    require("B5: lock the only PQ coin", rpc("Q", "lockunspent", False, [coin]))
    pq_only_refuses("Q", "B5 locked PQ input", 0.5, PQ_ONLY_FAILURE)
    require("B5: unlock the PQ coin", rpc("Q", "lockunspent", True, [coin]))

    # Positive control: a sufficient PQ-only spend uses PQ inputs only.
    dest = rpc("Q", "getnewaddress", "", "legacy")
    sent = ow.succeeds("Q", "B5 sufficient PQ-only", "sendtoaddress", dest, 0.5, "", "", False, False, None,
                       "UNSET", False, "only")
    if sent:
        tx = rpc("Q", "decoderawtransaction", rpc("Q", "gettransaction", sent["txid"])["hex"])
        inputs = [(vin["txid"], vin["vout"]) for vin in tx["vin"]]
        check("B5 positive control: PQ-classed, inputs are exactly the PQ coin",
              sent["pq_class"] is True and sent["fee_lane"] == "pq" and inputs == [(coin["txid"], coin["vout"])],
              repr({"inputs": inputs, "pq_class": sent["pq_class"]}))
        check("B5 positive control: every input carries the 3-item PQ witness",
              all(len(vin.get("txinwitness", [])) == 3 for vin in tx["vin"]))
    ow.mine("Q", 1)
    pq_coins = [u for u in rpc("Q", "listunspent") if u["scriptPubKey"].startswith("5120")]
    require("B5: the PQ change is a confirmed PQ coin", len(pq_coins) == 1 and pq_coins[0]["confirmations"] >= 1)
    ow.stop("Q")

    # Unprotected PQ input: the same chain seen with a deployment that is not ACTIVE.
    ow.start("Q", 29521, ow.VB_DEFINED)
    require("B5: wallet PQ coin is now unprotected",
            rpc("Q", "getwalletinfo")["pq_protection"] == "unprotected" and
            all(u.get("pq_protection") == "unprotected" for u in rpc("Q", "listunspent") if u["scriptPubKey"].startswith("5120")))
    dest = rpc("Q", "getnewaddress", "", "legacy")
    before = ow.wallet_state("Q")
    for method, params, code in (
        ("sendtoaddress", (dest, 0.1, "", "", False, False, None, "UNSET", False, "only"), ow.RPC_WALLET_ERROR),
        ("sendmany", ("", {dest: 0.1}, 1, "", [], False, None, "UNSET", "only"), None),
    ):
        try:
            result = rpc("Q", method, *params, quiet=True)
            check(f"B5 unprotected PQ input: {method} refuses", False, f"unexpected success {str(result)[:160]}")
        except base.RPCError as error:
            reason_named = (ow.NOTHING_SENT in error.message or "Nothing was sent" in error.message) and \
                ("PQ" in error.message)
            check(f"B5 unprotected PQ input: {method} refuses with the reason",
                  (code is None or error.code == code) and reason_named, f"code={error.code} message={error.message!r}")
    unchanged("Q", "B5 unprotected nothing broadcast", before)
    ow.loopback_and_peers("B5 end", ("Q",))
    ow.stop("Q")


def main():
    ow.loopback_and_peers("start", ())
    b4_refuse_pq_destination_before_active()
    b5_no_silent_classical_fallback()


if __name__ == "__main__":
    sys.exit(ow.run(main, __doc__))
