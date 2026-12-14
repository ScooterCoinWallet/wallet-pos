#!/usr/bin/env python3
# Run in an isolated loopback-only namespace with the environment run.sh exports for the wallet suites:
#   PQ_WORKDIR=WORK python3 -B -u pq_optin_balances.py run-01 --profile mldsa65
"""Three honest balances: classical, PQ protected by active rules, PQ not protected.

B3  getbalances reports "classical", "pq_protected" and "pq_unprotected"
    separately; "mine" (and getbalance, getwalletinfo.balance) equals
    classical + pq_protected and NEVER includes PQ outputs that are not
    protected by active PQ consensus rules. The same wallet and chain are seen
    first with an ACTIVE deployment (the PQ output is protected and part of the
    ordinary total) and then with a deployment that is not ACTIVE (the same
    output is unprotected, reported only as pq_unprotected, with the
    anyone-can-spend warning).
    The RPC help and the observed PQ texts never claim that anything is
    "quantum safe", "quantum secure" or "post-quantum secure".
Synthetic regtest keys and values only.
"""

import re
import sys
from decimal import Decimal

import pq_optin_wallet as ow

pq = ow.pq
base = ow.base
rpc = ow.rpc
log = ow.log
check = ow.check
require = ow.require

FORBIDDEN = re.compile(r"(?i)(post[- ]?)?quantum[- ]?(safe|secure|proof)|kvants[äa]k")
FIGURES = ("trusted", "untrusted_pending", "immature")


def amount(value):
    return Decimal(str(value))


def figures(balances, name):
    return {key: amount(balances[name][key]) for key in FIGURES}


def consistent(balances, label):
    """mine == classical + pq_protected, field by field; pq_unprotected is separate."""
    mine = figures(balances, "mine")
    classical = figures(balances, "classical")
    protected = figures(balances, "pq_protected")
    ok = all(mine[key] == classical[key] + protected[key] for key in FIGURES)
    check(f"{label}: mine == classical + pq_protected", ok,
          repr({"mine": balances["mine"], "classical": balances["classical"], "pq_protected": balances["pq_protected"]}))


def no_forbidden(label, text):
    match = FORBIDDEN.search(text)
    check(f"forbidden-phrase sweep: {label}", match is None, f"found {match.group(0)!r}" if match else "")


def main():
    ow.loopback_and_peers("start", ())
    ow.start("B", 29531, ow.VB_ALWAYS)
    ow.loopback_and_peers("B started", ("B",))
    ow.mine("B", 105)

    plain = rpc("B", "getbalances")
    check("disabled wallet without PQ outputs: PQ figures are zero",
          plain["pq_enabled"] is False and all(amount(v) == 0 for v in plain["pq_protected"].values()) and
          all(amount(v) == 0 for v in plain["pq_unprotected"].values()) and "pq_warning" not in plain, repr(plain))
    consistent(plain, "disabled wallet")

    ow.succeeds("B", "B3", "enablepqwallet", ow.CONFIRM)
    pq_address = rpc("B", "getnewpqaddress")["address"]
    rpc("B", "sendtoaddress", pq_address, 2)
    ow.mine("B", 1)

    # ---- ACTIVE: the PQ output is protected and part of the ordinary total.
    active = rpc("B", "getbalances")
    info = rpc("B", "getwalletinfo")
    check("ACTIVE: pq_protection=active", active["pq_protection"] == "active")
    check("ACTIVE: pq_protected.trusted == 2", amount(active["pq_protected"]["trusted"]) == 2, repr(active["pq_protected"]))
    check("ACTIVE: pq_unprotected is zero", all(amount(v) == 0 for v in active["pq_unprotected"].values()))
    check("ACTIVE: no pq_warning", "pq_warning" not in active)
    consistent(active, "ACTIVE")
    check("ACTIVE: getwalletinfo balance == classical_balance + pq_protected_balance",
          amount(info["balance"]) == amount(info["classical_balance"]) + amount(info["pq_protected_balance"]) and
          amount(info["pq_protected_balance"]) == 2, repr({k: info[k] for k in ("balance", "classical_balance", "pq_protected_balance")}))
    check("ACTIVE: getbalance == mine.trusted", amount(rpc("B", "getbalance")) == amount(active["mine"]["trusted"]))
    classical_active = figures(active, "classical")
    mine_active = figures(active, "mine")
    ow.stop("B")

    # ---- not ACTIVE: the same output is unprotected and leaves the ordinary total.
    ow.start("B", 29531, ow.VB_DEFINED)
    defined = rpc("B", "getbalances")
    info = rpc("B", "getwalletinfo")
    check("not ACTIVE: pq_protection=unprotected", defined["pq_protection"] == "unprotected")
    check("not ACTIVE: pq_unprotected.trusted == 2", amount(defined["pq_unprotected"]["trusted"]) == 2,
          repr(defined["pq_unprotected"]))
    check("not ACTIVE: pq_protected is zero", all(amount(v) == 0 for v in defined["pq_protected"].values()))
    consistent(defined, "not ACTIVE")
    check("not ACTIVE: mine.trusted excludes the unprotected PQ output",
          amount(defined["mine"]["trusted"]) == classical_active["trusted"] and
          amount(defined["mine"]["trusted"]) == mine_active["trusted"] - 2,
          repr({"mine": defined["mine"], "classical_active": str(classical_active["trusted"])}))
    check("not ACTIVE: classical figure unchanged by the deployment state",
          figures(defined, "classical") == classical_active, repr(defined["classical"]))
    check("not ACTIVE: getbalance == mine.trusted (no folding)",
          amount(rpc("B", "getbalance")) == amount(defined["mine"]["trusted"]))
    check("not ACTIVE: getwalletinfo balance == classical_balance, unprotected amount reported separately",
          amount(info["balance"]) == amount(info["classical_balance"]) and amount(info["pq_protected_balance"]) == 0 and
          amount(info["pq_unprotected_amount"]) == 2 and info["pq_unprotected_outputs"] == 1,
          repr({k: info.get(k) for k in ("balance", "classical_balance", "pq_protected_balance", "pq_unprotected_amount")}))
    check("not ACTIVE: getbalances carries the anyone-can-spend warning",
          "anyone-can-spend at consensus level" in defined.get("pq_warning", ""))
    check("not ACTIVE: listunspent marks the PQ output unprotected",
          [u["pq_protection"] for u in rpc("B", "listunspent") if u["scriptPubKey"].startswith("5120")] == ["unprotected"])

    # ---- the touched RPC texts never overclaim
    for method in ("getbalances", "getwalletinfo", "createwallet", "enablepqwallet", "getnewpqaddress",
                   "migratetopq", "sendtoaddress", "fundrawtransaction"):
        no_forbidden(f"help {method}", rpc("B", "help", method))
    no_forbidden("getbalances pq_warning", defined.get("pq_warning", ""))
    no_forbidden("getwalletinfo warnings", info.get("warnings", ""))
    try:
        rpc("B", "enablepqwallet", "no", quiet=True)
    except base.RPCError as error:
        no_forbidden("enablepqwallet refusal", error.message)
    try:
        rpc("B", "createwallet", "phrase-check")
        ow.wallet_rpc("B", "phrase-check", "getnewpqaddress")
    except base.RPCError as error:
        no_forbidden("default wallet opt-in refusal", error.message)
    check("forbidden-phrase sweep self-test catches an overclaim",
          FORBIDDEN.search("this wallet is Quantum-Safe") is not None and
          FORBIDDEN.search("plånboken är kvantsäker") is not None)
    ow.loopback_and_peers("end", ("B",))
    ow.stop("B")


if __name__ == "__main__":
    sys.exit(ow.run(main, __doc__))
