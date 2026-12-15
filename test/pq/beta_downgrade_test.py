#!/usr/bin/env python3
"""R5: 0.20.1 must refuse a PQ-enabled wallet; the beta must reopen it intact.

The old-attempt phase runs on Windows with the verified released daemon. The
beta-reopen phase runs in a fresh loopback-only Linux namespace. The optional
classical-wallet mutation deliberately removes the PQ mandatory-flag condition
by selecting the R1 wallet; the refusal assertion must then go RED.
"""

import argparse
import json
import sys
import traceback
from pathlib import Path

from beta_common import (Checks, Node, RPCError, VB_DEFINED, canonical,
                         comparable_state, copy_datadir, state)

PASSPHRASE = "synthetic-beta-backup-passphrase"


def save_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n")


def old_attempt(args):
    root = Path(args.workdir)
    source = Path(args.source_datadir) if args.source_datadir else root / "data" / "R"
    datadir = root / "r5-downgrade"
    copy_datadir(source, datadir)
    checks = Checks("R5", "old-attempt")
    node = Node(args.old_daemon, datadir, "released-pq-downgrade")
    refused = False
    detail = {}
    try:
        try:
            result = node.start(expect_error=True)
            if result is None:
                detail = {"unexpected": "0.20.1 loaded the wallet", "identity": node.identity()}
            else:
                code, log = result
                detail = {"process_exit": code, "log_excerpt": log[-2000:]}
                refused = code not in (None, 0) and "requires newer version" in log
        except RuntimeError as error:
            detail = {"unexpected": str(error), "log_excerpt": node.log_tail()[-2000:]}
        checks.require("0.20.1 refuses the PQ-enabled mandatory wallet flag", refused, detail)
        if node.process is not None and node.process.poll() is None:
            node.isolation(checks, "unexpected 0.20.1 load")
        checks.require("released process is gone after the refusal",
                       node.process is None or node.process.poll() is not None)
        save_json(root / "r5-old-attempt.json", detail)
    finally:
        if node.process is not None:
            node.stop()
    return checks.receipt(root, source="R3 fresh restored PQ wallet" if not args.source_datadir
                          else "deliberately selected classical mutation wallet",
                          funds_safe_on_stable=False)["exit"]


def beta_reopen(args):
    root = Path(args.workdir)
    datadir = root / "r5-downgrade"
    expected = json.loads((root / "r3-restored-final-state.json").read_text())
    checks = Checks("R5", "beta-reopen")
    node = Node(args.beta_daemon, datadir, "beta-pq-reopen", beta=True, vbparams=VB_DEFINED)
    try:
        node.start()
        node.isolation(checks, "R5 beta reopen")
        reopened = state(node)
        save_json(root / "r5-beta-reopened-state.json", reopened)
        checks.require("beta reopens the PQ wallet after the old-binary refusal",
                       reopened["wallet"].get("pq_enabled") is True)
        checks.require("balances, UTXOs and history survive the refused downgrade",
                       canonical(comparable_state(reopened)) == canonical(comparable_state(expected)))
        summary = json.loads((root / "r3-summary.json").read_text())
        checks.require("restored PQ key remains owned", node.rpc("getaddressinfo", summary["pq_address"])["ismine"])
        help_text = node.rpc("help", "enablepqwallet")
        checks.require("enable-PQ RPC help warns that stable downgrade is unsafe",
                       "0.20.1 and older versions refuse to open it" in help_text and
                       "not safe for funds" in help_text)
        source_root = Path(__file__).resolve().parents[2]
        gui_text = (source_root / "src" / "qt" / "forms" / "createwalletdialog.ui").read_text()
        checks.require("create-wallet GUI text carries the stable-downgrade warning",
                       "0.20.1 and older refuse to open a PQ-enabled wallet" in gui_text and
                       "not safe for funds moved to the new PQ format" in gui_text)
        upgrade_text = (source_root / "doc" / "pq-beta-upgrade.md").read_text()
        checks.require("upgrade guide says stable downgrade is NOT safe for PQ funds",
                       "NOT safe for funds already" in upgrade_text)
        node.rpc("walletpassphrase", PASSPHRASE, 120)
        candidates = [out for out in reopened["listunspent"]
                      if out["scriptPubKey"].startswith("5120") and out.get("spendable") and
                      out.get("confirmations", 0) > 0]
        checks.require("a confirmed PQ output remains spendable after reopen", bool(candidates),
                       [{"txid": out["txid"], "vout": out["vout"]} for out in candidates])
        if candidates:
            coin = candidates[0]
            destination = node.rpc("getnewaddress", "synthetic-r5-reopen-spend", "legacy")
            txid = node.rpc("spendpqoutput", coin["txid"], coin["vout"], destination, 0.001)
            decoded = node.rpc("getrawtransaction", txid, True)
            checks.require("reopened beta signs and broadcasts a PQ spend",
                           txid in node.rpc("getrawmempool") and
                           len(decoded["vin"][0].get("txinwitness", [])) == 3, txid)
        checks.require("R5 beta stops cleanly", node.stop() == 0)
    finally:
        if node.process is not None:
            node.stop()
    return checks.receipt(root, stable_downgrade_safe_for_pq=False,
                          old_binary_refusal_did_not_corrupt=True)["exit"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("phase", choices=("old-attempt", "beta-reopen"))
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--old-daemon")
    parser.add_argument("--beta-daemon")
    parser.add_argument("--source-datadir", help="mutation only: select a classical source wallet")
    args = parser.parse_args()
    try:
        if args.phase == "old-attempt":
            if not args.old_daemon:
                parser.error("old-attempt requires --old-daemon")
            return old_attempt(args)
        if not args.beta_daemon:
            parser.error("beta-reopen requires --beta-daemon")
        return beta_reopen(args)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
