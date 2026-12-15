#!/usr/bin/env python3
"""R1/R2: released 0.20.1 wallet -> beta -> released 0.20.1, synthetic regtest only.

Run ``create-old`` on Windows, ``beta-open`` in a fresh Linux network namespace,
``downgrade-old`` on Windows, and optionally ``beta-reopen`` in Linux. Each phase
requires the same row workdir and writes its own JSON receipt.
"""

import argparse
import json
import os
import shutil
import sys
import traceback
from pathlib import Path

from beta_common import (CONFIRM, Checks, Node, RPCError, canonical, comparable_state,
                         copy_datadir, find_stake_time, mine, sha256, stake_once,
                         state, wait_for, OLD_ASSET_SHA256)


def save_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n")


def load_json(path):
    return json.loads(Path(path).read_text(), parse_float=str)


def old_stake_attempt(node, checks):
    """Measure the released binary's stock-regtest staking behavior without hiding it."""
    before = node.rpc("getblockcount")
    try:
        timestamp, kernel = find_stake_time(node)
    except RuntimeError as error:
        checks.check("0.20.1 native staking: no mature kernel", True, str(error))
        return {"produced": False, "reason": str(error), "height": before}
    node.rpc("setmocktime", timestamp)
    if node.stop() != 0:
        raise RuntimeError("0.20.1 did not stop before staking")
    node.mocktime = timestamp
    node.start(staking=True)
    produced = wait_for("released native PoS", lambda: node.rpc("getblockcount") > before,
                        laps=160, pause=0.25)
    result = {"produced": produced, "height_before": before,
              "height_after": node.rpc("getblockcount"), "kernel": kernel}
    if produced:
        tip = node.rpc("getbestblockhash")
        result["tip"] = tip
        result["flags"] = node.rpc("getblock", tip)["flags"]
    else:
        result["reason"] = "released stock regtest produced no PoS block at the bounded kernel time"
    checks.check("0.20.1 native staking outcome measured", True, result)
    return result


def create_old(args):
    root = Path(args.workdir)
    if root.exists():
        raise FileExistsError(f"row workdir must be fresh: {root}")
    datadir = root / "original"
    checks = Checks("R1", "create-old")
    if args.asset:
        checks.require("published 0.20.1 ZIP SHA-256 matches", sha256(args.asset) == OLD_ASSET_SHA256)
    node = Node(args.old_daemon, datadir, "released-create")
    staking = None
    try:
        node.start()
        checks.require("released binary identity", node.rpc("getnetworkinfo")["subversion"].find("0.20.1") >= 0,
                       node.identity())
        node.isolation(checks, "0.20.1 start")
        address = node.rpc("getnewaddress", "synthetic-mining", "legacy")
        mine(node, 105, address)
        checks.require("0.20.1 mined synthetic coins", node.rpc("getblockcount") == 105)
        receive = node.rpc("getnewaddress", "synthetic-receive", "legacy")
        sent = node.rpc("sendtoaddress", receive, 3)
        mine(node, 1, address)
        checks.require("0.20.1 classical send/receive confirmed",
                       node.rpc("gettransaction", sent)["confirmations"] == 1, sent)
        staking = old_stake_attempt(node, checks)
        node.isolation(checks, "0.20.1 end")
        snapshot = state(node)
        save_json(root / "old-state.json", snapshot)
        save_json(root / "old-staking.json", staking)
        backup = root / "r1-classical-backup.bdb"
        node.rpc("backupwallet", str(backup))
        checks.require("R1 classical backup exists", backup.is_file() and backup.stat().st_size > 0)
        checks.require("0.20.1 stopped cleanly", node.stop() == 0)
    finally:
        if node.process is not None:
            node.stop()
    return checks.receipt(root, binary=node.daemon.name, binary_sha256=sha256(node.daemon),
                          staking=staking, send_txid=locals().get("sent"))["exit"]


def beta_open(args):
    root = Path(args.workdir)
    source = root / "original"
    datadir = root / "beta"
    copy_datadir(source, datadir)
    checks = Checks("R1", "beta-open")
    old_snapshot = load_json(root / "old-state.json")
    node = Node(args.beta_daemon, datadir, "beta-open", beta=True)
    try:
        node.start()
        checks.require("beta identity has neither release-guard marker",
                       "pqmainsched" not in node.rpc("getnetworkinfo")["subversion"], node.identity())
        node.isolation(checks, "beta start")
        opened = state(node)
        if args.mutation == "comparison":
            opened["listunspent"] = opened["listunspent"][1:]
            checks.check("MUTATION removed one opened UTXO before comparison", True)
        comparable = comparable_state(opened, old_snapshot)
        expected = comparable_state(old_snapshot)
        save_json(root / "beta-opened-state.json", opened)
        checks.require("0.20.1 balances, UTXOs and history are identical in beta",
                       canonical(comparable) == canonical(expected),
                       {"expected_entries": len(expected["listunspent"]),
                        "opened_entries": len(opened["listunspent"])})
        balances = opened["balances"]
        checks.require("old wallet remains PQ-disabled in beta",
                       opened["wallet"].get("pq_enabled") is False and balances.get("pq_enabled") is False)
        checks.require("disabled wallet PQ balances are zero and no warning is folded in",
                       all(balances["pq_protected"][key] == 0 for key in ("trusted", "untrusted_pending", "immature")) and
                       all(balances["pq_unprotected"][key] == 0 for key in ("trusted", "untrusted_pending", "immature")) and
                       "pq_warning" not in balances)
        checks.require("no PQ output appeared", not any(out["scriptPubKey"].startswith("5120")
                                                        for out in opened["listunspent"]))
        try:
            node.rpc("getnewpqaddress", quiet=True)
            checks.require("PQ key creation stays refused while disabled", False)
        except RPCError as error:
            checks.require("PQ key creation stays refused while disabled",
                           "PQ is not enabled for this wallet" in error.message and "enablepqwallet" in error.message,
                           error.message)
        receive = node.rpc("getnewaddress", "synthetic-beta-receive", "legacy")
        beta_send = node.rpc("sendtoaddress", receive, 2)
        mine(node, 1)
        checks.require("beta classical send/receive confirmed",
                       node.rpc("gettransaction", beta_send)["confirmations"] == 1, beta_send)
        height = node.rpc("getblockcount")
        if height < 110:
            mine(node, 110 - height)
        checks.require("beta reached the regtest PoW cutoff", node.rpc("getblockcount") == 110)
        staking = stake_once(node, checks)
        save_json(root / "beta-staking.json", staking)
        node.isolation(checks, "beta end")
        save_json(root / "beta-state.json", state(node))
        node.rpc("backupwallet", str(root / "r1-beta-touched-backup.bdb"))
        checks.require("beta stopped cleanly", node.stop() == 0)
    finally:
        if node.process is not None:
            node.stop()
    return checks.receipt(root, binary=node.daemon.name, binary_sha256=sha256(node.daemon),
                          staking=locals().get("staking"), beta_send=locals().get("beta_send"))["exit"]


def downgrade_old(args):
    root = Path(args.workdir)
    datadir = root / "downgrade"
    copy_datadir(root / "beta", datadir)
    checks = Checks("R2", "downgrade-old")
    before = load_json(root / "beta-state.json")
    node = Node(args.old_daemon, datadir, "released-downgrade")
    debug_log = datadir / "regtest" / "debug.log"
    debug_offset = debug_log.stat().st_size if debug_log.exists() else 0
    loaded = False
    try:
        result = node.start(expect_error=True)
        if result is not None:
            checks.check("0.20.1 ordinary-wallet downgrade load outcome", False,
                         {"process_exit": result[0], "log": result[1][-1000:]})
            return checks.receipt(root, loaded=False)["exit"]
        loaded = True
        checks.require("0.20.1 loads the beta-touched ordinary wallet", True, node.identity())
        node.isolation(checks, "downgrade start")
        downgraded = state(node)
        save_json(root / "downgrade-state.json", downgraded)
        checks.require("ordinary wallet still reports PQ-free classical funds",
                       downgraded["wallet"]["balance"] >= 0 and len(downgraded["listunspent"]) > 0)
        receive = node.rpc("getnewaddress", "synthetic-downgrade-receive", "legacy")
        sent = node.rpc("sendtoaddress", receive, 1)
        checks.require("0.20.1 can send after ordinary-wallet downgrade", bool(sent), sent)
        old_height = node.rpc("getblockcount")
        mined = mine(node, 1)
        checks.require("0.20.1 confirms its own post-downgrade send under stock regtest PoW rules",
                       node.rpc("gettransaction", sent)["confirmations"] == 1,
                       {"height_before": old_height, "height_after": node.rpc("getblockcount"),
                        "new_tip": mined[-1], "beta_tip_before": before["tip"]})
        node.isolation(checks, "downgrade end")
        save_json(root / "downgrade-state-final.json", state(node))
        with debug_log.open(errors="replace") as stream:
            stream.seek(debug_offset)
            debug_text = stream.read()
        diagnostics = [line for line in debug_text.splitlines() if any(text in line for text in (
            "avoid_reuse", "up-version", "Unknown transaction type", "Unknown non-tolerable",
            "requires newer version"))]
        save_json(root / "downgrade-diagnostics.json", diagnostics)
        checks.check("0.20.1 downgrade diagnostics recorded", True, diagnostics)
        checks.require("0.20.1 stopped cleanly after downgrade", node.stop() == 0)
    finally:
        if node.process is not None:
            node.stop()
    return checks.receipt(root, loaded=loaded,
                          diagnostics=locals().get("diagnostics", []),
                          note="Stock 0.20.1 regtest PoW/PoS rules differ from beta after height 110; see R1 staking receipt.")["exit"]


def beta_reopen(args):
    root = Path(args.workdir)
    datadir = root / "post-downgrade-beta"
    copy_datadir(root / "downgrade", datadir)
    checks = Checks("R2", "beta-reopen")
    node = Node(args.beta_daemon, datadir, "beta-after-downgrade", beta=True)
    try:
        node.start()
        node.isolation(checks, "post-downgrade beta start")
        reopened = state(node)
        save_json(root / "post-downgrade-beta-state.json", reopened)
        checks.require("beta reopens its ordinary wallet after 0.20.1 wrote to it",
                       reopened["wallet"].get("pq_enabled") is False)
        checks.require("reopened ordinary wallet has no PQ outputs",
                       not any(out["scriptPubKey"].startswith("5120") for out in reopened["listunspent"]))
        checks.require("reopened ordinary wallet retains a classical balance",
                       reopened["wallet"]["balance"] > 0)
        checks.require("post-downgrade beta stops cleanly", node.stop() == 0)
    finally:
        if node.process is not None:
            node.stop()
    return checks.receipt(root)["exit"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("phase", choices=("create-old", "beta-open", "downgrade-old", "beta-reopen"))
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--old-daemon")
    parser.add_argument("--beta-daemon")
    parser.add_argument("--asset", help="verified released ZIP for the create-old receipt")
    parser.add_argument("--mutation", choices=("comparison",), help="deliberately break a comparison for a red control")
    args = parser.parse_args()
    try:
        if args.phase in ("create-old", "downgrade-old") and not args.old_daemon:
            parser.error("this phase requires --old-daemon")
        if args.phase in ("beta-open", "beta-reopen") and not args.beta_daemon:
            parser.error("this phase requires --beta-daemon")
        return {"create-old": create_old, "beta-open": beta_open,
                "downgrade-old": downgrade_old, "beta-reopen": beta_reopen}[args.phase](args)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
