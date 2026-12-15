#!/usr/bin/env python3
"""R6: two consecutive sends chain through unconfirmed change on isolated regtest.

Run once with beta defaults for the green control. Run the identical test with
``--daemon-arg=-spendzeroconfchange=0`` for the required RED mutation: send 2
can no longer spend send 1's unconfirmed change. This file is deliberately not
registered in run.sh.
"""

import argparse
import json
import sys
import traceback
from pathlib import Path

from beta_common import Checks, Node, RPCError, mine, state


def run(args):
    root = Path(args.workdir)
    if root.exists():
        raise FileExistsError(f"row workdir must be fresh: {root}")
    checks = Checks("R6", "two-consecutive-sends")
    node = Node(args.beta_daemon, root / "node", "beta-two-sends", beta=True,
                extra=args.daemon_arg)
    txids = []
    bump_message = None
    try:
        node.start()
        node.isolation(checks, "R6 start")
        checks.require("fresh wallet has no transactions", node.rpc("getwalletinfo")["txcount"] == 0)
        checks.require("fresh wallet has PQ off", node.rpc("getbalances")["pq_enabled"] is False)
        checks.require("avoidpartialspends is enabled by default",
                       node.rpc("getwalletinfo")["avoidpartialspends"] is True)
        mining = node.rpc("getnewaddress", "synthetic-reused-mining", "legacy")
        mine(node, 105, mining)
        checks.require("five synthetic coinbases are mature", node.rpc("getbalance") > 0)
        node.rpc("createwallet", "receiver")
        destination = node.rpc("getnewaddress", "synthetic-destination", "legacy", wallet="receiver")
        node.rpc("unloadwallet", "receiver")
        for value in (5, 10):
            try:
                txid = node.rpc("sendtoaddress", destination, value)
                txids.append(txid)
                checks.check(f"send {len(txids)} succeeds", True, txid)
            except RPCError as error:
                checks.check(f"send {len(txids) + 1} succeeds", False,
                             {"code": error.code, "message": error.message})
        pool = node.rpc("getrawmempool")
        checks.require("both sends are in the mempool together",
                       len(txids) == 2 and all(txid in pool for txid in txids), pool)
        if len(txids) == 2:
            second = node.rpc("getrawtransaction", txids[1], True)
            inputs = [(item["txid"], item["vout"]) for item in second["vin"]]
            checks.require("send 2 spends send 1's unconfirmed change",
                           any(item["txid"] == txids[0] for item in second["vin"]), inputs)
            try:
                node.rpc("bumpfee", txids[0], quiet=True)
                checks.require("bumpfee on send 1 is refused while send 2 spends its change", False)
            except RPCError as error:
                bump_message = error.message
                checks.require("bumpfee on send 1 is refused while send 2 spends its change",
                               error.code == -8 and error.message == "Transaction has descendants in the wallet",
                               {"code": error.code, "message": error.message})
        if len(txids) == 2:
            block = mine(node, 1, mining)[-1]
            block_txs = node.rpc("getblock", block)["tx"]
            checks.require("both sends mine in the next block",
                           all(txid in block_txs for txid in txids), block_txs)
            checks.require("both sends have one confirmation",
                           all(node.rpc("gettransaction", txid)["confirmations"] == 1 for txid in txids))
            checks.require("mempool is empty after mining", node.rpc("getrawmempool") == [])
        node.isolation(checks, "R6 end")
        (root / "r6-state.json").write_text(json.dumps(state(node), indent=2, sort_keys=True, default=str) + "\n")
    finally:
        checks.check("R6 daemon stopped by RPC and exited", node.stop() == 0)
    return checks.receipt(root, txids=txids, bumpfee_refusal=bump_message,
                          daemon_args=args.daemon_arg)["exit"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--beta-daemon", required=True)
    parser.add_argument("--daemon-arg", action="append", default=[],
                        help="extra daemon argument; repeat if needed")
    args = parser.parse_args()
    try:
        return run(args)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
