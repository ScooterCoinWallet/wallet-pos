#!/usr/bin/env python3
# Run via run.sh --suite mixed-pre; every documented pre-ACTIVE refusal with U in STARTED and LOCKED_IN.
"""Repeat all refusal paths against U/P in STARTED and LOCKED_IN without reaching ACTIVE."""

import mixed_pre_common as mixed


def main():
    mixed.reset()
    mixed.start("P", "P", 2, vbparams=mixed.VB_ALWAYS)
    mixed.enable_pq_wallet("P", "STARTED and LOCKED_IN refusal setup")
    own = mixed.rpc("P", "getnewpqaddress")["address"]
    external = mixed.pre.pq_address(own[:own.rfind("1")], mixed.cap.PQ_SCRIPT)
    mixed.stop("P")

    mixed.start("U", "U", 1)
    mixed.start("P", "P", 2, restart=True)
    mixed.connect("U", "P")
    mixed.pq.peers("start", ("U", "P"))
    mixed.receipts("refusal-u", {"U": "U", "P": "P"})
    mixed.build_pow("U", "P")
    mixed.deployment("STARTED before refusal setup", "started")

    mixed.stop("P")
    mixed.start("P", "P", 2, vbparams=mixed.VB_ALWAYS, restart=True)
    mixed.rpc("P", "walletpassphrase", mixed.STAKING_PASSPHRASE, 3600)
    txid = mixed.rpc("P", "sendtoaddress", external, 1, "", "", False, True)
    payment = {"txid": txid, "hex": mixed.rpc("P", "gettransaction", txid)["hex"]}
    mixed.stop("P")
    mixed.start("P", "P", 2, restart=True)
    mixed.connect("U", "P")
    mixed.agree(mixed.rpc("U", "getbestblockhash"), ("U", "P"))

    coin, _ = mixed.fund_wallet_pq("U", "U", 1, own, "U-produced unprotected PQ output")
    mixed.deployment("STARTED refusal row", "started")
    before = mixed.old_view("U")
    mixed.enable_pq_wallet("P", "STARTED activation refusal")
    mixed.refusal_paths("U", own, external, payment=payment, pq_coin=coin)
    mixed.hand_built_output_probe("U", external)
    mixed.require("U balances, mempool and tip are unchanged by STARTED refusal attempts",
                  mixed.old_view("U") == before, repr(mixed.old_view("U")))
    mixed.record_row("4b-all-preactive-refusals-started", "STARTED", ["U", "P"],
                     ["refusal-u-U-U", "refusal-u-P-P"], wallet_paths=True,
                     raw_psbt_paths=True, mempool_output_and_spend=True, u_view_unchanged=True)

    for height, node, kind, ordinal, signal in ((112, "P", "P", 2, True), (113, "P", "P", 2, True),
                                                (114, "P", "P", 2, True), (115, "U", "U", 1, False)):
        mixed.native_stake(node, kind, ordinal, f"refusal native staker at {height}", signal)
    mixed.deployment("LOCKED_IN refusal row", "locked_in")
    before = mixed.old_view("U")
    mixed.enable_pq_wallet("P", "LOCKED_IN activation refusal")
    mixed.refusal_paths("U", own, external, payment=payment, pq_coin=coin)
    mixed.hand_built_output_probe("U", external)
    mixed.require("U balances, mempool and tip are unchanged by LOCKED_IN refusal attempts",
                  mixed.old_view("U") == before, repr(mixed.old_view("U")))
    mixed.compare_snapshots("U", ("P",), "refusal-locked-in-115")
    mixed.record_row("4c-all-preactive-refusals-locked-in", "LOCKED_IN", ["U", "P"],
                     ["refusal-u-U-U", "refusal-u-P-P"], wallet_paths=True,
                     raw_psbt_paths=True, mempool_output_and_spend=True, u_view_unchanged=True,
                     active=False)
    mixed.finish_isolation()


if __name__ == "__main__":
    mixed.run_main(main)
