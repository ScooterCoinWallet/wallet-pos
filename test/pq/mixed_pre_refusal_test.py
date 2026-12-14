#!/usr/bin/env python3
# Run via run.sh --suite mixed-pre; every documented pre-ACTIVE refusal with released R at heights <= 110.
"""Check DEFINED wallet/RPC/mempool refusal while the released node's view remains unchanged."""

import mixed_pre_common as mixed


def main():
    mixed.reset()
    mixed.start("P", "P", 2, vbparams=mixed.VB_ALWAYS)
    own = mixed.rpc("P", "getnewpqaddress")["address"]
    external = mixed.pre.pq_address(own[:own.rfind("1")], mixed.cap.PQ_SCRIPT)
    mixed.stop("P")

    mixed.start("R", "R", 7)
    mixed.start("P", "P", 2, vbparams=mixed.VB_DEFINED, restart=True)
    mixed.connect("R", "P")
    mixed.pq.peers("start", ("R", "P"))
    mixed.receipts("refusal-r", {"R": "R", "P": "P"})
    mixed.build_pow("R", "P", target=106)

    # Create a replaceable payment only in an isolated ALWAYS-ACTIVE restart.
    # R remains connected to no peer during this fixture and cannot observe it.
    mixed.stop("P")
    mixed.start("P", "P", 2, vbparams=mixed.VB_ALWAYS, restart=True)
    mixed.rpc("P", "walletpassphrase", mixed.STAKING_PASSPHRASE, 3600)
    txid = mixed.rpc("P", "sendtoaddress", external, 1, "", "", False, True)
    payment = {"txid": txid, "hex": mixed.rpc("P", "gettransaction", txid)["hex"]}
    mixed.stop("P")
    mixed.start("P", "P", 2, vbparams=mixed.VB_DEFINED, restart=True)
    mixed.connect("R", "P")
    mixed.agree(mixed.rpc("R", "getbestblockhash"), ("R", "P"))
    # The old node may accept the temporary wallet broadcast. Keep it out of
    # the setup block so bumpfee still sees an unconfirmed wallet transaction.
    if txid in mixed.rpc("R", "getrawmempool"):
        mixed.rpc("R", "removemempool", txid)
    mixed.require("temporary bump fixture is absent before R mines its setup block",
                  txid not in mixed.rpc("R", "getrawmempool"))

    coin, _ = mixed.fund_wallet_pq("R", "R", 7, own, "R-produced unprotected PQ output")
    mixed.extend_pow_to_cutoff("P")
    mixed.deployment("DEFINED refusal row at 110", "defined")
    before = mixed.old_view("R")
    mixed.refusal_paths("R", own, external, payment=payment, pq_coin=coin)
    mixed.hand_built_output_probe("R", external)
    mixed.require("R balances, mempool and tip are unchanged by every P refusal attempt",
                  mixed.old_view("R") == before, repr(mixed.old_view("R")))
    mixed.compare_snapshots("R", ("P",), "refusal-defined-110")
    mixed.record_row("4a-all-preactive-refusals-release", "DEFINED", ["R", "P"],
                     ["refusal-r-R-R", "refusal-r-P-P"], height=110,
                     wallet_paths=True, raw_psbt_paths=True, mempool_output_and_spend=True,
                     r_view_unchanged=True)
    mixed.finish_isolation()


if __name__ == "__main__":
    mixed.run_main(main)
