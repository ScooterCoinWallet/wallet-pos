#!/usr/bin/env python3
# Run activation-boundary competing U/P branch rows via run.sh --suite mixed-post.
"""Reorg in both directions while the branch-local PQ activation rule changes."""

import pq_softfork_test as pq
import pq_cap_test as cap
import mixed_post_common as common

base = common.base
rpc = common.rpc
require = common.require
log = common.log


def deployment(node, expected, moment):
    data = rpc(node, "getblockchaininfo")["softforks"]["pqmldsa"]
    require(f"{moment}: {node} next-block deployment is {expected}",
            data["bip9"]["status"] == expected, repr(data))
    log(f"BRANCH-DEPLOYMENT moment={moment} node={node} height={rpc(node, 'getblockcount')} "
        f"tip={rpc(node, 'getbestblockhash')} status={data['bip9']['status']} since={data['bip9']['since']}")


def main():
    if not common.selected("reorg"):
        log("SKIP activation reorg row filtered by PQ_MIXED_POST_CASE")
        return
    common.configure(weight=cap.SMALL_WEIGHT, count=2, window=1, window_max=2)
    cap.start("U", "U", 1, cap.CAP)
    cap.start("P", "P", 2, cap.CAP)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    _, blocks = cap.fund_and_activate()
    original120 = blocks[120].hash
    deployment("P", "active", "original-active-120")

    # A retains the original P-produced active branch. B is an old U node that
    # builds a competing branch from the shared pre-signalling parent.
    cap.start("A", "P", 4, cap.CAP)
    pq.add_peer("A", "P")
    pq.agree(original120, ("A",))
    pq.drop_peer("A", "P")
    cap.start("B", "U", 3, cap.CAP)
    pq.add_peer("B", "P")
    pq.agree(original120, ("B",))
    rpc("B", "invalidateblock", blocks[112].hash)
    require("old U branch builder returns to shared height 111",
            rpc("B", "getblockcount") == 111 and rpc("B", "getbestblockhash") == blocks[111].hash)
    pq.drop_peer("B", "P")

    over = [cap.signed_spend(cap.NATIVE.pop(0)) for _ in range(3)]
    source_coin = cap.NATIVE.pop(0)
    invalid = cap.signed_spend(source_coin, dummy=True)
    invalid_txid = invalid.hash
    require("delayed branch fixture exceeds the selected cap before ACTIVE",
            len(over) > cap.CAP["count_limit"] if cap.CAP["mode"] == "count"
            else sum(cap.weight(tx) for tx in over) > cap.CAP["weight_limit"])

    delayed_tip = blocks[111].hash
    delayed = {}
    for height in range(112, 123):
        # No signal in 112-115 delays LOCKED_IN by one period. Signals in
        # 116-118 then lock in at 120 and activate for block 124.
        transactions = tuple(over) + (invalid,) if height == 120 else ()
        kernel = blocks[height].stake if height in blocks else None
        block = cap.make_block(delayed_tip, f"U-delayed-{height}", transactions,
                               signal=height in (116, 117, 118), kernel=kernel)
        pq.send_block("B", block)
        delayed[height] = block
        delayed_tip = block.hash
    require("old U producer reaches a heavier pre-ACTIVE branch at height 122",
            rpc("B", "getblockcount") == 122 and rpc("B", "getbestblockhash") == delayed_tip)
    common.record_tips("activation-reorg", "U-delayed-before-connect", ("P", "U", "B"))
    pq.add_peer("B", "U")
    pq.agree(delayed_tip, ("B", "P", "U"))
    deployment("P", "locked_in", "reorg-from-active-to-delayed-122")
    require("P legally accepts over-cap and unsigned PQ spends on the pre-ACTIVE branch",
            base.gettxout("P", source_coin[0], source_coin[1]) is None)
    common.record_tips("activation-reorg", "after-reorg-to-pre-active", ("P", "U", "B"))

    block123 = cap.make_block(delayed_tip, "U-delayed-123", kernel=None)
    pq.send_block("B", block123)
    pq.agree(block123.hash, ("B", "P", "U"))
    deployment("P", "active", "delayed-branch-active-for-124")
    require("all nodes follow the old U producer through delayed activation",
            rpc("U", "getbestblockhash") == block123.hash
            and rpc("P", "getbestblockhash") == block123.hash)

    # Restore the original P-produced active branch with greater chainwork.
    active_tip = original120
    for height in range(121, 127):
        block = cap.make_block(active_tip, f"P-original-{height}")
        pq.send_block("A", block)
        active_tip = block.hash
    require("P branch builder has the heavier original active chain",
            rpc("A", "getblockcount") == 126)
    cap.retire("B")
    pq.add_peer("A", "U")
    pq.agree(active_tip, ("A", "P", "U"))
    deployment("P", "active", "return-to-original-active-126")
    require("original ACTIVE branch restores the delayed-only PQ input",
            base.gettxout("P", source_coin[0], source_coin[1]) is not None
            and base.gettxout("U", source_coin[0], source_coin[1]) is not None)
    common.record_tips("activation-reorg", "after-return-to-original-active", ("P", "U", "A"))

    # The exact transaction accepted under the delayed branch's old rules is
    # now rejected under the restored ACTIVE rule set; U repairs to valid P stake.
    final_tip, bad = common.reject_and_repair(
        active_tip, "same-unsigned-spend-after-active-return", (invalid,),
        pq.ERR_SIGNATURE, mandatory=True)
    common.compare("P", ("U", "A"), "activation-reorg-final")
    common.finish_row("5-activation-boundary-reorg",
                      (("U", "U"), ("P", "P"), ("B", "U"), ("A", "P")),
                      {"original_active_block": original120,
                       "delayed_preactive_tip": delayed_tip,
                       "delayed_active_tip": block123.hash,
                       "original_return_tip": active_tip,
                       "invalid_block_after_return": bad,
                       "final_tip": final_tip})
    pq.peers("end", ("U", "P", "A"))


if __name__ == "__main__":
    common.entrypoint(main)
