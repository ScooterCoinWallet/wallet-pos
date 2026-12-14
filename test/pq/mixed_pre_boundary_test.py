#!/usr/bin/env python3
# Run via run.sh --suite mixed-pre; mutation-sensitive pre-ACTIVE consensus boundary with U and P.
"""Keep U and P on one tip for an unsigned pre-ACTIVE PQ spend; early activation must split them."""

import mixed_pre_common as mixed


def main():
    mixed.reset()
    mixed.start("U", "U", 1)
    mixed.start("P", "P", 2)
    mixed.connect("U", "P")
    mixed.pq.peers("start", ("U", "P"))
    mixed.receipts("boundary", {"U": "U", "P": "P"})
    mixed.build_pow("U", "P")

    coin = mixed.base.stake_pool.pop(0)
    funding = mixed.base.make_tx([(coin[0], coin[1], mixed.pq.P2PK)],
                                 [(2 * mixed.base.COIN, mixed.cap.PQ_SCRIPT),
                                  (coin[2] - 2 * mixed.base.COIN - mixed.FEE, mixed.pq.P2PK)])
    tip = mixed.rpc("P", "getbestblockhash")
    block = mixed.hand_built_pos(tip, "U", "boundary-pq-funding-111", (funding,))
    tip = block.hash
    for height, signal in ((112, True), (113, True), (114, True), (115, False)):
        block = mixed.hand_built_pos(tip, "P", f"boundary-signal-{height}", signal=signal)
        tip = block.hash
    mixed.deployment("LOCKED_IN consensus boundary", "locked_in")

    theft = mixed.pq.unsigned_spend(mixed.pq.outpoint(funding, 0), mixed.FEE)
    spend_block = mixed.cap.make_block(tip, "unsigned-spend-must-stay-preactive-116", (theft,))
    mixed.pq.send_block("U", spend_block)
    mixed.base.deliver_block("P", spend_block)
    converged = mixed.base.wait_for(
        "U/P pre-ACTIVE unsigned-spend tip",
        lambda: mixed.rpc("U", "getbestblockhash", quiet=True) == spend_block.hash
        and mixed.rpc("P", "getbestblockhash", quiet=True) == spend_block.hash,
        laps=24, pause=0.25)
    mixed.require("pre-ACTIVE unsigned PQ spend keeps U and P on exactly the same tip",
                  converged, f"U={mixed.rpc('U', 'getbestblockhash')} P={mixed.rpc('P', 'getbestblockhash')}")
    mixed.deployment("still LOCKED_IN after unsigned spend", "locked_in")
    mixed.compare_snapshots("U", ("P",), "preactive-boundary-116")
    mixed.record_row("4d-preactive-consensus-boundary", "LOCKED_IN", ["U", "P"],
                     ["boundary-U-U", "boundary-P-P"], height=116,
                     unsigned_spend_accepted_by_both=True, active=False)
    mixed.finish_isolation()


if __name__ == "__main__":
    mixed.run_main(main)
