#!/usr/bin/env python3
# Run via run.sh --suite mixed-pre; fresh sync, UTXO comparison and reindex for R <= 110 and U through LOCKED_IN.
"""Verify one-way fresh sync and reindex convergence without hiding R's stock-regtest PoS cutoff."""

import mixed_pre_common as mixed


def main():
    mixed.reset()
    mixed.start("R1", "R", 8)
    mixed.start("P1", "P", 2, vbparams=mixed.VB_DEFINED)
    mixed.connect("R1", "P1")
    mixed.build_pow("R1", "P1")
    mixed.deployment("R/P DEFINED at 110", "defined", ("R1", "P1"))

    tip = mixed.rpc("P1", "getbestblockhash")
    # Only one released Windows node may use this job's Wine prefix at a time.
    mixed.stop("R1")
    mixed.start("R2", "R", 9)
    mixed.connect("R2", "P1")
    mixed.agree(tip, ("R2", "P1"))
    mixed.start("P2", "P", 3, vbparams=mixed.VB_STARTED)
    mixed.connect("P2", "R2")
    mixed.pq.peers("fresh R saw only P; fresh P sees only R", ("R2", "P2"))
    mixed.agree(tip, ("R2", "P1", "P2"))
    mixed.receipts("sync-r", {"R1": "R", "R2": "R", "P1": "P", "P2": "P"})
    mixed.compare_snapshots("P1", ("R2", "P2"), "fresh-r-p-110")
    mixed.record_row("3a-fresh-r-from-new-and-p-from-r", "DEFINED", ["R", "P"],
                     ["sync-r-R1-R", "sync-r-R2-R", "sync-r-P1-P", "sync-r-P2-P"],
                     height=110, fresh_r_peer="P only", fresh_p_peer="R only")

    mixed.stop("R2")
    mixed.start("R2", "R", 10, restart=True, extra_args=("-reindex-chainstate",))
    mixed.stop("P2")
    mixed.start("P2", "P", 3, vbparams=mixed.VB_STARTED, restart=True,
                extra_args=("-reindex-chainstate",))
    mixed.connect("R2", "P1")
    mixed.connect("P2", "R2")
    mixed.agree(tip, ("R2", "P1", "P2"))
    mixed.compare_snapshots("P1", ("R2", "P2"), "reindexed-r-p-110")
    mixed.record_row("3b-r-p-reindex", "DEFINED", ["R", "P"],
                     ["sync-r-R2-R", "sync-r-P2-P"], method="reindex-chainstate")

    # The released binary rejects every PoS block on regtest. This is the known
    # cutoff mismatch, not a PQ incompatibility; U carries the full-chain rows.
    offset = (mixed.base.RUN / "R2/regtest/debug.log").stat().st_size
    first = mixed.cap.make_block(tip, "R-rejects-first-PoS-111")
    mixed.pq.send_block("P2", first)
    mixed.agree(first.hash, ("P2",))
    mixed.base.deliver_block("R2", first)
    _, r_lines = mixed.base.debug_tail("R2", offset)
    mixed.require("released R rejects P's first PoS block at the known regtest cutoff",
                  mixed.rpc("R2", "getbestblockhash") == tip and "bad-proof-of-stake" in r_lines,
                  r_lines[-2000:])
    mixed.record_row("3c-release-cutoff-limitation", "DEFINED to first PoS", ["R", "P"],
                     ["sync-r-R2-R", "sync-r-P2-P"], r_tip=110,
                     rejection="bad-proof-of-stake", classification="regtest parameter limitation, not PQ")
    mixed.stop("R2")
    mixed.stop("P1")

    mixed.start("U1", "U", 1)
    mixed.connect("U1", "P2")
    mixed.agree(first.hash, ("U1", "P2"))
    mixed.deployment("U/P STARTED at 111", "started", ("U1", "P2"))
    tip = first.hash
    for height, producer, signal in ((112, "P2", True), (113, "U1", False),
                                     (114, "P2", True), (115, "P2", True),
                                     (116, "U1", False), (117, "P2", False), (118, "U1", False)):
        block = mixed.hand_built_pos(tip, producer, f"sync-full-{height}", signal=signal,
                                     nodes=("U1", "P2"))
        tip = block.hash
    mixed.deployment("U/P LOCKED_IN at 118", "locked_in", ("U1", "P2"))

    mixed.start("U2", "U", 4)
    mixed.start("P3", "P", 5)
    mixed.connect("U2", "P2")
    mixed.connect("P3", "U1")
    mixed.pq.peers("fresh U sees only P; fresh P sees only U", ("U2", "P3"))
    mixed.agree(tip, ("U1", "U2", "P2", "P3"))
    mixed.receipts("sync-u", {"U1": "U", "U2": "U", "P2": "P", "P3": "P"})
    mixed.compare_snapshots("U1", ("U2", "P2", "P3"), "fresh-u-p-locked-in")
    mixed.record_row("3d-full-chain-fresh-sync", "LOCKED_IN", ["U", "P"],
                     ["sync-u-U1-U", "sync-u-U2-U", "sync-u-P2-P", "sync-u-P3-P"],
                     height=118, fresh_u_peer="P only", fresh_p_peer="U only")

    mixed.stop("U2")
    mixed.start("U2", "U", 4, restart=True, extra_args=("-reindex-chainstate",))
    mixed.stop("P3")
    mixed.start("P3", "P", 5, restart=True, extra_args=("-reindex-chainstate",))
    mixed.connect("U2", "P2")
    mixed.connect("P3", "U1")
    mixed.agree(tip, ("U1", "U2", "P2", "P3"))
    mixed.compare_snapshots("U1", ("U2", "P2", "P3"), "reindexed-u-p-locked-in")
    mixed.record_row("3e-full-chain-reindex", "LOCKED_IN", ["U", "P"],
                     ["sync-u-U2-U", "sync-u-P3-P"], method="reindex-chainstate")
    mixed.finish_isolation()


if __name__ == "__main__":
    mixed.run_main(main)
