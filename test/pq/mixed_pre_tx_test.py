#!/usr/bin/env python3
# Run via run.sh --suite mixed-pre; released-R classical transactions in DEFINED at heights <= 110.
"""Prove released-R/new-P classical relay and old/new PoW block inclusion before activation."""

import mixed_pre_common as mixed


def main():
    mixed.reset()
    mixed.start("R", "R", 11)
    mixed.start("P", "P", 2, vbparams=mixed.VB_DEFINED)
    mixed.connect("R", "P")
    mixed.pq.peers("start", ("R", "P"))
    mixed.receipts("tx", {"R": "R", "P": "P"})
    mixed.deployment("genesis", "defined")
    mixed.build_pow("R", "P", target=103)
    mixed.deployment("DEFINED height 103", "defined")

    r_to_p = mixed.relay_payment("R", "P", "P", "R-to-P")
    mixed.confirm_pow("R", r_to_p, "old producer includes old-to-new")
    mixed.record_row("1a-old-to-new", "DEFINED", ["R", "P"], ["tx-R-R", "tx-P-P"],
                     producer="R", relay="R then P", txid=r_to_p["txid"])

    p_to_r = mixed.relay_payment("P", "R", "R", "P-to-R")
    mixed.confirm_pow("P", p_to_r, "new producer includes new-to-old")
    mixed.record_row("1b-new-to-old", "DEFINED", ["R", "P"], ["tx-R-R", "tx-P-P"],
                     producer="P", relay="P then R", txid=p_to_r["txid"])

    r_to_r = mixed.relay_payment("R", "R", "P", "R-to-R")
    mixed.confirm_pow("R", r_to_r, "old producer includes old-to-old")
    mixed.record_row("1c-old-to-old", "DEFINED", ["R", "P"], ["tx-R-R", "tx-P-P"],
                     producer="R", relay="R then P", txid=r_to_r["txid"])
    mixed.extend_pow_to_cutoff("P")
    mixed.deployment("DEFINED height 110", "defined")
    mixed.compare_snapshots("R", ("P",), "tx-defined-cutoff")
    mixed.record_row("1d-cutoff-convergence", "DEFINED", ["R", "P"], ["tx-R-R", "tx-P-P"],
                     height=110)
    mixed.finish_isolation()


if __name__ == "__main__":
    mixed.run_main(main)
