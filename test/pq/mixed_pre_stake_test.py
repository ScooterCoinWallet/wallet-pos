#!/usr/bin/env python3
# Run via run.sh --suite mixed-pre; U-only post-cutoff classical transactions and mixed native staking.
"""Exercise U/P relay, real wallet staking, signalling and convergence through LOCKED_IN."""

import mixed_pre_common as mixed


def main():
    mixed.reset()
    mixed.start("U", "U", 1)
    mixed.start("P", "P", 2)
    mixed.connect("U", "P")
    mixed.pq.peers("start", ("U", "P"))
    mixed.receipts("stake", {"U": "U", "P": "P"})
    mixed.deployment("genesis", "defined")
    mixed.build_pow("U", "P")
    mixed.deployment("STARTED at PoW cutoff", "started")

    u_to_p = mixed.relay_payment("U", "P", "P", "U-to-P")
    mixed.native_stake("U", "U", 1, "old producer includes old-to-new", False,
                       raw_txs=(u_to_p["hex"],))
    mixed.deployment("STARTED after U 111", "started")
    mixed.record_row("1a-old-to-new-pos", "STARTED", ["U", "P"],
                     ["stake-U-U", "stake-P-P"], producer="U", relay="U then P",
                     txid=u_to_p["txid"], note="U required above release-R PoW cutoff")

    p_to_u = mixed.relay_payment("P", "U", "U", "P-to-U")
    mixed.native_stake("P", "P", 2, "new producer includes new-to-old", True,
                       raw_txs=(p_to_u["hex"],))
    mixed.record_row("1b-new-to-old-pos", "STARTED", ["U", "P"],
                     ["stake-U-U", "stake-P-P"], producer="P", relay="P then U",
                     txid=p_to_u["txid"])

    u_to_u = mixed.relay_payment("U", "U", "P", "U-to-U")
    mixed.native_stake("U", "U", 1, "old producer includes old-to-old", False,
                       raw_txs=(u_to_u["hex"],))
    mixed.record_row("1c-old-to-old-pos", "STARTED", ["U", "P"],
                     ["stake-U-U", "stake-P-P"], producer="U", relay="U then P",
                     txid=u_to_u["txid"])

    mixed.native_stake("P", "P", 2, "new staker signals at 114", True)
    mixed.native_stake("P", "P", 2, "new staker reaches threshold at 115", True)
    mixed.deployment("LOCKED_IN after mixed native stakers", "locked_in")
    mixed.record_row("2a-native-staking-and-signalling", "STARTED to LOCKED_IN", ["U", "P"],
                     ["stake-U-U", "stake-P-P"], old_signal=False, new_signal=True,
                     old_blocks=[111, 113], new_blocks=[112, 114, 115])

    for height, node, kind, ordinal, signal in ((116, "U", "U", 1, False), (117, "P", "P", 2, True),
                                                (118, "U", "U", 1, False)):
        mixed.native_stake(node, kind, ordinal, f"native staker at {height}", signal)
        mixed.deployment(f"LOCKED_IN at {height}", "locked_in")
    mixed.compare_snapshots("U", ("P",), "stake-locked-in-118")
    mixed.record_row("2b-old-new-accept-each-other", "LOCKED_IN", ["U", "P"],
                     ["stake-U-U", "stake-P-P"], height=118, active=False)
    mixed.finish_isolation()


if __name__ == "__main__":
    mixed.run_main(main)
