#!/usr/bin/env python3
# Run ACTIVE invalid-block rejection/reorg rows via run.sh --suite mixed-post.
"""Prove P rejects each new-rule violation while U later follows the valid chain."""

import pq_softfork_test as pq
import pq_cap_test as cap
import mixed_post_common as common

base = common.base
rpc = common.rpc
require = common.require
log = common.log


def over_cap_transactions():
    if cap.CAP["mode"] == "count":
        transactions = [cap.signed_spend(cap.NATIVE.pop(0))
                        for _ in range(cap.CAP["count_limit"] + 1)]
        require("count fixture exceeds the per-block PQ limit",
                len(transactions) == cap.CAP["count_limit"] + 1)
        return transactions, "bad-pqcap-count"
    reference = cap.signed_spend(cap.NATIVE[0])
    count = cap.CAP["weight_limit"] // cap.weight(reference) + 1
    transactions = []
    while len(transactions) < count and cap.NATIVE:
        transactions.append(cap.signed_spend(cap.NATIVE.pop(0)))
    while len(transactions) < count:
        transactions.append(cap.signed_spend(cap.WRAPPED.pop(0), "wrapped"))
    require("weight fixture exceeds 400000 PQ-WU with standard transactions",
            sum(cap.weight(tx) for tx in transactions) > cap.CAP["weight_limit"],
            f"count={len(transactions)} weight={sum(cap.weight(tx) for tx in transactions)}")
    return transactions, "bad-pqcap-weight"


def main():
    common.configure()
    cap.start("U", "U", 1, cap.CAP)
    cap.start("P", "P", 2, cap.CAP)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    fund, blocks = cap.fund_and_activate()
    # The smaller ML-DSA-44 profile needs more individual transactions to cross
    # 400000 WU. Top up both forms so the fixture never depends on prior cases.
    change = pq.outpoint(fund, 9100)
    outputs = [(10_000_000, cap.PQ_SCRIPT)] * 120
    outputs += [(10_000_000, cap.WRAPPED_SCRIPT)] * 120
    outputs.append((change[2] - sum(value for value, _ in outputs) - cap.FEE, pq.P2PK))
    topup = base.make_tx([(change[0], change[1], pq.P2PK)], outputs)
    topup_block = cap.accept(blocks[120].hash, "invalid-matrix-pq-topup", (topup,))
    cap.NATIVE.extend(pq.outpoint(topup, index) for index in range(120))
    cap.WRAPPED.extend(pq.outpoint(topup, index) for index in range(120, 240))
    tip = topup_block.hash
    executed = []

    if common.selected("signature"):
        invalid = cap.signed_spend(cap.NATIVE.pop(0), dummy=True)
        tip, bad = common.reject_and_repair(
            tip, "invalid-pq-signature", (invalid,), pq.ERR_SIGNATURE, mandatory=True)
        common.finish_row("4a-invalid-pq-signature", (("U", "U"), ("P", "P")),
                          {"invalid_block": bad, "reject_reason": pq.ERR_SIGNATURE})
        executed.append("signature")

    if common.selected("coinstake-output"):
        tip, bad = common.reject_and_repair(
            tip, "pq-output-in-coinstake", (), "bad-pqmldsa-coinstake-output",
            coinstake_pq=True)
        common.finish_row("4b-pq-output-in-coinstake", (("U", "U"), ("P", "P")),
                          {"invalid_block": bad, "reject_reason": "bad-pqmldsa-coinstake-output"})
        executed.append("coinstake-output")

    if common.selected("stake-input"):
        coin = cap.NATIVE.pop(0)

        def sign_extra_pq_input(block):
            # With the ban removed, this block must pass every remaining script
            # check rather than fail later for an unrelated missing signature.
            coinstake = block.vtx[1]
            witness = cap.KEY.witness(coinstake, 1, cap.PQ_SCRIPT, coin[2])
            pq.set_witness(coinstake, 1, witness)
            cap.seal(block)

        tip, bad = common.reject_and_repair(
            tip, "pq-stake-input", (), "bad-pqmldsa-coinstake-input", extra=coin,
            input_overrides={1: (None, [b"placeholder"])}, bad_prepare=sign_extra_pq_input)
        for node in ("P", "U"):
            require(f"{node} restores the PQ stake input after repair",
                    base.gettxout(node, coin[0], coin[1]) is not None)
        common.finish_row("4c-pq-stake-input", (("U", "U"), ("P", "P")),
                          {"invalid_block": bad, "reject_reason": "bad-pqmldsa-coinstake-input"})
        executed.append("stake-input")

    if common.selected("cap"):
        transactions, reason = over_cap_transactions()
        tip, bad = common.reject_and_repair(tip, f"over-pq-cap-{cap.CAP['mode']}", transactions, reason)
        common.finish_row("4d-over-pq-cap", (("U", "U"), ("P", "P")),
                          {"invalid_block": bad, "reject_reason": reason,
                           "transactions": len(transactions),
                           "pq_weight": sum(cap.weight(tx) for tx in transactions)})
        executed.append("cap")

    if not executed:
        log("SKIP invalid rows filtered by PQ_MIXED_POST_CASE")
        return
    common.compare("P", ("U",), "invalid-rows-final")
    pq.peers("end", ("U", "P"))
    log("INVALID-ROWS " + ",".join(executed))


if __name__ == "__main__":
    common.entrypoint(main)
