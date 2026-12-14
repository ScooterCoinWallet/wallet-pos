#!/usr/bin/env python3
# Run released-R pre-ACTIVE anyone-can-spend and U/P post-ACTIVE risk rows via run.sh --suite mixed-post.
"""Demonstrate the pre-ACTIVE witness-v1 anyone-can-spend soft-fork risk."""

import os

import mixed_post_common as common
import pq_softfork_test as pq
import pq_cap_test as cap
import pq_e2e_test as e2e
import oldbinary.oldbinary as oldbinary
from test_framework.messages import ToHex

base = common.base
rpc = common.rpc
require = common.require
log = common.log


def submit_r(block, label):
    result = rpc("R", "submitblock", block.serialize().hex())
    require(f"released R accepts its hand-built {label} PoW block",
            result is None and rpc("R", "getbestblockhash") == block.hash, repr(result))
    pq.agree(block.hash, ("R", "P"))
    require(f"P accepts the same {label} block under pre-ACTIVE consensus",
            rpc("P", "getbestblockhash") == block.hash)
    log(f"RISK-PREACTIVE label={label} height={rpc('R', 'getblockcount')} hash={block.hash}")


def release_preactive_case():
    descriptor = rpc("R", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("R", "generatetodescriptor", 100, descriptor)
    pq.agree(hashes[-1], ("R", "P"))
    require("released R and P share a PoW chain at height 100",
            rpc("R", "getblockcount") == 100 and rpc("P", "getblockcount") == 100)
    for height, block_hash in enumerate(hashes, 1):
        coinbase = rpc("R", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = (coinbase["txid"], output["n"], round(output["value"] * base.COIN))
                base.stake_heights[coin[:2]] = (height, block_hash)
                cap.POW_COINS.append(coin)
    funding_coin = cap.POW_COINS[0]
    base.stake_pool = list(cap.POW_COINS[1:])

    outputs = [(base.COIN, cap.PQ_SCRIPT), (base.COIN, cap.PQ_SCRIPT),
               (funding_coin[2] - 2 * base.COIN - cap.FEE, pq.P2PK)]
    funding = base.make_tx([(funding_coin[0], funding_coin[1], pq.P2PK)], outputs)
    r_pool = rpc("R", "testmempoolaccept", [ToHex(funding)])[0]
    p_pool = rpc("P", "testmempoolaccept", [ToHex(funding)])[0]
    require("released R admits creation of the witness-v1 output before ACTIVE", r_pool["allowed"], repr(r_pool))
    require("P mempool refuses the unprotected output before ACTIVE",
            not p_pool["allowed"] and p_pool.get("reject-reason") == "pqmldsa-not-active", repr(p_pool))
    fund_block = common.make_pow_block("R", hashes[-1], (funding,))
    submit_r(fund_block, "PQ-output-creation-101")
    for node in ("R", "P"):
        require(f"{node} indexes the pre-ACTIVE PQ output",
                base.gettxout(node, funding.hash, 0) is not None)

    spend = base.make_tx([(funding.hash, 0, None)], [(base.COIN - cap.FEE, pq.P2PK)])
    pq.set_witness(spend, 0, [b"garbage"])
    r_spend_pool = rpc("R", "testmempoolaccept", [ToHex(spend)])[0]
    p_spend_pool = rpc("P", "testmempoolaccept", [ToHex(spend)])[0]
    require("old standard policy still refuses relay of the garbage-witness spend",
            not r_spend_pool["allowed"] and "Witness version reserved" in r_spend_pool.get("reject-reason", ""),
            repr(r_spend_pool))
    require("P mempool refuses the unprotected garbage-witness spend",
            not p_spend_pool["allowed"], repr(p_spend_pool))
    spend_block = common.make_pow_block("R", fund_block.hash, (spend,))
    submit_r(spend_block, "garbage-witness-spend-102")
    for node in ("R", "P"):
        require(f"{node} accepts the pre-ACTIVE anyone-can-spend consensus result",
                base.gettxout(node, funding.hash, 0) is None)
    # Remain within the released binary's PoW domain through P's shared cutoff.
    # The U/P activation half starts with PoS at height 111, never with R.
    more_hashes = rpc("R", "generatetodescriptor", 8, descriptor)
    pq.agree(more_hashes[-1], ("R", "P"))
    for height, block_hash in enumerate(more_hashes, 103):
        coinbase = rpc("R", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = (coinbase["txid"], output["n"], round(output["value"] * base.COIN))
                base.stake_heights[coin[:2]] = (height, block_hash)
                cap.POW_COINS.append(coin)
                base.stake_pool.append(coin)
    common.compare("P", ("R",), "released-R-preactive-risk")
    common.finish_row("6a-released-R-preactive-anyone-can-spend",
                      (("R", "R"), ("P", "P")),
                      {"funding_block": fund_block.hash, "spend_block": spend_block.hash,
                       "funding_txid": funding.hash, "spend_txid": spend.hash,
                       "remaining_unprotected_output": [funding.hash, 1]})
    return funding, more_hashes[-1]


def activate_with_u(tip):
    for _ in range(24):
        block = cap.accept(tip, "post-risk-activation", signal=True)
        tip = block.hash
        status = rpc("P", "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"]
        if status == "active":
            pq.deployment("active")
            return tip
    raise RuntimeError("PQ deployment did not activate after the released-R prefix")


def postactive_case(funding):
    spend = base.make_tx([(funding.hash, 1, None)], [(base.COIN - cap.FEE, pq.P2PK)])
    pq.set_witness(spend, 0, [b"garbage"])
    p_pool = rpc("P", "testmempoolaccept", [ToHex(spend)])[0]
    require("P rejects the same garbage witness after ACTIVE",
            not p_pool["allowed"] and pq.ERR_STACK in p_pool.get("reject-reason", ""), repr(p_pool))
    tip, bad = common.reject_and_repair(
        rpc("P", "getbestblockhash"), "same-garbage-spend-after-activation",
        (spend,), pq.ERR_STACK, mandatory=True)
    require("valid P repair restores the previously unprotected PQ output",
            base.gettxout("P", funding.hash, 1) is not None
            and base.gettxout("U", funding.hash, 1) is not None)
    common.compare("P", ("U",), "postactive-risk")
    common.finish_row("6b-U-postactive-rule-tightening",
                      (("U", "U"), ("P", "P")),
                      {"invalid_block": bad, "reject_reason": pq.ERR_STACK,
                       "final_tip": tip,
                       "risk": "pre-ACTIVE outputs remain anyone-can-spend until ACTIVE; use no protected funds before ACTIVE"})


def main():
    if not common.selected("risk"):
        log("SKIP risk rows filtered by PQ_MIXED_POST_CASE")
        return
    common.configure()
    cap.start("P", "P", 2, cap.CAP)
    oldbinary.start("R", ordinal=7)
    pq.add_peer("R", "P")
    pq.peers("start", ("R", "P"))
    funding, tip = release_preactive_case()

    # R cannot cross its stock-regtest PoS cutoff. Stop it cleanly and use the
    # WP1-provenance U build for the PoS/ACTIVE half of exactly the same risk.
    e2e.stop("R")
    base.NODES.pop("R", None)
    oldbinary.shutdown_wine()
    cap.start("U", "U", 1, cap.CAP)
    pq.add_peer("U", "P")
    pq.agree(tip, ("U",))
    require("fresh U syncs the released-R PoW history from P only",
            rpc("U", "getblockcount") == 110)
    tip = activate_with_u(tip)
    require("U and P share the ACTIVE chain", rpc("U", "getbestblockhash") == tip)
    postactive_case(funding)
    pq.peers("end", ("U", "P"))


if __name__ == "__main__":
    common.entrypoint(main)
