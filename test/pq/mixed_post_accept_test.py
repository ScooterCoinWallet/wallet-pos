#!/usr/bin/env python3
# Run ACTIVE valid-block, legacy-wallet and U restart/sync rows via run.sh --suite mixed-post.
"""Prove valid PQ blocks and old-wallet interoperability after PQ activation."""

import os
import secrets
import time

import mixed_post_common as common
import pq_softfork_test as pq
import pq_cap_test as cap
import pq_e2e_test as e2e
from test_framework.messages import ToHex

base = common.base
rpc = common.rpc
require = common.require
log = common.log
PASSPHRASE = "synthetic-mixed-post-staking-passphrase"


def mine(tag, transactions=(), signal=False):
    tx_inputs = {(f"{vin.prevout.hash:064x}", vin.prevout.n)
                 for tx in transactions for vin in tx.vin}
    base.stake_pool = [coin for coin in base.stake_pool
                       if coin[:2] not in tx_inputs
                       and base.gettxout("P", coin[0], coin[1]) is not None]
    block = cap.accept(rpc("P", "getbestblockhash"), tag, transactions, signal=signal)
    log(f"ACCEPT-BLOCK tag={tag} height={block.height} hash={block.hash}")
    return block


def activate():
    mine("legacy-pos-111")
    for height in range(112, 120):
        mine(f"activation-{height}", signal=height in (112, 113, 114))
    pq.deployment("active")
    mine("first-active-120")


def fund_pow_and_wallets():
    """Give both wallets mature classical coins and retain synthetic P2PK stake coins."""
    for node in ("U", "P"):
        rpc(node, "importprivkey", cap.synthetic_wif(), "synthetic-mixed-post", False)
    rpc("U", "encryptwallet", PASSPHRASE)
    u_address = rpc("U", "getnewaddress", "synthetic-u-pow", "legacy")
    p_address = rpc("P", "getnewaddress", "synthetic-p-pow", "legacy")
    first = rpc("U", "generatetoaddress", 1, u_address)[0]
    second = rpc("U", "generatetoaddress", 1, p_address)[0]
    descriptor = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("U", "generatetodescriptor", 108, descriptor)
    pq.agree(hashes[-1], ("U", "P"))
    for height, block_hash in enumerate(hashes, 3):
        coinbase = rpc("P", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = (coinbase["txid"], output["n"], round(output["value"] * base.COIN))
                base.stake_heights[coin[:2]] = (height, block_hash)
                cap.POW_COINS.append(coin)
    base.stake_pool = list(cap.POW_COINS)
    require("mixed-post PoW prefix ends at the shared cutoff",
            rpc("U", "getblockcount") == 110 and rpc("P", "getblockcount") == 110)
    rpc("U", "settxfee", 0.0002)
    rpc("P", "settxfee", 0.0002)
    require("both old and new wallets hold mature synthetic coins",
            bool(rpc("U", "listunspent", 1)) and bool(rpc("P", "listunspent", 1)))
    return first, second


def native_wallet_spend():
    common.enable_pq_wallet("P", "post-ACTIVE native wallet")
    created = rpc("P", "getnewpqaddress")
    require("P creates the selected PQ profile after ACTIVE",
            created["pq_profile"] == pq.PROFILE_NAME)
    funding_txid = rpc("U", "sendtoaddress", created["address"], 2)
    funding_tx = e2e.tx_from_node("U", funding_txid)
    mine("u-wallet-to-native-pq", (funding_tx,))

    def protected_coin():
        return any(item["txid"] == funding_txid and item.get("pq_protection") == "active"
                   for item in rpc("P", "listunspent", 1, quiet=True))

    require("P wallet confirms its protected native PQ output",
            base.wait_for("P protected native coin", protected_coin, laps=40, pause=0.25))
    coin = next(item for item in rpc("P", "listunspent", 1)
                if item["txid"] == funding_txid and item.get("pq_protection") == "active")
    destination = rpc("U", "getnewaddress", "synthetic-u-pq-destination", "legacy")
    raw = rpc("P", "createrawtransaction", [{"txid": coin["txid"], "vout": coin["vout"]}],
              {destination: "0.01"})
    funded = rpc("P", "fundrawtransaction", raw,
                 {"pq_inputs": "only", "feeRate": "0.0002", "replaceable": False})
    signed = rpc("P", "signrawtransactionwithwallet", funded["hex"])
    require("native PQ wallet spend signs completely", signed["complete"], repr(signed))
    txid = rpc("P", "sendrawtransaction", signed["hex"])
    tx = e2e.tx_from_hex(signed["hex"])
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    require("native spend has the exact selected-profile witness shape",
            len(stack) == 3 and stack[0] == bytes([pq.PROFILE])
            and len(stack[1]) == pq.ACTIVE_PROFILE["pubkey"]
            and len(stack[2]) == pq.ACTIVE_PROFILE["signature"])
    block = mine("native-pq-to-old-wallet", (tx,))
    require("native PQ spend is confirmed on U and P",
            txid in {entry["txid"] for entry in rpc("U", "getblock", block.hash, 2)["tx"]}
            and rpc("P", "gettransaction", txid)["confirmations"] == 1)
    return funding_txid, txid, block.hash


def wrapped_spend():
    decoded = rpc("U", "decodescript", cap.WRAPPED_SCRIPT.hex())
    address = decoded["addresses"][0]
    funding_txid = rpc("U", "sendtoaddress", address, 2)
    funding_tx = e2e.tx_from_node("U", funding_txid)
    funding_block = mine("u-wallet-to-wrapped-pq", (funding_tx,))
    output_index = next(index for index, out in enumerate(funding_tx.vout)
                        if out.scriptPubKey == cap.WRAPPED_SCRIPT)
    coin = (funding_txid, output_index, funding_tx.vout[output_index].nValue)
    spend = cap.signed_spend(coin, "wrapped")
    block = mine("wrapped-pq-to-classical", (spend,))
    for node in ("U", "P"):
        require(f"{node} confirms the wrapped PQ spend",
                spend.hash in {entry["txid"] for entry in rpc(node, "getblock", block.hash, 2)["tx"]})
        require(f"{node} marks the wrapped input spent", base.gettxout(node, *coin[:2]) is None)
    return funding_txid, spend.hash, funding_block.hash, block.hash


def legacy_wallet_row():
    p_address = rpc("P", "getnewaddress", "synthetic-p-receive", "legacy")
    u_address = rpc("U", "getnewaddress", "synthetic-u-receive", "legacy")
    u_to_p = rpc("U", "sendtoaddress", p_address, 1)
    u_to_u = rpc("U", "sendtoaddress", u_address, 1)
    p_to_u = rpc("P", "sendtoaddress", u_address, 1)
    transactions = [e2e.tx_from_node("U", u_to_p), e2e.tx_from_node("U", u_to_u),
                    e2e.tx_from_node("P", p_to_u)]
    block = mine("legacy-wallets-after-active", transactions)
    for node, txids in (("U", (u_to_p, u_to_u, p_to_u)), ("P", (u_to_p, p_to_u))):
        for txid in txids:
            require(f"{node} wallet confirms {txid}",
                    base.wait_for(f"{node} wallet confirmation", lambda n=node, t=txid:
                                  rpc(n, "gettransaction", t, quiet=True)["confirmations"] == 1,
                                  laps=40, pause=0.25))
    return block.hash, [u_to_p, u_to_u, p_to_u]


def old_wallet_stake():
    """The released-line U wallet produces one real PoS block after ACTIVE."""
    parent = rpc("U", "getbestblockhash")
    height = rpc("U", "getblockcount")
    now = max(rpc("U", "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    wallet_coins = []
    for item in rpc("U", "listunspent", 1):
        transaction = rpc("U", "gettransaction", item["txid"])
        header = rpc("U", "getblockheader", transaction["blockhash"])
        coin = (item["txid"], item["vout"], round(item["amount"] * base.COIN))
        base.stake_heights[coin[:2]] = (header["height"], transaction["blockhash"])
        wallet_coins.append(coin)
    synthetic = [coin for coin in cap.POW_COINS if base.gettxout("U", coin[0], coin[1]) is not None]
    available = synthetic + wallet_coins
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            break
        now += 16
    else:
        raise RuntimeError("no synthetic U-wallet staking kernel found")
    base.last_time = now
    base.set_time(now)
    cap.stop("U")
    cap.start("U", "U", 1, cap.CAP, staking=True, restart=True)
    pq.add_peer("U", "P")
    require("U native staker starts locked", rpc("U", "getwalletinfo").get("unlocked_until", 0) == 0)
    rpc("U", "walletpassphrase", PASSPHRASE, 300, True)
    require("U wallet staker produces a post-ACTIVE PoS block",
            base.wait_for("U native PoS", lambda: rpc("U", "getblockcount", quiet=True) > height,
                          laps=200, pause=0.25))
    rpc("U", "walletlock")
    block_hash = rpc("U", "getbestblockhash")
    data = rpc("U", "getblock", block_hash, 2)
    require("U wallet block extends the shared parent and is PoS",
            data["previousblockhash"] == parent and data["flags"] == "proof-of-stake")
    pq.agree(block_hash, ("U", "P"))
    require("P accepts the real U-wallet staker block", rpc("P", "getbestblockhash") == block_hash)
    spent = {(vin["txid"], vin["vout"]) for vin in data["tx"][1]["vin"]}
    base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in spent]
    cap.stop("U")
    cap.start("U", "U", 1, cap.CAP, restart=True)
    pq.add_peer("U", "P")
    pq.agree(block_hash, ("U", "P"))
    return block_hash


def restart_and_fresh_sync():
    tip = rpc("P", "getbestblockhash")
    cap.stop("U")
    cap.start("U", "U", 1, cap.CAP, restart=True)
    pq.add_peer("U", "P")
    pq.agree(tip, ("U", "P"))
    common.compare("P", ("U",), "plain-U-restart")

    cap.stop("U")
    cap.start("U", "U", 1, cap.CAP, restart=True, extra_args=("-reindex=1",))
    pq.add_peer("U", "P")
    pq.agree(tip, ("U", "P"))
    common.compare("P", ("U",), "reindexed-U")

    cap.start("fresh-U", "U", 7, cap.CAP)
    require("fresh U starts at synthetic genesis", rpc("fresh-U", "getblockcount") == 0)
    pq.add_peer("fresh-U", "P")
    pq.agree(tip, ("fresh-U",))
    peers = rpc("fresh-U", "getpeerinfo")
    require("fresh U synchronized only from the P peer",
            peers and all(peer["addr"] == f"127.0.0.1:{base.NODES['P']['p2p']}" for peer in peers),
            repr(peers))
    common.compare("P", ("U", "fresh-U"), "fresh-U-from-genesis")
    return tip


def main():
    if not common.selected("accept"):
        log("SKIP accept rows filtered by PQ_MIXED_POST_CASE")
        return
    common.configure()
    cap.start("U", "U", 1, cap.CAP)
    cap.start("P", "P", 2, cap.CAP)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    fund_pow_and_wallets()
    activate()
    rpc("U", "walletpassphrase", PASSPHRASE, 3600)

    native = native_wallet_spend()
    wrapped = wrapped_spend()
    common.compare("P", ("U",), "valid-native-and-wrapped")
    common.finish_row("1-valid-pq-blocks", (("U", "U"), ("P", "P")),
                      {"native": native, "wrapped": wrapped})

    wallet_block, payments = legacy_wallet_row()
    staked = old_wallet_stake()
    common.compare("P", ("U",), "legacy-wallets-and-U-stake")
    common.finish_row("2-old-wallets-and-staking", (("U", "U"), ("P", "P")),
                      {"wallet_block": wallet_block, "payments": payments, "U_stake_block": staked})

    final_tip = restart_and_fresh_sync()
    common.finish_row("3-restart-reindex-fresh-sync",
                      (("U", "U"), ("P", "P"), ("fresh-U", "U")), {"final_tip": final_tip})
    pq.peers("end", ("U", "P", "fresh-U"))
    interfaces = __import__("subprocess").check_output(["ip", "-o", "link", "show"], text=True)
    require("mixed-post accept namespace still has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])


if __name__ == "__main__":
    common.entrypoint(main)
