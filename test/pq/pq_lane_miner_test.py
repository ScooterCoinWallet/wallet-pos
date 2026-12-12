#!/usr/bin/env python3
# Exercise class-aware PoW/PoS assembly; normally: PQ_WORKDIR=... python3 -B -u pq_lane_miner_test.py run-01 --profile mldsa65
"""Prove both PQ fee lanes and atomic CPFP selection on isolated synthetic regtest."""

import argparse
import os
import re
import secrets
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pos_softfork_test as base
import pq_cap_test as cap
from test_framework.messages import ToHex
from test_framework.script import CScript

HERE = Path(__file__).resolve().parent
MODE = os.environ.get("PQ_CAP", "weight")
WEIGHT_CAP = 16_000
ALWAYS_ACTIVE = "pqmldsa:-1:-1"
KEY = None
STAKER_PASSPHRASE = None
NATIVE = []
CLASSICAL = []
POW_COINS = []
CAP = {}


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def running():
    return tuple(name for name, process in base.procs.items() if process.poll() is None)


def start_p(ordinal, staking=False, restart=False):
    """Start P without wallet rebroadcast, so restarted scenarios stay isolated."""
    port = 29300 + ordinal
    datadir = base.RUN / "P"
    datadir.mkdir(mode=0o700, exist_ok=restart)
    cfg = {"bin": pq.daemon_for("P"), "cli": pq.cli_for("P"), "p2p": port,
           "rpc": port + 20, "password": secrets.token_hex(24),
           "now": base.last_time, "label": "P"}
    cap.NODES["P"] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", f"-staking={int(staking)}",
        "-wallet=", "-walletbroadcast=0", "-fallbackfee=0.0001", "-debug=net",
        "-debug=validation", "-debug=mempool", "-debug=mempoolrej", "-debug=coinstake",
        f"-vbparams={ALWAYS_ACTIVE}", f"-pqprofile={pq.PROFILE_NAME}",
        f"-pqcap={CAP['mode']}", f"-pqcapweight={CAP['weight_limit']}",
        f"-pqcapcount={CAP['count_limit']}", f"-pqcapwindow={CAP['window']}",
        f"-pqcapwindowmax={CAP['window_max']}",
    ]
    base.log(f"START P loopback p2p={port} rpc={cfg['rpc']} cap={CAP['mode']} staking={int(staking)}")
    with (datadir / "console.log").open("ab") as output:
        base.procs["P"] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs["P"].poll() is not None:
            raise RuntimeError(f"P exited before RPC readiness with {base.procs['P'].returncode}")
        try:
            cap.rpc("P", "getblockcount", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    require("P RPC ready", base.wait_for("P RPC", ready, laps=120, pause=0.25))
    require("P uses the intended always-active deployment",
            cap.rpc("P", "getblockchaininfo")["softforks"].get("pqmldsa") is None)


def restart_p(staking=False):
    cap.stop("P")
    ordinal = cap.NODES["P"]["p2p"] - 29300
    start_p(ordinal, staking=staking, restart=True)
    pq.add_peer("P", "U")
    require("P scenario starts with an empty nonpersistent mempool", not cap.rpc("P", "getrawmempool"))


def pq_spend(coin, fee, output_script=None):
    """One native PQ input and a classical output, signed at the requested fee."""
    tx = base.make_tx([(coin[0], coin[1], None)],
                      [(coin[2] - fee, output_script or pq.P2PK)])
    pq.set_witness(tx, 0, [])
    tx.wit.vtxinwit[0].scriptWitness.stack = KEY.witness(tx, 0, cap.PQ_SCRIPT, coin[2])
    tx.rehash()
    return tx


def pq_parent(previous, fresh_pq, fee, extra_pq=()):
    """A PQ parent with a classical child-output and one or more fresh PQ inputs."""
    pq_coins = [fresh_pq] + list(extra_pq)
    inputs = [(previous[0], previous[1], pq.P2PK)] + [(coin[0], coin[1], None) for coin in pq_coins]
    total = previous[2] + sum(coin[2] for coin in pq_coins)
    tx = base.make_tx(inputs, [(total - fee, pq.P2PK)])
    for index, coin in enumerate(pq_coins, 1):
        pq.set_witness(tx, index, [])
        tx.wit.vtxinwit[index].scriptWitness.stack = KEY.witness(tx, index, cap.PQ_SCRIPT, coin[2])
    tx.rehash()
    return tx


def classical_spend(coin, fee):
    return base.make_tx([(coin[0], coin[1], pq.P2PK)], [(coin[2] - fee, pq.P2PK)])


def weight(tx):
    return 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())


def cap_slots(reference_tx):
    if MODE == "count":
        return CAP["count_limit"]
    slots = CAP["weight_limit"] // weight(reference_tx)
    require("small test cap admits at least two and fewer than four ordinary PQ spends",
            2 <= slots < 4, f"slots={slots} weight={weight(reference_tx)}")
    return slots


def submit(transactions):
    for tx in transactions:
        require("P admits synthetic miner candidate", rpc_send(tx) == tx.hash)


def rpc_send(tx):
    return cap.rpc("P", "sendrawtransaction", ToHex(tx))


def reject_over_cap_package(tx, label):
    reason = "pq-lane-package-too-large"
    data = cap.rpc("P", "testmempoolaccept", [ToHex(tx)])[0]
    require(f"{label} is rejected with {reason}",
            not data["allowed"] and data.get("reject-reason") == reason, repr(data))
    ok, message = base.rpc_try("P", "sendrawtransaction", ToHex(tx))
    require(f"{label} is not admitted for relay",
            not ok and reason in str(message) and tx.hash not in cap.rpc("P", "getrawmempool"))


def template_txids():
    data = cap.rpc("P", "getblocktemplate", {"rules": ["segwit", "pqmldsa"]})
    return {entry["txid"] for entry in data["transactions"]}


def check_lane_selection(label, pq_txs, classical_txs, selected_ids, slots):
    expected_pq = {tx.hash for tx in pq_txs}
    expected_classical = {tx.hash for tx in classical_txs}
    included_pq = expected_pq & selected_ids
    require(f"{label}: PQ lane is filled exactly to its cap",
            len(included_pq) == slots, f"included={len(included_pq)} slots={slots}")
    require(f"{label}: classical lane is not starved by PQ traffic",
            expected_classical <= selected_ids,
            f"missing={sorted(expected_classical - selected_ids)}")
    require(f"{label}: excess PQ remains unselected", len(included_pq) < len(expected_pq))


def generate_and_agree(label, pq_txs, classical_txs, slots):
    desc = cap.rpc("P", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = cap.rpc("P", "generatetodescriptor", 1, desc)
    block_hash = hashes[0]
    data = cap.rpc("P", "getblock", block_hash, 2)
    selected = {tx["txid"] for tx in data["tx"]}
    check_lane_selection(label + " generated block", pq_txs, classical_txs, selected, slots)
    cap.agree(block_hash)
    require(f"{label}: patched and unpatched nodes accept the same generated block",
            cap.rpc("U", "getbestblockhash") == block_hash)
    return block_hash


def pow_lane_case(label, pq_fee, classical_fee, slots):
    restart_p()
    pq_txs = [pq_spend(NATIVE.pop(0), pq_fee) for _ in range(8)]
    classical_txs = [classical_spend(CLASSICAL.pop(0), classical_fee) for _ in range(3)]
    submit(pq_txs + classical_txs)
    mempool = cap.rpc("P", "getrawmempool", True)
    base.log(f"{label}: first PQ mempool entry={mempool[pq_txs[0].hash]}")
    selected = template_txids()
    check_lane_selection(label + " PoW template", pq_txs, classical_txs, selected, slots)
    generate_and_agree(label, pq_txs, classical_txs, slots)


def over_cap_package_case():
    """J1's mempool policy rejects packages that can never fit the block cap."""
    restart_p()
    previous = CLASSICAL.pop(0)
    first = pq_parent(previous, NATIVE.pop(0), 12000,
                      [NATIVE.pop(0) for _ in range(3)])
    if MODE == "weight":
        require("multi-input PQ parent alone exceeds the weight cap",
                weight(first) > CAP["weight_limit"],
                f"weight={weight(first)} cap={CAP['weight_limit']}")
        reject_over_cap_package(first, "over-cap multi-input PQ parent")
        return

    parents = [first]
    submit(parents)
    previous = pq.outpoint(first, 0)
    second = pq_parent(previous, NATIVE.pop(0), 12000)
    parents.append(second)
    submit([second])
    previous = pq.outpoint(second, 0)
    third = pq_parent(previous, NATIVE.pop(0), 12000)
    parents.append(third)
    require("three-entry PQ package exceeds the count cap",
            len(parents) > CAP["count_limit"],
            f"count={len(parents)} cap={CAP['count_limit']}")
    reject_over_cap_package(third, "over-cap PQ ancestor package")


def cpfp_fixture(slots):
    """Build a mempool-admissible package that no longer fits after earlier PQ."""
    earlier = [pq_spend(NATIVE.pop(0), 100_000) for _ in range(slots)]
    previous = CLASSICAL.pop(0)
    parent = pq_parent(previous, NATIVE.pop(0), 12000)
    child = classical_spend(pq.outpoint(parent, 0), 100_000)
    standalone = classical_spend(CLASSICAL.pop(0), 100_000)
    submit(earlier + [parent, child, standalone])

    package_weight = weight(parent) + weight(child)
    if MODE == "weight":
        earlier_weight = sum(weight(tx) for tx in earlier)
        remaining = CAP["weight_limit"] - earlier_weight
        require("CPFP parent and classical child fit the mempool package limit",
                package_weight <= CAP["weight_limit"],
                f"package_weight={package_weight} cap={CAP['weight_limit']}")
        require("higher-feerate PQ leaves insufficient weight for the CPFP parent",
                0 <= remaining < weight(parent),
                f"remaining={remaining} parent={weight(parent)} earlier={earlier_weight}")
        base.log(f"CPFP fixture: earlier={earlier_weight} remaining={remaining} "
                 f"parent={weight(parent)} child={weight(child)} package={package_weight}")
    else:
        require("earlier PQ transactions fill the count cap",
                len(earlier) == CAP["count_limit"])
        require("one-parent CPFP package fits the mempool count limit",
                1 <= CAP["count_limit"])
    return earlier, parent, child, standalone


def check_cpfp_selection(label, selected, earlier, parent, child, standalone):
    require(f"{label}: earlier higher-feerate PQ transactions are selected",
            all(tx.hash in selected for tx in earlier))
    require(f"{label}: PQ parent and classical child are skipped atomically",
            parent.hash not in selected and child.hash not in selected)
    require(f"{label}: independent classical transaction is selected",
            standalone.hash in selected)


def pow_cpfp_case(slots):
    restart_p()
    earlier, parent, child, standalone = cpfp_fixture(slots)
    selected = template_txids()
    check_cpfp_selection("PoW template", selected, earlier, parent, child, standalone)
    desc = cap.rpc("P", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    block_hash = cap.rpc("P", "generatetodescriptor", 1, desc)[0]
    block_txs = {tx["txid"] for tx in cap.rpc("P", "getblock", block_hash, 2)["tx"]}
    check_cpfp_selection("generated PoW block", block_txs, earlier, parent, child, standalone)
    cap.agree(block_hash)
    require("P and U accept the generated atomic-CPFP block",
            cap.rpc("P", "getbestblockhash") == block_hash and
            cap.rpc("U", "getbestblockhash") == block_hash)


def cpfp_case(slots):
    over_cap_package_case()
    pow_cpfp_case(slots)


def find_staker_slot():
    parent = cap.rpc("P", "getbestblockhash")
    now = max(cap.rpc("P", "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in POW_COINS if base.gettxout("P", coin[0], coin[1]) is not None]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            base.last_time = now
            base.set_time(now)
            return
        now += 16
    raise RuntimeError("no synthetic native-staker kernel found")


def prepare_locked_staker():
    """Start the native staker with its synthetic wallet locked."""
    global STAKER_PASSPHRASE
    restart_p()
    if STAKER_PASSPHRASE is None:
        STAKER_PASSPHRASE = secrets.token_hex(24)
        cap.rpc("P", "encryptwallet", STAKER_PASSPHRASE)
    cap.rpc("P", "walletlock")
    find_staker_slot()
    restart_p(staking=True)
    require("native staker starts with its synthetic wallet locked",
            cap.rpc("P", "getwalletinfo").get("unlocked_until", 0) == 0)


def unlock_staker_with_full_mempool(label, expected):
    """Make transaction submission, not the staker's polling race, deterministic."""
    complete = base.wait_for(
        f"{label} complete mempool",
        lambda: expected <= set(cap.rpc("P", "getrawmempool", quiet=True)),
        laps=40, pause=0.1)
    require(f"{label}: all candidates are in P's mempool before staking is unlocked",
            complete, f"expected={len(expected)}")
    cap.rpc("P", "walletpassphrase", STAKER_PASSPHRASE, 300, True)
    base.log(f"{label}: unlocked the synthetic wallet for staking with {len(expected)} candidates present")


def staker_lane_case(label, pq_fee, classical_fee, slots):
    prepare_locked_staker()
    height = cap.rpc("P", "getblockcount")
    pq_txs = [pq_spend(NATIVE.pop(0), pq_fee) for _ in range(8)]
    classical_txs = [classical_spend(CLASSICAL.pop(0), classical_fee) for _ in range(3)]
    submit(pq_txs + classical_txs)
    expected = {tx.hash for tx in pq_txs + classical_txs}
    unlock_staker_with_full_mempool(label, expected)

    found = None
    for poll in range(160):
        current_height = cap.rpc("P", "getblockcount", quiet=True)
        if poll and poll % 8 == 0:
            find_staker_slot()
        if current_height > height:
            for candidate_height in range(height + 1, current_height + 1):
                candidate_hash = cap.rpc("P", "getblockhash", candidate_height)
                data = cap.rpc("P", "getblock", candidate_hash, 2)
                selected = {tx["txid"] for tx in data["tx"]}
                if expected & selected:
                    found = (candidate_hash, selected)
                    break
        if found:
            break
        time.sleep(0.25)
    require(f"{label}: native wallet staker fills a PoS block from both lanes", found is not None)
    block_hash, selected = found
    check_lane_selection(label + " PoS block", pq_txs, classical_txs, selected, slots)
    cap.agree(block_hash)
    require(f"{label}: P and U accept the staker's PoS block",
            cap.rpc("P", "getbestblockhash") == block_hash and
            cap.rpc("U", "getbestblockhash") == block_hash)
    restart_p()


def staker_cpfp_case(slots):
    prepare_locked_staker()
    height = cap.rpc("P", "getblockcount")
    earlier, parent, child, standalone = cpfp_fixture(slots)
    expected = {tx.hash for tx in earlier + [parent, child, standalone]}
    unlock_staker_with_full_mempool("staker CPFP", expected)

    found = None
    for poll in range(160):
        current_height = cap.rpc("P", "getblockcount", quiet=True)
        if poll and poll % 8 == 0:
            find_staker_slot()
        if current_height > height:
            for candidate_height in range(height + 1, current_height + 1):
                candidate_hash = cap.rpc("P", "getblockhash", candidate_height)
                data = cap.rpc("P", "getblock", candidate_hash, 2)
                selected = {tx["txid"] for tx in data["tx"]}
                if expected & selected:
                    found = (candidate_hash, selected)
                    break
        if found:
            break
        time.sleep(0.25)
    require("native wallet staker produces an atomic-CPFP PoS block", found is not None)
    block_hash, selected = found
    check_cpfp_selection("staker PoS block", selected, earlier, parent, child, standalone)
    cap.agree(block_hash)
    require("P and U accept the staker's atomic-CPFP PoS block",
            cap.rpc("P", "getbestblockhash") == block_hash and
            cap.rpc("U", "getbestblockhash") == block_hash)
    restart_p()


def fund_chain():
    global NATIVE, CLASSICAL, POW_COINS
    desc = cap.rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = cap.rpc("U", "generatetodescriptor", 101, desc)
    for height, block_hash in enumerate(hashes, 1):
        coinbase = cap.rpc("U", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = coinbase["txid"], output["n"], round(output["value"] * base.COIN)
                base.stake_heights[coin[:2]] = (height, block_hash)
                POW_COINS.append(coin)
    cap.agree(hashes[-1])
    funding = POW_COINS[0]
    outputs = [(base.COIN, cap.PQ_SCRIPT)] * 48 + [(base.COIN, pq.P2PK)] * 48
    outputs.append((funding[2] - sum(value for value, _ in outputs) - cap.FEE, pq.P2PK))
    fund = base.make_tx([(funding[0], funding[1], pq.P2PK)], outputs)
    require("P accepts always-active PQ funding", rpc_send(fund) == fund.hash)
    cap.rpc("P", "generatetodescriptor", 1, desc)
    cap.agree(cap.rpc("P", "getbestblockhash"))
    NATIVE = [pq.outpoint(fund, index) for index in range(48)]
    CLASSICAL = [pq.outpoint(fund, index) for index in range(48, 96)]
    base.stake_pool = POW_COINS[1:]
    require("PQ and classical funding outputs are visible to both builds",
            all(base.gettxout(node, fund.hash, 0) is not None for node in ("P", "U")))


def main():
    global KEY, CAP
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("miner lane namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    cap.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    KEY = pq.MlDsaKey()
    cap.KEY = KEY
    cap.PQ_SCRIPT = KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    if MODE == "weight":
        CAP = cap.cap_spec("weight", weight=WEIGHT_CAP)
    else:
        CAP = cap.cap_spec("count", count=2, window=24, window_max=48)
    cap.CAP = CAP
    cap.start("U", "U", 1)
    start_p(2)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    cap.rpc("P", "importprivkey", cap.synthetic_wif(), "synthetic-miner-staker", False)
    fund_chain()
    reference = pq_spend(NATIVE[0], 3000)
    slots = cap_slots(reference)

    pow_lane_case("high-PQ/low-classical-fees", 100_000, 300, slots)
    pow_lane_case("low-PQ/high-classical-fees", 3000, 100_000, slots)
    cpfp_case(slots)
    restart_p()
    while cap.rpc("P", "getblockcount") < base.LAST_POW_BLOCK:
        desc = cap.rpc("P", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
        cap.rpc("P", "generatetodescriptor", 1, desc)
    cap.agree(cap.rpc("P", "getbestblockhash"))
    require("chain reached the PoS boundary through accepted PoW blocks",
            cap.rpc("P", "getblockcount") == base.LAST_POW_BLOCK)

    staker_lane_case("staker-high-PQ/low-classical-fees", 100_000, 300, slots)
    staker_lane_case("staker-low-PQ/high-classical-fees", 3000, 100_000, slots)
    staker_cpfp_case(slots)
    pq.peers("end", running())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if MODE not in ("weight", "count"):
        sys.exit("PQ_CAP must be weight or count")
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN identifier")
    base.RUN = Path(os.environ.get("PQ_WORKDIR", HERE)).resolve() / "run" / args.run_id
    base.RUN.mkdir(mode=0o700, parents=True)
    status = 1
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            main()
            status = 0 if all(ok for _, ok in base.results) else 1
        except Exception:
            base.log(traceback.format_exc())
        finally:
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            base.log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            base.log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
