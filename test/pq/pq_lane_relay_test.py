#!/usr/bin/env python3
# Run PQ per-peer relay policy, normally via: ./run.sh --suite lanes --profile mldsa65 --u U --p P --workdir WORK
"""Exercise PQ byte budgets, pre-signature ordering, classical relay and PQ announcement fees."""

import argparse
import os
import re
import secrets
import struct
import subprocess
import sys
import time
import traceback
from decimal import Decimal
from io import BytesIO
from pathlib import Path

import pq_cap_test as cap
import pq_lane_mempool_test as lane
import pq_softfork_test as pq
import pos_softfork_test as base
from test_framework.messages import ToHex, deser_compact_size

HERE = Path(__file__).resolve().parent
NODES = base.NODES
COIN = base.COIN


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def selected_cap():
    selected = dict(lane.DEFAULT_CAP)
    if cap.MODE == "count":
        # Match the mempool lane's rolling-window-safe count configuration.
        selected = dict(selected, mode="count", window=24, window_max=48)
    return selected


def require_selected_cap(node, selected):
    active = base.rpc(node, "getblockchaininfo")["softforks"]["pqmldsa"]["pq_cap"]
    require(f"{node} uses the selected {cap.MODE} cap mode",
            active["mode"] == cap.MODE == selected["mode"], repr(active))


def start_receiver(ordinal, burst, rate):
    port = 29300 + ordinal
    datadir = base.RUN / "Q"
    datadir.mkdir(mode=0o700)
    cfg = {"bin": pq.daemon_for("P"), "cli": pq.cli_for("P"), "p2p": port,
           "rpc": port + 20, "password": secrets.token_hex(24),
           "now": base.last_time, "label": "P"}
    NODES["Q"] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    selected = selected_cap()
    if selected["mode"] == "weight":
        # Keep a one-input parent and its one-input orphan child admissible as
        # a package while a three-input invalid-signature spend exercises the cap.
        selected["weight_limit"] = 12_000 if pq.PROFILE_NAME == "mldsa65" else 9_000
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", "-staking=0", "-maxmempool=5",
        "-wallet=", "-walletbroadcast=0", "-fallbackfee=0.0001", "-peerbloomfilters=1",
        "-debug=net", "-debug=validation", "-debug=mempool", "-debug=mempoolrej",
        f"-vbparams=pqmldsa:1:{pq.MAX_TIME}", f"-pqprofile={pq.PROFILE_NAME}",
        f"-pqcap={selected['mode']}", f"-pqcapweight={selected['weight_limit']}",
        f"-pqcapcount={selected['count_limit']}", f"-pqcapwindow={selected['window']}",
        f"-pqcapwindowmax={selected['window_max']}", "-maxpqmempool=1",
        f"-pqrelaybytespersec={rate}", f"-pqrelayburst={burst}",
    ]
    base.log(f"START Q patched receiver loopback p2p={port} burst={burst} rate={rate}")
    with (datadir / "console.log").open("ab") as output:
        base.procs["Q"] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs["Q"].poll() is not None:
            raise RuntimeError(f"Q exited before RPC readiness with {base.procs['Q'].returncode}")
        try:
            base.rpc("Q", "getblockcount", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    require("Q RPC ready", base.wait_for("Q RPC", ready, laps=120, pause=0.25))
    require_selected_cap("Q", selected)
    return selected


def ping(peer):
    nonce = struct.pack("<Q", secrets.randbits(64))
    peer.send("ping", nonce)
    while True:
        command, payload = peer.recv()
        if command == "ping":
            peer.send("pong", payload)
        elif command == "pong" and payload == nonce:
            return


def wait_for_token_refill(rate, required_bytes):
    """Wait for new steady-clock tokens, including a scheduling margin."""
    if required_bytes <= 0 or rate <= 0:
        raise ValueError("invalid relay token refill request")
    time.sleep(required_bytes / rate + 0.2)


def wait_for_bucket_refill(burst, rate, required_bytes=None):
    """Refill from an empty bucket, independently of mocktime and earlier laps."""
    required = burst if required_bytes is None else required_bytes
    if not 0 < required <= burst or rate <= 0:
        raise ValueError("invalid relay bucket refill request")
    # The node refills on its steady clock. Derive the wait from the exact burst
    # and rate passed to it, with a small margin for scheduling overhead.
    wait_for_token_refill(rate, required)


def wait_relayed(transactions, label):
    expected = {tx.hash for tx in transactions}

    def arrived():
        return expected <= set(base.rpc("P", "getrawmempool", quiet=True))

    for _ in range(120):
        if arrived():
            require(label, True)
            return
        base.last_time += 1
        base.set_time(base.last_time)
        time.sleep(0.25)
    require(label, False, f"missing={sorted(expected - set(base.rpc('P', 'getrawmempool')))}")


def inv_hashes(payload):
    stream = BytesIO(payload)
    count = deser_compact_size(stream)
    result = []
    for _ in range(count):
        inv_type = struct.unpack("<I", stream.read(4))[0]
        txid = stream.read(32)[::-1].hex()
        if inv_type & 0xffff == 1:
            result.append(txid)
    return result


def collect_announcements(observer, classical_hash):
    announced = set()
    classical_seen_laps = 0
    observer.sock.settimeout(0.2)
    for _ in range(100):
        try:
            command, payload = observer.recv()
            if command == "inv":
                announced.update(inv_hashes(payload))
            elif command == "ping":
                observer.send("pong", payload)
        except (TimeoutError, OSError):
            pass
        if classical_hash in announced:
            classical_seen_laps += 1
        if classical_seen_laps >= 12:
            break
        base.last_time += 1
        base.set_time(base.last_time)
        time.sleep(0.1)
    return announced


def announcement_case(observer, low_pq, classical):
    try:
        # No mempool request: this inventory must come from trickle relay.
        trickled = collect_announcements(observer, classical.hash)
        require("trickle announces the classical transaction at the same feerate", classical.hash in trickled,
                f"classical={classical.hash} announced={len(trickled)}")
        require("trickle filters the PQ transaction below the rolling PQ lane fee", low_pq not in trickled,
                f"low_pq={low_pq} announced={len(trickled)}")

        observer.send("mempool", b"")
        bip35 = collect_announcements(observer, classical.hash)
        require("BIP35 announces the classical transaction at the same feerate", classical.hash in bip35,
                f"classical={classical.hash} announced={len(bip35)}")
        require("BIP35 filters the PQ transaction below the rolling PQ lane fee", low_pq not in bip35,
                f"low_pq={low_pq} announced={len(bip35)}")
    finally:
        observer.close()


def orphan_reprocess_case(sender, serialized_size, burst, rate):
    # Refill enough budget for one parent and one PQ orphan, even from empty.
    wait_for_bucket_refill(burst, rate, required_bytes=2 * serialized_size)
    parent = lane.lane_tx([cap.NATIVE.pop(0)], fee=30000)
    child = lane.lane_tx([pq.outpoint(parent, 0)], fee=30000)
    require("orphan parent and child use the budgeted transaction size",
            len(parent.serialize_with_witness()) == serialized_size
            and len(child.serialize_with_witness()) == serialized_size)
    debug_start = (base.RUN / "Q/regtest/debug.log").stat().st_size

    sender.send("tx", child.serialize_with_witness())
    ping(sender)
    debug = base.debug_tail("Q", debug_start)[1]
    require("missing-input PQ child is stored as an orphan without a relay charge",
            child.hash not in base.rpc("Q", "getrawmempool")
            and debug.count("PQ relay bytes charged:") == 0
            and debug.count("PQ relay policy passed:") == 0, debug)

    sender.send("tx", parent.serialize_with_witness())
    ping(sender)
    debug = base.debug_tail("Q", debug_start)[1]
    require("parent acceptance reprocesses the PQ orphan into the mempool",
            all(tx.hash in base.rpc("Q", "getrawmempool") for tx in (parent, child)))
    require("orphan reprocessing charges the parent and child exactly once each",
            debug.count("PQ relay bytes charged:") == 2
            and debug.count("PQ relay policy passed:") == 2, debug)
    wait_relayed([parent, child], "reprocessed PQ orphan and its parent relay to P")


def fee_rate_sat_kvb(entry):
    amount = Decimal(str(entry["fees"]["base"])) * COIN
    return amount * 1000 / Decimal(entry["vsize"])


def announcement_setup():
    observer = base.Peer("Q")
    try:
        observer.send("filterclear", b"")
        observer.send("feefilter", struct.pack("<Q", 0))
        ping(observer)
        # Connect before filling the lane so every survivor is also a candidate
        # in this observer's trickle inventory, not only in a BIP35 response.
        # Freeze mocktime so no early trickle announces a candidate before the
        # rolling PQ floor has risen above it.
        for node in ("U", "P", "Q"):
            base.rpc(node, "setmocktime", 1)
        for index in range(240):
            tx = lane.lane_tx([cap.NATIVE.pop(0)], fee=5000 + index * 10)
            require(f"local RPC PQ lane filler {index}", base.rpc("Q", "sendrawtransaction", ToHex(tx)) == tx.hash)
        info = base.rpc("Q", "getmempoolinfo")["pq"]
        rolling = Decimal(str(info["pqmempoolminfee"])) * COIN
        require("PQ filler raises the independent rolling fee above its static floor",
                rolling > Decimal(str(info["pqminrelaytxfee"])) * COIN, repr(info))
        verbose = base.rpc("Q", "getrawmempool", True)
        candidates = [(txid, entry) for txid, entry in verbose.items()
                      if entry["pqclass"] and fee_rate_sat_kvb(entry) < rolling]
        require("a retained PQ entry lies below the new rolling fee", bool(candidates))
        low_txid, low_entry = min(candidates, key=lambda item: fee_rate_sat_kvb(item[1]))

        low_fee = int(Decimal(str(low_entry["fees"]["base"])) * COIN)
        coin = cap.CLASSICAL.pop(0)
        probe = lane.classical_tx(coin, fee=500)
        classical_vsize = (cap.weight(probe) + 3) // 4
        classical_fee = max(1, low_fee * classical_vsize // low_entry["vsize"])
        classical = lane.classical_tx(coin, fee=classical_fee)
        require("matched-fee classical transaction enters Q", base.rpc("Q", "sendrawtransaction", ToHex(classical)) == classical.hash)
        classical_entry = base.rpc("Q", "getrawmempool", True)[classical.hash]
        require("classical and low PQ survivor have equal feerates within one sat/vB rounding",
                abs(fee_rate_sat_kvb(classical_entry) - fee_rate_sat_kvb(low_entry)) < 1000,
                f"classical={fee_rate_sat_kvb(classical_entry)} pq={fee_rate_sat_kvb(low_entry)}")
        require("both announcement probes are above the peer zero filter and classical remains below PQ rolling",
                fee_rate_sat_kvb(low_entry) > 0 and fee_rate_sat_kvb(classical_entry) < rolling)
        base.set_time(base.last_time)
        announcement_case(observer, low_txid, classical)
    finally:
        observer.close()


def require_rejection_before_scripts(debug, reason, label, expected_relay_charges=0):
    require(f"{label} reports {reason}", reason in debug, debug)
    require(f"{label} never reaches the ML-DSA policy-script boundary",
            "PQ relay policy passed:" not in debug, debug)
    require(f"{label} has the expected peer relay charge count",
            debug.count("PQ relay bytes charged:") == expected_relay_charges, debug)


def precheck_ordering_case(sender, receiver_cap, burst, rate):
    """Raw-peer proof for fee and package ordering in both cap modes."""
    # Start from a full bucket regardless of how many laps earlier relays took.
    # Count mode charges three serialized-size transactions before its final
    # probe; that probe's classical output makes it one byte larger, so the
    # derived one-byte refill below is part of the case rather than incidental
    # signing or RPC delay.
    wait_for_bucket_refill(burst, rate)
    base.log(f"ORDERING selected cap mode={receiver_cap['mode']} profile={pq.PROFILE_NAME}")

    low_fee = lane.lane_tx([cap.NATIVE.pop(0)], fee=0, valid=False, output=pq.P2PK)
    debug_start = (base.RUN / "Q/regtest/debug.log").stat().st_size
    sender.send("tx", low_fee.serialize_with_witness())
    ping(sender)
    debug = base.debug_tail("Q", debug_start)[1]
    require_rejection_before_scripts(debug, "pq-mempool-min-fee-not-met",
                                     "invalid-signature zero-fee PQ spend")

    accepted = 0
    count_charged_bytes = 0
    if receiver_cap["mode"] == "weight":
        over_cap = lane.lane_tx([cap.NATIVE.pop(0), cap.NATIVE.pop(0), cap.NATIVE.pop(0)],
                                fee=20_000, valid=False, output=pq.P2PK)
        require("three-input invalid PQ spend exceeds the receiver's small weight cap",
                cap.weight(over_cap) > receiver_cap["weight_limit"],
                f"weight={cap.weight(over_cap)} cap={receiver_cap['weight_limit']}")
        debug_start = (base.RUN / "Q/regtest/debug.log").stat().st_size
        sender.send("tx", over_cap.serialize_with_witness())
        ping(sender)
        debug = base.debug_tail("Q", debug_start)[1]
        require_rejection_before_scripts(debug, "pq-lane-package-too-large",
                                         "over-cap invalid-signature PQ spend",
                                         expected_relay_charges=1)
    else:
        parent = lane.lane_tx([cap.NATIVE.pop(0)], fee=20_000)
        sender.send("tx", parent.serialize_with_witness())
        ping(sender)
        require("count-ordering parent enters Q", parent.hash in base.rpc("Q", "getrawmempool"))
        child = lane.lane_tx([pq.outpoint(parent, 0)], fee=20_000)
        sender.send("tx", child.serialize_with_witness())
        ping(sender)
        require("count-ordering second package member enters Q", child.hash in base.rpc("Q", "getrawmempool"))
        accepted += 2
        count_charged_bytes = len(parent.serialize_with_witness()) + len(child.serialize_with_witness())

        over_cap = lane.lane_tx([pq.outpoint(child, 0)], fee=20_000, valid=False)
        count_charged_bytes += len(over_cap.serialize_with_witness())
        debug_start = (base.RUN / "Q/regtest/debug.log").stat().st_size
        sender.send("tx", over_cap.serialize_with_witness())
        ping(sender)
        debug = base.debug_tail("Q", debug_start)[1]
        require_rejection_before_scripts(debug, "pq-lane-package-too-large",
                                         "third invalid-signature PQ package member",
                                         expected_relay_charges=1)

    # This accepted transaction closes the counter interval across both rejected
    # cases: any hidden verification by either rejection would make a delta > 2.
    final = lane.lane_tx([cap.NATIVE.pop(0)], fee=20_000, output=pq.P2PK)
    if receiver_cap["mode"] == "count":
        final_bytes = len(final.serialize_with_witness())
        required_bytes = count_charged_bytes + final_bytes - burst
        require("count-ordering budget has the expected one-byte deficit", required_bytes == 1,
                f"charged={count_charged_bytes} final={final_bytes} burst={burst}")
        base.log(f"ORDERING count budget profile={pq.PROFILE_NAME} burst={burst} "
                 f"charged={count_charged_bytes} final={final_bytes} deficit={required_bytes} "
                 f"rate={rate} wait={required_bytes / rate + 0.2:.6f}s")
        wait_for_token_refill(rate, required_bytes)
    sender.send("tx", final.serialize_with_witness())
    ping(sender)
    require("valid PQ probe after cheap-check rejections enters Q",
            final.hash in base.rpc("Q", "getrawmempool"))
    accepted += 1
    return accepted


def require_accepted_verification_counts(debug, expected):
    counters = [int(match.group(1)) for match in
                re.finditer(r"PQ relay policy passed:.*mldsa-verifications-before=(\d+)", debug)]
    require("every accepted raw PQ spend has a pre-script counter sample",
            len(counters) == expected, f"samples={counters} expected={expected}")
    # ATMP performs one ML-DSA library call in PolicyScriptChecks and one in
    # ConsensusScriptChecks. Rejections interleaved between these accepted
    # one-input spends contribute zero, so every adjacent delta must be exactly 2.
    deltas = [later - earlier for earlier, later in zip(counters, counters[1:])]
    require("accepted one-input PQ spends verify exactly twice and rejections verify zero times",
            len(deltas) >= 2 and all(delta == 2 for delta in deltas),
            f"counters={counters} deltas={deltas}")


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("relay suite namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    cap.CAP = selected_cap()
    lane.start("U", "U", 1)
    lane.start("P", "P", 2)
    require_selected_cap("P", cap.CAP)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    base.rpc("P", "importprivkey", cap.synthetic_wif(), "synthetic-relay-staker", False)
    fund, _ = cap.fund_and_activate()
    tip = lane.fund_more_pq(fund, base.rpc("P", "getbestblockhash"), count=350, classical_count=50)

    sample = lane.lane_tx([cap.NATIVE[0]], fee=20000)
    serialized_size = len(sample.serialize_with_witness())
    accepted_in_burst = 4
    burst = accepted_in_burst * serialized_size
    rate = serialized_size
    receiver_cap = start_receiver(3, burst, rate)
    pq.add_peer("Q", "P")
    pq.agree(tip, ("P", "Q"))
    pq.peers("start", ("U", "P", "Q"))

    sender = base.Peer("Q")
    raw_peers = [sender]
    try:
        pq_transactions = [lane.lane_tx([cap.NATIVE.pop(0)], fee=20000 + index * 1000)
                           for index in range(8)]
        require("all burst PQ transactions have the budgeted serialized size",
                all(len(tx.serialize_with_witness()) == serialized_size for tx in pq_transactions))
        classical = [lane.classical_tx(cap.CLASSICAL.pop(0), fee=1000 + index * 100)
                     for index in range(6)]
        debug_start = (base.RUN / "Q/regtest/debug.log").stat().st_size
        for index in range(8):
            sender.send("tx", pq_transactions[index].serialize_with_witness())
            if index < len(classical):
                sender.send("tx", classical[index].serialize_with_witness())
        ping(sender)

        q_pool = set(base.rpc("Q", "getrawmempool"))
        accepted = pq_transactions[:accepted_in_burst]
        overflow = pq_transactions[accepted_in_burst:]
        debug = base.debug_tail("Q", debug_start)[1]
        require("only within-budget PQ transactions reach ML-DSA script checks",
                debug.count("PQ relay policy passed:") == accepted_in_burst,
                f"policy-lines={debug.count('PQ relay policy passed:')}")
        require("receiver accepts exactly the PQ bytes in the peer burst",
                all(tx.hash in q_pool for tx in accepted) and all(tx.hash not in q_pool for tx in overflow),
                f"pool={len(q_pool)}")
        require("all classical transactions in the same burst arrive", all(tx.hash in q_pool for tx in classical))
        require("every PQ overflow is rejected for the byte budget before scripts",
                debug.count("pq-relay-byte-budget") == len(overflow),
                f"budget-lines={debug.count('pq-relay-byte-budget')}")
        sender_port = sender.sock.getsockname()[1]
        require("honest PQ overflow does not disconnect or ban the sender",
                any(peer["addr"] == f"127.0.0.1:{sender_port}" for peer in base.rpc("Q", "getpeerinfo")))
        wait_relayed(accepted + classical, "accepted PQ and every classical burst transaction relay to P")

        wait_for_bucket_refill(burst, rate)
        for tx in overflow:
            sender.send("tx", tx.serialize_with_witness())
        ping(sender)
        require("after token refill every remaining PQ transaction is accepted",
                all(tx.hash in base.rpc("Q", "getrawmempool") for tx in overflow))
        debug = base.debug_tail("Q", debug_start)[1]
        require("refilled overflow reaches script checks only when resent",
                debug.count("PQ relay policy passed:") == len(pq_transactions),
                f"policy-lines={debug.count('PQ relay policy passed:')}")
        wait_relayed(overflow, "refilled PQ transactions relay to P")

        orphan_reprocess_case(sender, serialized_size, burst, rate)
        ordering_accepted = precheck_ordering_case(sender, receiver_cap, burst, rate)
        debug = base.debug_tail("Q", debug_start)[1]
        # Eight burst/refill accepts, two orphan accepts, and this case's valid
        # probes all have exactly one PQ input.
        require_accepted_verification_counts(debug, 10 + ordering_accepted)
        announcement_setup()
        pq.peers("end", ("U", "P", "Q"))
    finally:
        for peer in raw_peers:
            peer.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if cap.MODE not in ("weight", "count"):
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
