#!/usr/bin/env python3
# Run the PQ cap matrix, normally via: ./run.sh --suite cap --cap weight|count --profile mldsa65 --u U --p P --workdir WORK
"""Prove both PQ block-cap variants at node level on isolated synthetic regtest."""

import argparse
import hashlib
import os
import re
import secrets
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pos_softfork_test as base
from test_framework.messages import (CBlock, COutPoint, CTransaction, CTxIn, CTxOut, ToHex,
                                     hash256, ser_string, ser_uint256, uint256_from_compact)
from test_framework.script import CScript, OP_RETURN

HERE = Path(__file__).resolve().parent
COIN = base.COIN
FEE = 100_000
SMALL_WEIGHT = 10_000
DEFAULT_WEIGHT = 400_000
NODES = base.NODES
rpc = base.rpc
log = base.log
MODE = os.environ.get("PQ_CAP", "weight")

KEY = None
PQ_SCRIPT = None
WRAPPED_SCRIPT = None
NATIVE = []
WRAPPED = []
CLASSICAL = []
POW_COINS = []
CAP = {}


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def cap_spec(mode, weight=DEFAULT_WEIGHT, count=4, window=24, window_max=48):
    return {"mode": mode, "weight_limit": weight, "count_limit": count,
            "window": window, "window_max": window_max}


def start(node, kind, ordinal, settings=None, staking=False, restart=False,
          vbparams="pqmldsa:1:" + str(pq.MAX_TIME), extra_args=()):
    port = 29300 + ordinal
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700, exist_ok=restart)
    previous = NODES.get(node, {}) if restart else {}
    cfg = {"bin": pq.daemon_for(kind), "cli": pq.cli_for(kind), "p2p": port,
           "rpc": port + 20, "password": secrets.token_hex(24),
           "now": base.last_time, "label": kind}
    NODES[node] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", f"-staking={int(staking)}",
        "-wallet=", "-fallbackfee=0.0001", "-debug=net", "-debug=validation",
        "-debug=mempool", "-debug=mempoolrej", "-debug=coinstake",
    ]
    if staking:
        args.append("-walletbroadcast=0")
    args.extend(extra_args)
    if kind == "P":
        selected = settings or CAP
        args.extend([f"-vbparams={vbparams}", f"-pqprofile={pq.PROFILE_NAME}",
                     f"-pqcap={selected['mode']}", f"-pqcapweight={selected['weight_limit']}",
                     f"-pqcapcount={selected['count_limit']}", f"-pqcapwindow={selected['window']}",
                     f"-pqcapwindowmax={selected['window_max']}"])
        # Changing any cap consensus parameter requires the documented rebuild.
        # Ordinary restarts with the same marker remain ordinary restarts.
        if restart and previous.get("cap_settings") != selected and "-reindex=1" not in extra_args:
            args.append("-reindex=1")
        cfg["cap_settings"] = dict(selected)
    shown_mode = selected["mode"] if kind == "P" else "unsupported"
    log(f"START {node} kind={kind} loopback p2p={port} rpc={cfg['rpc']} cap={shown_mode} staking={int(staking)} reindex={int('-reindex=1' in args)}")
    with (datadir / "console.log").open("ab") as output:
        base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs[node].poll() is not None:
            raise RuntimeError(f"{node} exited before RPC readiness with {base.procs[node].returncode}")
        try:
            rpc(node, "getblockcount", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    require(f"{node} RPC ready", base.wait_for(f"{node} RPC", ready, laps=120, pause=0.25))
    if "-reindex=1" in args:
        previous_height = previous.get("height_before_stop", 0)
        require(f"{node} reindex restores the pre-restart height",
                base.wait_for(f"{node} reindex",
                              lambda: rpc(node, "getblockcount", quiet=True) >= previous_height,
                              laps=1200, pause=0.25))
    if kind == "P":
        info = rpc(node, "getblockchaininfo")["softforks"].get("pqmldsa")
        if info is None:
            # RPC hides deployments with an always-active negative timeout.
            require(f"{node} uses the intended always-active PoW deployment",
                    vbparams == "pqmldsa:-1:-1", vbparams)
        else:
            require(f"{node} reports selected cap options",
                    info["pq_cap"] == (settings or CAP), repr(info["pq_cap"]))


def stop(node):
    process = base.procs[node]
    NODES[node]["height_before_stop"] = rpc(node, "getblockcount")
    stopped = False
    if process.poll() is None:
        rpc(node, "stop")
        stopped = True
    code = process.wait(timeout=60)
    del base.procs[node]
    require(f"{node} stopped over RPC with exit 0", stopped and code == 0, f"exit={code}")


def restart_p(settings, staking=False):
    global CAP
    stop("P")
    CAP = settings
    ordinal = NODES["P"]["p2p"] - 29300
    start("P", "P", ordinal, CAP, staking=staking, restart=True)
    pq.add_peer("P", "U")


def retire(node):
    stop(node)
    NODES.pop(node)


def running():
    return tuple(name for name, process in base.procs.items() if process.poll() is None)


def agree(block_hash):
    connected = tuple(name for name in running() if rpc(name, "getconnectioncount", quiet=True) > 0)
    pq.agree(block_hash, connected)


def weight(tx):
    return 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())


def seal(block):
    """Re-seal a synthetic PoS block after an explicit coinbase/coinstake mutation."""
    block.vtx[0].rehash()
    block.vtx[1].rehash()
    block.merkle = base.merkle([tx.sha256 for tx in block.vtx])
    header = (struct.pack("<i", block.version) + ser_uint256(block.prev) + ser_uint256(block.merkle)
              + struct.pack("<III", block.ntime, base.POS_BITS, 0))
    txid, index, _ = block.stake
    stake = ser_uint256(int(txid, 16)) + struct.pack("<I", index)
    block.hash = hash256(header)[::-1].hex()
    signature = base.KEY.sign_ecdsa(hash256(header + stake))
    block.hex = (header + stake + ser_string(signature) + bytes([len(block.vtx)])
                 + b"".join(tx.serialize_with_witness() for tx in block.vtx)).hex()
    return block


def make_block(prev, tag, txs=(), signal=False, kernel=None, extra=None,
               input_overrides=None, coinbase_pq=False, coinstake_pq=False):
    height = base.any_node("getblockheader", prev)["height"] + 1
    for _ in range(12 if kernel is None else 1):
        try:
            block = pq.make_block(prev, height, tag, txs, signal, kernel=kernel,
                                  extra=extra, input_overrides=input_overrides)
            break
        except RuntimeError as error:
            if kernel is not None or str(error) != "no synthetic kernel found":
                raise
    else:
        raise RuntimeError(f"no synthetic kernel found for {tag} after 12 coins")
    if coinbase_pq:
        block.vtx[0].vout.append(CTxOut(0, PQ_SCRIPT))
        seal(block)
    if coinstake_pq:
        # Keep the legacy kernel/output key match and total reward unchanged.
        total = block.vtx[1].vout[1].nValue
        block.vtx[1].vout[1].nValue = 1
        block.vtx[1].vout.append(CTxOut(total - 1, PQ_SCRIPT))
        base.sign_p2pk_input(block.vtx[1], 0, pq.P2PK)
        seal(block)
    return block


def accept(prev, tag, txs=(), signal=False, kernel=None):
    block = make_block(prev, tag, txs, signal, kernel=kernel)
    pq.send_block("P", block)
    agree(block.hash)
    return block


def reject_and_repair(prev, tag, txs, reason, also_reject=(), **block_kwargs):
    """P rejects, U accepts, and upgraded stake extends the last valid tip twice."""
    bad_stake = base.stake_pool.pop(0)
    bad = make_block(prev, tag, txs, kernel=bad_stake, **block_kwargs)
    pq.send_block("P", bad, "invalid", reason)
    for node in also_reject:
        base.deliver_block(node, bad)
        require(f"{node} {bad.tag} is invalid", base.block_status(node, bad.hash) == "invalid")
        debug = (base.RUN / node / "regtest/debug.log").read_text(errors="replace")
        require(f"{node} {bad.tag} reports {reason}",
                any(reason in line and bad.hash in line for line in debug.splitlines()))
    pq.send_block("U", bad)
    require(f"{tag}: U takes anyone-can-spend branch while P keeps valid tip",
            rpc("U", "getbestblockhash") == bad.hash and rpc("P", "getbestblockhash") == prev)
    first = make_block(prev, tag + "-P-repair-1", kernel=bad_stake)
    require(f"{tag}: P staker does not build on the rejected block", first.prev == int(prev, 16))
    pq.send_block("P", first)
    second = make_block(first.hash, tag + "-P-repair-2")
    pq.send_block("P", second)
    agree(second.hash)
    require(f"{tag}: U reorgs to heavier valid P branch", base.block_status("U", bad.hash) == "valid-fork")
    require(f"{tag}: P retains invalid marking", base.block_status("P", bad.hash) == "invalid")
    return second.hash


def signed_spend(coin, form="native", classical=(), extra_pq=(), pad=None,
                 classical_empty_item=False, classical_output=False, dummy=False):
    pq_inputs = [(coin, form)] + list(extra_pq)
    inputs = [(c[0], c[1], None) for c, _ in pq_inputs]
    inputs += [(c[0], c[1], None) for c in classical]
    total = sum(c[2] for c, _ in pq_inputs) + sum(c[2] for c in classical)
    outputs = [(total - FEE, CScript([1]) if classical_output else pq.P2PK)]
    if pad is not None:
        outputs.append((0, CScript([OP_RETURN, bytes([pad & 0xff]) * pad])))
    tx = base.make_tx(inputs, outputs)
    for index, (_, form_name) in enumerate(pq_inputs):
        if form_name == "wrapped":
            tx.vin[index].scriptSig = CScript([bytes(PQ_SCRIPT)])
    tx.rehash()
    pq.set_witness(tx, 0, [])
    for index in range(len(pq_inputs), len(tx.vin)):
        tx.wit.vtxinwit[index].scriptWitness.stack = [b""] if classical_empty_item and index == len(pq_inputs) else []
    for index, (spent, form_name) in enumerate(pq_inputs):
        effective = PQ_SCRIPT
        if dummy:
            stack = [bytes([pq.PROFILE]), KEY.public.raw, bytes(pq.ACTIVE_PROFILE["signature"])]
        else:
            stack = KEY.witness(tx, index, effective, spent[2])
        tx.wit.vtxinwit[index].scriptWitness.stack = stack
    tx.rehash()
    return tx


def output_weight(script):
    return 4 * (8 + len(ser_string(script)))


def target_weight(form, target):
    """Find the input/output shape for an exact-weight mixed transaction."""
    max_inputs = min(len(CLASSICAL), 2500)
    guess = max(0, min(max_inputs, (target - 6000) // 165))
    coin = NATIVE[0] if form == "native" else WRAPPED[0]
    for classical_output in (False, True):
        for empty in (False, True):
            for count in range(max(0, guess - 7), min(max_inputs, guess + 8) + 1):
                classical = CLASSICAL[:count]
                tx = signed_spend(coin, form, classical, classical_empty_item=empty,
                                  classical_output=classical_output, dummy=True)
                base_weight = weight(tx)
                if base_weight == target:
                    return count, None, empty, classical_output
                for pad in range(601):
                    script = CScript([OP_RETURN, bytes([pad & 0xff]) * pad])
                    if base_weight + output_weight(script) == target:
                        return count, pad, empty, classical_output
    raise RuntimeError(f"cannot construct {form} transaction at {target} WU")


def take_target(form, target):
    used, pad, empty, classical_output = target_weight(form, target)
    coin = (NATIVE if form == "native" else WRAPPED).pop(0)
    result = signed_spend(coin, form, CLASSICAL[:used], pad=pad,
                          classical_empty_item=empty, classical_output=classical_output)
    del CLASSICAL[:used]
    require(f"{form} exact fixture is {target} WU", weight(result) == target, f"actual={weight(result)}")
    return result


def funding_only(count, pad):
    transactions = []
    for index in range(count):
        coin = CLASSICAL.pop(0)
        script = PQ_SCRIPT if index % 2 == 0 else WRAPPED_SCRIPT
        tx = base.make_tx([(coin[0], coin[1], None)],
                          [(coin[2] - 1_000, script), (0, CScript([OP_RETURN, bytes([index]) * pad]))])
        transactions.append(tx)
    return transactions


def synthetic_wif():
    payload = bytes([130]) + base.KEY.get_bytes() + b"\x01"
    encoded = payload + hash256(payload)[:4]
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    value = int.from_bytes(encoded, "big")
    text = ""
    while value:
        value, digit = divmod(value, 58)
        text = alphabet[digit] + text
    for byte in encoded:
        if byte:
            break
        text = "1" + text
    return text


def reject_pruned_count_start():
    """A pruned count-mode node must fail before it can serve or validate."""
    datadir = base.RUN / "pruned-count-start"
    datadir.mkdir(mode=0o700)
    args = [str(pq.daemon_for("P")), f"-datadir={datadir}", "-regtest", "-listen=0",
            "-dnsseed=0", "-discover=0", "-prune=1", "-pqcap=count",
            f"-pqprofile={pq.PROFILE_NAME}", "-printtoconsole=1", "-logtimestamps=0"]
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    try:
        output, _ = process.communicate(timeout=20)
        timed_out = False
    except subprocess.TimeoutExpired:
        process.terminate()
        output, _ = process.communicate(timeout=20)
        timed_out = True
    message = ("-prune is incompatible with -pqcap=count because count-mode window "
               "history requires block and undo data after restart.")
    require("pruned count-mode startup exits nonzero with the explicit history error",
            not timed_out and process.returncode != 0 and message in output,
            f"exit={process.returncode} timeout={timed_out}")


def expect_cap_start_failure(node, settings, expected_parts):
    """Start an existing node in the foreground and require a consensus-marker refusal."""
    cfg = NODES[node]
    args = [str(cfg["bin"]), f"-datadir={base.RUN / node}", "-regtest", "-server=1",
            "-listen=0", "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}",
            "-printtoconsole=1", "-logtimestamps=0", "-vbparams=pqmldsa:-1:-1",
            f"-pqprofile={pq.PROFILE_NAME}", f"-pqcap={settings['mode']}",
            f"-pqcapweight={settings['weight_limit']}", f"-pqcapcount={settings['count_limit']}",
            f"-pqcapwindow={settings['window']}", f"-pqcapwindowmax={settings['window_max']}"]
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    base.procs[node] = process
    timed_out = False
    try:
        output, _ = process.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            rpc(node, "stop", quiet=True)
            output, _ = process.communicate(timeout=20)
        except (OSError, base.RPCError, subprocess.TimeoutExpired):
            process.terminate()
            output, _ = process.communicate(timeout=20)
    del base.procs[node]
    require(f"{node} refuses the changed or incomplete PQ consensus marker",
            not timed_out and process.returncode != 0 and all(part in output for part in expected_parts),
            f"exit={process.returncode} timeout={timed_out}")


def cap_marker_case():
    """Cap consensus is locked per datadir; legacy markers require explicit rebuild."""
    node = "marker-P"
    initial = cap_spec("weight", weight=SMALL_WEIGHT)
    changed = cap_spec("weight", weight=SMALL_WEIGHT + 1)
    start(node, "P", 11, initial, vbparams="pqmldsa:-1:-1")
    stop(node)
    expect_cap_start_failure(node, changed, (
        "Regtest PQ cap mismatch:", f"weight={SMALL_WEIGHT}", f"weight={SMALL_WEIGHT + 1}", "-reindex"))

    # The shared restart helper adds -reindex only because the cap changed.
    start(node, "P", 11, changed, restart=True, vbparams="pqmldsa:-1:-1")
    marker = base.RUN / node / "regtest/pq_profile"
    lines = marker.read_text().splitlines()
    require("PQ marker records every cap and deployment consensus parameter", len(lines) == 8 and lines[1:] == [
        "pq_cap_mode=weight", f"pq_cap_weight={SMALL_WEIGHT + 1}", "pq_cap_count=4",
        "pq_cap_window=24", "pq_cap_window_max=48", "pq_mldsa_confirmation_window=4",
        "pq_mldsa_activation_threshold=3"], repr(lines))
    stop(node)

    # A six-line marker from an older build has unknown deployment history.
    # Fail closed rather than silently adopting the currently requested values.
    marker.write_text("\n".join(lines[:6]) + "\n")
    expect_cap_start_failure(node, changed, ("Invalid PQ profile marker", "-reindex"))
    start(node, "P", 11, changed, restart=True, vbparams="pqmldsa:-1:-1", extra_args=("-reindex=1",))
    require("reindex restores a complete marker after legacy-marker recovery",
            len(marker.read_text().splitlines()) == 8)
    stop(node)
    NODES.pop(node)


def make_pow_block(node, prev_hash, coinbase_script):
    """Build and solve a minimal PoW-era block with an explicit coinbase output."""
    previous = rpc(node, "getblockheader", prev_hash)
    height = previous["height"] + 1
    coinbase = CTransaction()
    coinbase.vin.append(CTxIn(COutPoint(0, 0xFFFFFFFF), CScript([height, 0])))
    coinbase.vout.append(CTxOut(0, coinbase_script))
    coinbase.rehash()
    block = CBlock()
    block.nVersion = 0x20000000
    block.hashPrevBlock = int(prev_hash, 16)
    block.nTime = max(base.last_time, previous["time"] + 16)
    block.nBits = base.POS_BITS  # Regtest has fixed PoW/PoS difficulty.
    block.nNonce = 0
    block.vtx = [coinbase]
    block.hashMerkleRoot = block.calc_merkle_root()
    target = uint256_from_compact(block.nBits)
    while True:
        header = block.serialize()[:80]
        digest = hashlib.scrypt(header, salt=header, n=1024, r=1, p=1,
                                dklen=32, maxmem=16 * 1024 * 1024)
        if int.from_bytes(digest, "little") <= target:
            break
        block.nNonce += 1
    block.rehash()
    return block


def early_pow_coinbase_case():
    """Reach the PQ coinbase ban before the legacy PoS empty-coinbase guard."""
    start("pow-U", "U", 9)
    start("pow-P", "P", 10, CAP, vbparams="pqmldsa:-1:-1")
    pq.add_peer("pow-P", "pow-U")
    pq.peers("start", ("pow-P", "pow-U"))
    genesis = rpc("pow-P", "getbestblockhash")
    bad = make_pow_block("pow-P", genesis, PQ_SCRIPT)
    p_result = rpc("pow-P", "submitblock", bad.serialize().hex())
    require("early-active PoW coinbase with native PQ output has its specific P rejection",
            p_result == "bad-pqmldsa-coinbase-output", repr(p_result))
    require("early-active invalid PoW coinbase does not extend P", rpc("pow-P", "getblockcount") == 0)
    u_result = rpc("pow-U", "submitblock", bad.serialize().hex())
    require("U accepts the early PoW coinbase under legacy output semantics",
            u_result is None and rpc("pow-U", "getbestblockhash") == bad.hash, repr(u_result))

    good_first = make_pow_block("pow-P", genesis, CScript([1]))
    require("classical replacement PoW block is accepted by P",
            rpc("pow-P", "submitblock", good_first.serialize().hex()) is None)
    good_second = make_pow_block("pow-P", good_first.hash, CScript([1]))
    require("heavier valid PoW repair block is accepted by P",
            rpc("pow-P", "submitblock", good_second.serialize().hex()) is None)
    pq.agree(good_second.hash, ("pow-P", "pow-U"))
    require("U reorgs from its legacy-accepted PoW coinbase to P's valid branch",
            rpc("pow-U", "getbestblockhash") == good_second.hash)
    pq.peers("end", ("pow-P", "pow-U"))
    retire("pow-P")
    retire("pow-U")


def fund_and_activate():
    global NATIVE, WRAPPED, CLASSICAL, POW_COINS
    desc = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("U", "generatetodescriptor", 110, desc)
    for height, block_hash in enumerate(hashes, 1):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        for output in coinbase["vout"]:
            if output["scriptPubKey"]["hex"] == pq.P2PK.hex():
                coin = coinbase["txid"], output["n"], round(output["value"] * COIN)
                base.stake_heights[coin[:2]] = (height, block_hash)
                POW_COINS.append(coin)
    pq.agree(hashes[-1], ("U", "P"))
    funding = POW_COINS[0]
    base.stake_pool = POW_COINS[1:]
    outputs = [(COIN, PQ_SCRIPT)] * 50 + [(COIN, WRAPPED_SCRIPT)] * 50
    outputs += [(10_000, CScript([1]))] * 9000
    outputs += [(funding[2] - sum(value for value, _ in outputs) - FEE, pq.P2PK)]
    fund = base.make_tx([(funding[0], funding[1], pq.P2PK)], outputs)
    block111 = accept(hashes[-1], "shared-preactive-pq-funding", (fund,))
    NATIVE = [pq.outpoint(fund, index) for index in range(50)]
    WRAPPED = [pq.outpoint(fund, index) for index in range(50, 100)]
    CLASSICAL = [pq.outpoint(fund, index) for index in range(100, 9100)]
    require("shared pre-activation funding is visible to P and U",
            all(base.gettxout(node, fund.hash, 0) is not None for node in ("P", "U")))
    blocks = {111: block111}
    tip = block111.hash
    for height in range(112, 120):
        blocks[height] = accept(tip, f"cap-activation-{height}", signal=height in (112, 113, 114))
        tip = blocks[height].hash
    pq.deployment("active")
    blocks[120] = accept(tip, "first-active-under-cap", (signed_spend(NATIVE.pop(0)),))
    pq.deployment("active")
    return fund, blocks


def reorg_across_activation(blocks):
    # The same shared funding exists on both branches. The delayed branch accepts
    # an over-cap block before ACTIVE; the original branch enforces it on return.
    start("A", "P", 4, CAP)
    pq.add_peer("A", "P")
    pq.agree(blocks[120].hash, ("A",))
    pq.drop_peer("A", "P")
    start("B", "P", 3, CAP)
    pq.add_peer("B", "P")
    pq.agree(blocks[120].hash, ("B",))
    rpc("B", "invalidateblock", blocks[112].hash)
    require("branch builder rewinds to shared pre-activation funding",
            rpc("B", "getbestblockhash") == blocks[111].hash)
    pq.drop_peer("B", "P")
    tip = blocks[111].hash
    for height in range(112, 120):
        block = make_block(tip, f"delayed-activation-{height}", kernel=blocks[height].stake)
        pq.send_block("B", block)
        tip = block.hash
    over = [signed_spend(NATIVE.pop(0)) for _ in range(3)]
    require("activation-boundary fixture exceeds the selected pre-activation cap",
            sum(weight(tx) for tx in over) > SMALL_WEIGHT if MODE == "weight" else len(over) > CAP["count_limit"])
    block = make_block(tip, "over-cap-valid-before-active", over, kernel=blocks[120].stake)
    pq.send_block("B", block)
    tip = block.hash
    block = make_block(tip, "delayed-branch-becomes-active-tip")
    pq.send_block("B", block)
    tip = block.hash
    pq.add_peer("B", "U")
    agree(tip)
    require("P and U reorg to branch where PQ is not ACTIVE", rpc("P", "getbestblockhash") == tip)
    pq.deployment("started")
    retire("B")
    first = make_block(blocks[120].hash, "original-active-return-121")
    pq.send_block("A", first)
    second = make_block(first.hash, "original-active-return-122")
    pq.send_block("A", second)
    tip = second.hash
    pq.add_peer("A", "U")
    agree(tip)
    pq.deployment("active")
    retire("A")
    return tip


def output_and_stake_bans(tip):
    # The legacy PoS empty-coinbase rule runs in AcceptBlock before the PQ cap
    # helper. It already forbids every nonempty PoS coinbase on both builds.
    # The specific PQ coinbase reason is exercised separately on early-active
    # PoW blocks, where that legacy PoS-only guard does not apply.
    coinbase_bad = make_block(tip, f"{MODE}-coinbase-native-pq-output-legacy-guard", coinbase_pq=True)
    for node in ("P", "U"):
        pq.send_block(node, coinbase_bad, "headers-only", "bad-cb-missing")
    require("native PQ coinbase is already forbidden before J1 cap validation on both builds",
            base.block_status("P", coinbase_bad.hash) == "headers-only" and
            base.block_status("U", coinbase_bad.hash) == "headers-only")
    tip = reject_and_repair(tip, f"{MODE}-coinstake-native-pq-output", (),
                            "bad-pqmldsa-coinstake-output", coinstake_pq=True)
    native = NATIVE[0]
    tip = reject_and_repair(tip, f"{MODE}-coinstake-native-pq-input", (),
                            "bad-pqmldsa-coinstake-input", extra=native)
    wrapped = WRAPPED[0]
    tip = reject_and_repair(tip, f"{MODE}-coinstake-wrapped-pq-input", (),
                            "bad-pqmldsa-coinstake-input", extra=wrapped,
                            input_overrides={1: (CScript([bytes(PQ_SCRIPT)]), [])})
    return tip


def weight_suite(blocks):
    global CAP
    restart_p(cap_spec("weight", weight=SMALL_WEIGHT))
    tip = reorg_across_activation(blocks)
    over = [signed_spend(NATIVE.pop(0)) for _ in range(3)]
    tip = reject_and_repair(tip, "weight-active-after-activation-reorg-over", over, "bad-pqcap-weight")

    for form in ("native", "wrapped"):
        exact = take_target(form, SMALL_WEIGHT)
        block = accept(tip, f"weight-{form}-exactly-{SMALL_WEIGHT}", (exact,))
        tip = block.hash
        require(f"weight {form} exact limit is accepted by U and P", rpc("U", "getbestblockhash") == tip)
        too_heavy = take_target(form, SMALL_WEIGHT + 1)
        pq_only = weight(signed_spend((NATIVE if form == "native" else WRAPPED)[0], form))
        require(f"weight {form} mixed whole transaction, not PQ-input subset, crosses limit",
                pq_only <= SMALL_WEIGHT and weight(too_heavy) == SMALL_WEIGHT + 1,
                f"whole={weight(too_heavy)} pq-only-reference={pq_only}")
        tip = reject_and_repair(tip, f"weight-{form}-one-wu-over", (too_heavy,), "bad-pqcap-weight")

    funding = funding_only(12, 500)
    require("weight funding-only block exceeds cap without any PQ input",
            sum(weight(tx) for tx in funding) > SMALL_WEIGHT)
    tip = accept(tip, "weight-funding-only-beyond-cap-accepted", funding).hash
    tip = output_and_stake_bans(tip)

    # Keep all active history valid under every later cap. The small-cap
    # assembler runs before the exact 400,000-WU fixtures; changing to a smaller
    # cap after those fixtures would correctly invalidate them during reindex.
    tip = assembler_case(tip, cap_spec("weight", weight=SMALL_WEIGHT), 5)
    restart_p(cap_spec("weight"))
    exact = take_target("native", DEFAULT_WEIGHT)
    tip = accept(tip, "weight-default-exactly-400000", (exact,)).hash
    too_heavy = take_target("native", DEFAULT_WEIGHT + 1)
    tip = reject_and_repair(tip, "weight-default-400001-rejected", (too_heavy,), "bad-pqcap-weight")
    return tip


def count_suite(blocks):
    global CAP
    CAP = cap_spec("count", count=2, window=3, window_max=4)
    # Activate under N=2. All accepted history also remains valid under N=4.
    restart_p(CAP)
    tip = reorg_across_activation(blocks)
    tip = reject_and_repair(tip, "count-active-after-activation-reorg-over",
                            [signed_spend(NATIVE.pop(0)) for _ in range(3)], "bad-pqcap-count")
    for form in ("native", "wrapped"):
        exact = [signed_spend((NATIVE if form == "native" else WRAPPED).pop(0), form) for _ in range(2)]
        tip = accept(tip, f"count-{form}-exactly-n2", exact).hash
        over = [signed_spend((NATIVE if form == "native" else WRAPPED).pop(0), form) for _ in range(3)]
        tip = reject_and_repair(tip, f"count-{form}-n2-plus-one", over, "bad-pqcap-count")

    funding = funding_only(7, 20)
    tip = accept(tip, "count-funding-only-above-n-accepted", funding).hash
    tip = output_and_stake_bans(tip)

    for height in range(3):
        tip = accept(tip, f"count-window-clear-{height}").hash
    tip = accept(tip, "window-a2", [signed_spend(NATIVE.pop(0)) for _ in range(2)]).hash
    tip = accept(tip, "window-b1", [signed_spend(WRAPPED.pop(0), "wrapped")]).hash
    tip = accept(tip, "window-c1-exactly-x4", [signed_spend(NATIVE.pop(0))]).hash
    tip = accept(tip, "window-d2-exactly-x4", [signed_spend(WRAPPED.pop(0), "wrapped") for _ in range(2)]).hash

    # Unknown branch-local counts are rebuilt from block+undo after this restart.
    restart_p(CAP)
    start("window-P", "P", 6, CAP)
    pq.add_peer("window-P", "P")
    pq.agree(tip, ("window-P",))
    require("fresh window node synced from genesis at mid-window tip",
            rpc("window-P", "getbestblockhash") == tip)
    over = [signed_spend(NATIVE.pop(0)), signed_spend(NATIVE.pop(0))]
    tip = reject_and_repair(tip, "window-restart-and-fresh-x4-plus-one", over,
                            "bad-pqcap-window", also_reject=("window-P",))
    tip = accept(tip, "window-slides-and-accepts-again", [signed_spend(WRAPPED.pop(0), "wrapped") for _ in range(2)]).hash

    # Two heavy blocks on the old branch fill the window. A replacement branch
    # proves that their counts do not leak, including while it is still a side branch.
    tip = accept(tip, "window-reorg-clear-0").hash
    tip = accept(tip, "window-reorg-clear-1").hash
    old_parent = tip
    old_j = accept(tip, "window-old-heavy-j2", [signed_spend(NATIVE.pop(0)) for _ in range(2)])
    old_k = accept(old_j.hash, "window-old-heavy-k2", [signed_spend(NATIVE.pop(0)) for _ in range(2)])
    old_over = [signed_spend(NATIVE.pop(0)) for _ in range(2)]
    reject_and_repair_pending = make_block(old_k.hash, "window-reorg-old-branch-x4-plus-two",
                                           old_over, kernel=base.stake_pool.pop(0))
    pq.send_block("P", reject_and_repair_pending, "invalid", "bad-pqcap-window")
    pq.send_block("U", reject_and_repair_pending)
    require("old heavy branch rejects the next over-window block",
            rpc("P", "getbestblockhash") == old_k.hash and
            rpc("U", "getbestblockhash") == reject_and_repair_pending.hash)

    start("window-B", "P", 3, CAP)
    pq.add_peer("window-B", "P")
    pq.agree(old_k.hash, ("window-B",))
    rpc("window-B", "invalidateblock", old_j.hash)
    require("window branch builder rewinds before disconnected heavy blocks",
            rpc("window-B", "getbestblockhash") == old_parent)
    pq.drop_peer("window-B", "P")
    replacement_j = make_block(old_parent, "window-replacement-j0", kernel=old_j.stake)
    pq.send_block("window-B", replacement_j)
    replacement_spend = [signed_spend(WRAPPED.pop(0), "wrapped") for _ in range(2)]
    replacement_k = make_block(replacement_j.hash, "window-replacement-k2-zero-history",
                               replacement_spend, kernel=old_k.stake)
    pq.send_block("window-B", replacement_k)
    require("replacement branch uses its own zero history before reorg",
            rpc("window-B", "getbestblockhash") == replacement_k.hash)
    replacement_l = make_block(replacement_k.hash, "window-replacement-l0",
                               kernel=reject_and_repair_pending.stake)
    pq.send_block("window-B", replacement_l)
    replacement_m = make_block(replacement_l.hash, "window-replacement-m0")
    pq.send_block("window-B", replacement_m)
    tip = replacement_m.hash
    pq.add_peer("window-B", "U")
    agree(tip)
    require("P and U reorg away from disconnected PQ-heavy branch",
            rpc("P", "getblockheader", old_k.hash)["confirmations"] < 0 and
            rpc("U", "getblockheader", reject_and_repair_pending.hash)["confirmations"] < 0 and
            rpc("P", "getbestblockhash") == tip and rpc("U", "getbestblockhash") == tip)
    retire("window-B")
    tip = accept(tip, "window-after-reorg-matches-winning-only-history",
                 [signed_spend(NATIVE.pop(0)) for _ in range(2)]).hash
    agree(tip)
    retire("window-P")

    tip = assembler_case(tip, CAP, 4)
    for index in range(3):
        tip = accept(tip, f"count-n4-window-clear-{index}").hash
    restart_p(cap_spec("count", count=4, window=3, window_max=4))
    mixed = signed_spend(NATIVE.pop(0), classical=[CLASSICAL.pop(0)],
                         extra_pq=[(WRAPPED.pop(0), "wrapped")])
    exact = [mixed] + [signed_spend(NATIVE.pop(0)) for _ in range(3)]
    require("mixed classical plus two PQ inputs is one count-mode transaction", len(exact) == 4)
    tip = accept(tip, "count-n4-mixed-counts-once-exactly-n4", exact).hash
    over_mixed = signed_spend(NATIVE.pop(0), classical=[CLASSICAL.pop(0)],
                              extra_pq=[(WRAPPED.pop(0), "wrapped")])
    over = [over_mixed] + [signed_spend(NATIVE.pop(0)) for _ in range(4)]
    tip = reject_and_repair(tip, "count-n4-mixed-plus-four-is-five", over, "bad-pqcap-count")
    return tip


def assembler_case(tip, settings, tx_count):
    """The real P wallet staker fills a block from an over-cap PQ mempool."""
    parent = rpc("P", "getbestblockhash")
    height = rpc("P", "getblockcount")
    now = max(rpc("P", "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in POW_COINS if base.gettxout("P", coin[0], coin[1]) is not None]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            break
        now += 16
    else:
        raise RuntimeError("no synthetic native-staker kernel found")
    base.last_time = now
    base.set_time(now)
    restart_p(settings, staking=True)
    require("assembler starts with an empty nonpersistent P mempool", not rpc("P", "getrawmempool"))
    transactions = [signed_spend(NATIVE.pop(0)) for _ in range(tx_count)]
    expected = {tx.hash: tx for tx in transactions}
    for tx in transactions:
        require("P admits assembler PQ transaction", rpc("P", "sendrawtransaction", ToHex(tx)) == tx.hash)
    require("assembler mempool contains more PQ weight/count than one block allows",
            (sum(weight(tx) for tx in transactions) > settings["weight_limit"] if settings["mode"] == "weight"
             else len(transactions) > settings["count_limit"]))

    found = None
    for poll in range(160):
        current_height = rpc("P", "getblockcount", quiet=True)
        if poll and poll % 8 == 0:
            # An initial empty native block can win before RPC submission. Move
            # to another valid synthetic kernel slot instead of waiting forever.
            current_parent = rpc("P", "getbestblockhash")
            current_time = max(rpc("P", "getblockheader", current_parent)["time"], base.last_time) // 16 * 16 + 16
            available = [coin for coin in POW_COINS if base.gettxout("P", coin[0], coin[1]) is not None]
            for _ in range(120):
                if any(base.kernel_ok(current_parent, current_time, coin) for coin in available):
                    break
                current_time += 16
            base.last_time = current_time
            base.set_time(current_time)
        if current_height > height:
            for candidate_height in range(height + 1, current_height + 1):
                candidate_hash = rpc("P", "getblockhash", candidate_height)
                data = rpc("P", "getblock", candidate_hash, 2)
                included = expected.keys() & {tx["txid"] for tx in data["tx"]}
                if included:
                    found = (candidate_hash, data, set(included))
                    break
        if found:
            break
        time.sleep(0.25)
    require("P native staker produced a block containing queued PQ transactions", found is not None)
    block_hash, data, included = found
    included_weight = sum(weight(expected[txid]) for txid in included)
    require("native assembler block is at or under the selected weight/count cap",
            included_weight <= settings["weight_limit"] if settings["mode"] == "weight"
            else len(included) <= settings["count_limit"],
            f"count={len(included)} weight={included_weight}")
    # The wallet may already have staked a descendant. Confirm that the block
    # containing the queued transactions is on both active chains, not that it
    # is still the tip at this later RPC read.
    require("native assembler block was accepted by P and U",
            rpc("P", "getblockheader", block_hash)["confirmations"] > 0 and
            rpc("U", "getblockheader", block_hash)["confirmations"] > 0)
    require("native assembler leaves excess PQ transactions for later blocks", included != set(expected))

    # Stop native production, restore the non-staking node and confirm every
    # remaining transaction in subsequent hand-built, cap-compliant blocks.
    stop("P")
    # RPC is unavailable while stopped; use the last observed process height and
    # blocks to remove every wallet-consumed kernel from the hand-built pool.
    native_height = rpc("U", "getblockcount")
    native_tip = rpc("U", "getbestblockhash")
    native_spent = set()
    for native_height_i in range(height + 1, native_height + 1):
        native_hash = rpc("U", "getblockhash", native_height_i)
        native_data = rpc("U", "getblock", native_hash, 2)
        native_spent.update((vin["txid"], vin["vout"]) for vin in native_data["tx"][1]["vin"])
        included.update(expected.keys() & {tx["txid"] for tx in native_data["tx"]})
    base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in native_spent]
    start("P", "P", NODES["P"]["p2p"] - 29300, settings, restart=True)
    pq.add_peer("P", "U")
    tip = native_tip
    for txid, tx in expected.items():
        if txid not in included:
            require("remaining PQ transaction re-enters P after nonpersistent restart",
                    rpc("P", "sendrawtransaction", ToHex(tx)) == txid)
    remaining = [tx for txid, tx in expected.items() if txid not in included]
    while remaining:
        selected = []
        if settings["mode"] == "weight":
            total = 0
            for tx in remaining:
                if total + weight(tx) <= settings["weight_limit"]:
                    selected.append(tx)
                    total += weight(tx)
        else:
            # Empty hand-built repair history makes N slots available here.
            selected = remaining[:settings["count_limit"]]
        require("later block has at least one remaining PQ transaction", bool(selected))
        tip = accept(tip, "assembler-remaining-pq-confirmed-later", selected).hash
        included.update(tx.hash for tx in selected)
        remaining = [tx for tx in remaining if tx not in selected]
    require("all assembler PQ transactions confirmed without an over-cap block", included == set(expected),
            f"confirmed={len(included)} expected={len(expected)}")
    return tip


def fresh_sync_and_final(tip):
    start("fresh-U", "U", 7)
    start("fresh-P", "P", 8, CAP)
    require("fresh nodes start at synthetic genesis", rpc("fresh-U", "getblockcount") == 0
            and rpc("fresh-P", "getblockcount") == 0)
    pq.add_peer("fresh-U", "U")
    pq.add_peer("fresh-P", "P")
    pq.agree(tip, ("fresh-U", "fresh-P"))
    if MODE == "weight":
        invalid = [take_target("native", DEFAULT_WEIGHT + 1)]
        reason = "bad-pqcap-weight"
    else:
        mixed = signed_spend(NATIVE.pop(0), classical=[CLASSICAL.pop(0)],
                             extra_pq=[(WRAPPED.pop(0), "wrapped")])
        invalid = [mixed] + [signed_spend(NATIVE.pop(0)) for _ in range(4)]
        reason = "bad-pqcap-count"
    reject_and_repair(tip, "fresh-and-original-p-reject-same-current-tip-block", invalid,
                      reason, also_reject=("fresh-P",))
    tip = rpc("P", "getbestblockhash")
    states = {}
    for node in running():
        info = rpc(node, "getblockchaininfo")
        states[node] = (info["blocks"], info["bestblockhash"], info["chainwork"])
        log(f"FINAL {node} height={states[node][0]} tip={states[node][1]} chainwork={states[node][2]}")
    require("all original and fresh nodes agree on height, tip and chainwork", len(set(states.values())) == 1)
    pq.peers("end", running())


def main():
    global KEY, PQ_SCRIPT, WRAPPED_SCRIPT, CAP
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("cap suite namespace has loopback only", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    KEY = pq.MlDsaKey()
    PQ_SCRIPT = KEY.script()
    WRAPPED_SCRIPT = pq.p2sh_script(PQ_SCRIPT)
    if MODE == "weight":
        CAP = cap_spec("weight", weight=int(os.environ.get("PQ_CAP_WEIGHT") or DEFAULT_WEIGHT))
    else:
        CAP = cap_spec("count", count=int(os.environ.get("PQ_CAP_COUNT") or "2"),
                       window=int(os.environ.get("PQ_CAP_WINDOW") or "3"),
                       window_max=int(os.environ.get("PQ_CAP_WINDOW_MAX") or "4"))
    if MODE == "count":
        reject_pruned_count_start()
    cap_marker_case()
    start("U", "U", 1)
    start("P", "P", 2, CAP)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    rpc("P", "importprivkey", synthetic_wif(), "synthetic-cap-staker", False)
    fund, blocks = fund_and_activate()
    tip = weight_suite(blocks) if MODE == "weight" else count_suite(blocks)
    fresh_sync_and_final(tip)
    early_pow_coinbase_case()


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
            log(traceback.format_exc())
        finally:
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
