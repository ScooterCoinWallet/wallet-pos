#!/usr/bin/env python3
# Run the PQ wallet and native-staker matrix, normally via: ./run.sh --suite wallet --u U --p P --workdir WORK
"""Exercise PQ wallet operations, backup/restore and native stakers on isolated regtest."""

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
VB = f"pqmldsa:1:{pq.MAX_TIME}"
CORE = ("U", "P")


def start(node, kind, port, staking=False, backup=None, profile=None):
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700, exist_ok=True)
    wallets = datadir / "regtest" / "wallets"
    wallets.mkdir(mode=0o700, parents=True, exist_ok=True)
    if backup:
        shutil.copyfile(backup, wallets / "wallet.dat")
    conf = datadir / "scootercoin.conf"
    cfg = {"bin": pq.daemon_for(kind), "cli": pq.cli_for(kind),
           "p2p": port, "rpc": port + 10, "password": secrets.token_hex(24),
           "now": base.last_time, "label": kind}
    pq.NODES[node] = cfg
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        "-rpcallowip=127.0.0.1", "-rpcbind=127.0.0.1", f"-rpcport={cfg['rpc']}",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", f"-staking={int(staking)}",
        "-wallet=", "-fallbackfee=0.0001", "-debug=coinstake", "-debug=validation",
        "-debug=mempoolrej",
    ]
    if kind == "P":
        args.append(f"-vbparams={VB}")
        args.append(f"-pqprofile={profile or pq.PROFILE_NAME}")
    log(f"START {node} {kind} loopback p2p={port} rpc={cfg['rpc']} staking={int(staking)} "
        f"pqprofile={profile or pq.PROFILE_NAME if kind == 'P' else 'unsupported'}")
    with (datadir / "console.log").open("ab") as output:
        base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs[node].poll() is not None:
            raise RuntimeError(f"{node} exited before RPC readiness with {base.procs[node].returncode}")
        try:
            rpc(node, "getwalletinfo", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    require(f"{node} getwalletinfo exit=0", base.wait_for("wallet RPC", ready, laps=160, pause=0.25))
    if kind == "P":
        pq.enable_pq_wallet(node)


def cli(node, method, *args, expected=0, fields=()):
    result = subprocess.run(
        [str(pq.NODES[node]["cli"]), "-regtest", f"-datadir={base.RUN / node}",
         f"-rpcport={pq.NODES[node]['rpc']}", method, *(str(arg) for arg in args)],
        capture_output=True, text=True, timeout=60, check=False,
    )
    output = result.stdout.strip()
    shown = output
    if fields and result.returncode == 0:
        data = json.loads(output)
        shown = {field: data[field] for field in fields}
    if result.returncode:
        shown = result.stderr.strip().replace("\n", " ")
    require(f"{node} {method} CLI exit={expected}", result.returncode == expected,
            f"actual={result.returncode} result={shown}")
    if expected:
        return shown
    if output.startswith(("{", "[")):
        return json.loads(output)
    return output


def stop(node):
    process = base.procs[node]
    stopped = False
    if process.poll() is None:
        try:
            rpc(node, "stop", quiet=True)
            log(f"STOP {node} RPC exit=0")
            stopped = True
        except (OSError, base.RPCError):
            log(f"STOP {node} RPC exit=1")
            process.terminate()
    try:
        code = process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        code = process.wait(timeout=5)
    del base.procs[node]
    base.check(f"{node} stopped by RPC and exited", stopped and code == 0, f"process exit={code}")


def wallet_stake(node, moment, candidates, pq_outputs=()):
    other = "P" if node == "U" else "U"
    ordinal = pq.NODES[node]["p2p"]
    parent = rpc(node, "getbestblockhash")
    height = rpc(node, "getblockcount")
    timestamp = rpc(node, "getblockheader", parent)["time"]
    now = max(timestamp, base.last_time) // 16 * 16 + 16
    available = [coin for coin in candidates if rpc(node, "gettxout", *coin[:2], False)]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            break
        now += 16
    else:
        raise RuntimeError(f"no test timestamp for {node} wallet kernel")
    base.last_time = now
    base.set_time(now)
    debug = base.RUN / node / "regtest" / "debug.log"
    offset = debug.stat().st_size
    stop(node)
    start(node, node, ordinal, staking=True)
    pq.add_peer(node, other)
    require(f"{node} native staker {moment} produced a block",
            base.wait_for("native PoS", lambda: rpc(node, "getblockcount", quiet=True) > height,
                          laps=150, pause=0.25))
    tip = rpc(node, "getblockhash", height + 1)
    pq.agree(tip)
    block = rpc(node, "getblock", tip, 2)
    inputs = {(vin["txid"], vin["vout"]) for vin in block["tx"][1]["vin"]}
    require(f"{node} {moment} coinstake on both nodes",
            block["flags"] == "proof-of-stake" and bool(inputs) and not (inputs & set(pq_outputs)),
            f"exit=0 height={height + 1} inputs={sorted(inputs)} tip={tip} version={block['versionHex']}")
    stake = block["tx"][1]
    for out in stake["vout"][1:]:
        coin = stake["txid"], out["n"], round(out["value"] * pq.COIN)
        candidates.append(coin)
        base.stake_heights[coin[:2]] = (height + 1, tip)
    with debug.open() as stream:
        stream.seek(offset)
        lines = stream.read()
    require(f"{node} {moment} CreateCoinStake and SignBlock accepted",
            "CreateCoinStake : added kernel" in lines and "CheckStake() : new proof-of-stake block found" in lines and tip in lines)
    if pq_outputs:
        for txid, index in pq_outputs:
            require(f"{node} staker explicitly skipped mature PQ {txid}:{index}",
                    f"Skipping mature PQ wallet output {txid}:{index} for staking" in lines)
    stop(node)
    start(node, node, ordinal)
    pq.add_peer(node, other)
    pq.agree(tip)
    return tip


def tx_from_pool(node, txid):
    from test_framework.messages import CTransaction, FromHex
    tx = FromHex(CTransaction(), rpc(node, "getrawtransaction", txid))
    tx.rehash()
    return tx


def output_in_wallet(node, txid, script):
    tx = rpc(node, "decoderawtransaction", rpc(node, "gettransaction", txid)["hex"])
    return next(out["n"] for out in tx["vout"] if out["scriptPubKey"]["hex"] == script)


def spend(node, txid, index, address):
    result = cli(node, "spendpqoutput", txid, index, address, "0.001")
    tx = tx_from_pool(node, result)
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    expected_lengths = [1, pq.ACTIVE_PROFILE["pubkey"], pq.ACTIVE_PROFILE["signature"]]
    require(f"{node} wallet created the native {pq.PROFILE_NAME} three-item spend",
            tx.hash == result and list(map(len, stack)) == expected_lengths and
            stack[0] == bytes([pq.PROFILE]),
            f"txid={result} witness lengths={list(map(len, stack))} profile={stack[0].hex()}")
    outcome = rpc("U", "testmempoolaccept", [rpc(node, "getrawtransaction", result)])[0]
    require("U uses old relay policy for the PQ spend", not outcome["allowed"], repr(outcome))
    return tx


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("network namespace has only loopback", [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    start("U", "U", 29201)
    start("P", "P", 29202)
    pq.add_peer("P", "U")
    pq.peers("start", CORE)
    require("U does not report the PQ deployment", "pqmldsa" not in rpc("U", "getblockchaininfo")["softforks"])
    pq.deployment("defined")

    rejected = cli("P", "getnewpqaddress", expected=4)
    require("getnewpqaddress refuses to issue anyone-can-spend addresses before ACTIVE",
            "Refusing to create a PQ output before the PQ deployment is ACTIVE: such an output is anyone-can-spend at consensus level" in rejected,
            rejected)

    def descriptor(pub):
        return rpc("U", "getdescriptorinfo", f"pk({pub})")["descriptor"]

    owned = {"U": [], "P": []}
    for height, node in enumerate(("U", "P", "U", "P", "P"), 1):
        legacy = rpc(node, "getnewaddress", "", "legacy")
        pub = rpc(node, "getaddressinfo", legacy)["pubkey"]
        block_hash, = rpc("U", "generatetodescriptor", 1, descriptor(pub))
        cb = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = cb["vout"][0]
        coin = cb["txid"], out["n"], round(out["value"] * pq.COIN)
        owned[node].append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    pow_hashes = rpc("U", "generatetodescriptor", 105, descriptor(base.PUB.hex()))
    for height, block_hash in enumerate(pow_hashes, 6):
        cb = rpc("U", "getblock", block_hash, 2)["tx"][0]
        out = cb["vout"][0]
        coin = cb["txid"], out["n"], round(out["value"] * pq.COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    pq.agree(pow_hashes[-1])

    tip = wallet_stake("U", "before ACTIVE", owned["U"])
    pq.deployment("started")
    require("P pre-ACTIVE refusal left no pending funding on U or P",
            not rpc("P", "getrawmempool") and not rpc("U", "getrawmempool"))
    tip = wallet_stake("P", "before ACTIVE", owned["P"])
    have_signal = bool(rpc("P", "getblock", tip)["version"] & pq.SIGNAL)
    log(f"P native STARTED block signaled PQ: {have_signal}")

    # A legacy split keeps mature fixture kernels available around height 219.
    split_input = base.stake_pool.pop(0)
    split = base.make_tx([(split_input[0], split_input[1], pq.P2PK)], [(8 * pq.COIN, pq.P2PK)] * 16)
    for height in range(113, 120):
        tip = pq.extend(tip, height, "P", f"activation-{height}",
                        (split,) if height == 113 else (), signal=height <= 115 and (height < 115 or not have_signal))
        if height == 113:
            for index in range(len(split.vout)):
                base.stake_heights[(split.hash, index)] = (height, tip)
    pq.deployment("active")

    created = cli("P", "getnewpqaddress")
    address = created["address"]
    require("getnewpqaddress reports the chain's enabled profile and backup warning",
            created["pq_profile"] == pq.PROFILE_NAME and created["backup_required"] is True and
            "not derived from the HD seed" in created["warning"], repr(created))
    info = cli("P", "getaddressinfo", address, fields=("ismine", "scriptPubKey", "witness_version", "pq_profile"))
    old = cli("U", "getaddressinfo", address, fields=("ismine", "scriptPubKey", "witness_version"))
    script = info["scriptPubKey"]
    require("P owns the same v1/32 address that U decodes without ownership",
            info["ismine"] and not old["ismine"] and old["scriptPubKey"] == script and script.startswith("5120") and len(script) == 68)
    require("getaddressinfo reports the stored key profile", info["pq_profile"] == pq.PROFILE_NAME, repr(info))
    cli("U", "getnewpqaddress", expected=89)

    funding = [cli("P", "sendtoaddress", address, amount) for amount in (2, 3, 4)]
    txs = [tx_from_pool("P", txid) for txid in funding]
    tip = pq.extend(tip, 120, "P", "wallet-funding", txs)
    outputs = [(txid, output_in_wallet("P", txid, script)) for txid in funding]
    listed = rpc("P", "listunspent", 1, 9999999, [address])
    require("listunspent reports the stored profile on every PQ output",
            len(listed) == len(outputs) and all(out["pq_profile"] == pq.PROFILE_NAME for out in listed),
            repr([{key: out.get(key) for key in ("txid", "vout", "pq_profile")} for out in listed]))
    for txid, index in outputs:
        cli("P", "gettransaction", txid, fields=("txid", "amount", "confirmations"))
        cli("U", "gettransaction", txid, expected=5)
        for node in CORE:
            out = rpc(node, "gettxout", txid, index, False)
            require(f"{node} funding output {txid}:{index} in validated chain",
                    out and out["scriptPubKey"]["hex"] == script, f"exit=0 confirmations={out['confirmations']}")

    # Run this before any PQ spend: both auxiliary nodes can then validate the
    # same chain even though they enable different profiles.
    start("profile44", "P", 29205, profile="mldsa44")
    pq.add_peer("profile44", "P")
    pq.agree(tip, ("profile44",))
    cross_created = cli("profile44", "getnewpqaddress")
    cross_address = cross_created["address"]
    require("profile44 source key reports ML-DSA-44", cross_created["pq_profile"] == "mldsa44")
    cross_funding = cli("P", "sendtoaddress", cross_address, 1)
    cross_tx = tx_from_pool("P", cross_funding)
    tip = pq.extend(tip, 121, "P", "wallet-cross-profile-funding", (cross_tx,))
    pq.agree(tip, ("profile44",))
    cross_index = output_in_wallet("profile44", cross_funding,
                                   cli("profile44", "getaddressinfo", cross_address)["scriptPubKey"])
    cross_backup = base.RUN / "synthetic-profile44-wallet.bdb"
    cli("profile44", "backupwallet", cross_backup)

    start("profile65", "P", 29206, backup=cross_backup, profile="mldsa65")
    require("profile65 target starts with a separate fresh chain datadir", rpc("profile65", "getblockcount") == 0)
    pq.add_peer("profile65", "P")
    pq.agree(tip, ("profile65",))
    cross_info = cli("profile65", "getaddressinfo", cross_address)
    require("ML-DSA-65 wallet retains restored ML-DSA-44 key profile",
            cross_info["ismine"] and cross_info["pq_profile"] == "mldsa44")
    cross_destination = rpc("U", "getnewaddress", "", "legacy")
    rejected = cli("profile65", "spendpqoutput", cross_funding, cross_index, cross_destination, "0.001", expected=4)
    require("ML-DSA-44 key refuses to sign on an ML-DSA-65 chain",
            "PQ key profile mldsa44 is not enabled on this chain" in rejected, rejected)
    require("disabled-profile refusal leaves the funding output unspent",
            rpc("profile65", "gettxout", cross_funding, cross_index, False) is not None and
            rpc("P", "gettxout", cross_funding, cross_index, False) is not None)
    stop("profile44")
    stop("profile65")
    pq.NODES.pop("profile44")
    pq.NODES.pop("profile65")

    for height in range(122, 220):
        if height == 214:
            base.stake_pool.extend((split.hash, i, 8 * pq.COIN) for i in range(len(split.vout)))
        tip = pq.extend(tip, height, "P", f"maturity-{height}")

    require("PQ candidates are mature for the wallet stake selector",
            all(rpc("P", "gettxout", txid, index, False)["confirmations"] >= 100 for txid, index in outputs))
    tip = wallet_stake("P", "after ACTIVE", owned["P"], outputs)
    pq.deployment("active")
    tip = wallet_stake("U", "after ACTIVE", owned["U"])
    pq.deployment("active")

    dump = base.RUN / "synthetic-dump.txt"
    backup = base.RUN / "synthetic-wallet.bdb"
    cli("P", "dumpwallet", dump, fields=("filename",))
    cli("P", "backupwallet", backup)
    with dump.open() as stream:
        pq_records = [line.split() for line in stream if line.startswith("pq02 ")]
    require("P created both synthetic backups (contents redacted)",
            dump.stat().st_mode & 0o077 == 0 and backup.stat().st_mode & 0o077 == 0 and len(pq_records) == 1)
    require("dumpwallet names the stored PQ profile (contents redacted)",
            len(pq_records[0]) == 4 and pq_records[0][0] == "pq02" and pq_records[0][1] == pq.PROFILE_NAME)

    destination = rpc("U", "getnewaddress", "", "legacy")
    height = 221
    for node, (txid, index) in zip(("P", "restore-dump", "restore-bdb"), outputs):
        if node != "P":
            start(node, "P", 29203 if node == "restore-dump" else 29204,
                  backup=backup if node == "restore-bdb" else None)
            require(f"{node} starts with a new chain datadir", rpc(node, "getblockcount") == 0)
            pq.add_peer(node, "P")
            pq.agree(tip, (node,))
            if node == "restore-dump":
                cli(node, "importwallet", dump)
            restored = cli(node, "getaddressinfo", address, fields=("ismine", "scriptPubKey", "pq_profile"))
            require(f"{node} recovered PQ address, profile and confirmed funding",
                    restored["ismine"] and restored["scriptPubKey"] == script and
                    restored["pq_profile"] == pq.PROFILE_NAME and
                    rpc(node, "gettransaction", txid)["confirmations"] > 0)
        tx = spend(node, txid, index, destination)
        height += 1
        tip = pq.extend(tip, height, "P", f"wallet-spend-{node}", (tx,))
        if node != "P":
            pq.agree(tip, (node,))
        cli(node, "gettransaction", tx.hash, fields=("txid", "amount", "confirmations"))
        received = cli("U", "gettransaction", tx.hash, fields=("txid", "amount", "confirmations"))
        require(f"U wallet shows the confirmed legacy receipt from {node}'s PQ spend",
                received["amount"] > 0 and received["confirmations"] == 1)
        for receiver in CORE:
            require(f"{receiver} marks {txid}:{index} spent", rpc(receiver, "gettxout", txid, index, False) is None)
    pq.agree(tip, tuple(pq.NODES))
    pq.peers("end", pq.NODES)


def on_timeout(signum, frame):
    raise TimeoutError(f"wallet run interrupted by signal {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    run_id = args.run_id
    if not re.fullmatch(r"run-[0-9]+", run_id):
        sys.exit("expected a fresh run-NN")
    signal.signal(signal.SIGTERM, on_timeout)
    workdir = Path(os.environ.get("PQ_WORKDIR", pq.HERE)).resolve()
    base.RUN = workdir / "run" / run_id
    base.RUN.mkdir(mode=0o700, parents=True)
    status = 1
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            main()
            status = 0
        except Exception:
            log(traceback.format_exc())
        finally:
            for name in list(base.procs):
                stop(name)
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
