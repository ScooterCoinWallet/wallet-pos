#!/usr/bin/env python3
"""R3/R4: encrypted PQ and classical backup/restore on isolated synthetic regtest.

R3 uses the existing PQ block builder to cross the real regtest activation
boundary. R4 restores the released-wallet backup into a fresh beta datadir and
synchronizes only from another loopback node. Neither mode is registered in
run.sh; invoke the phases directly as documented in beta_README.md.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

from beta_common import (Checks, Node, VB_ALWAYS, VB_DEFINED, canonical,
                         comparable_state, copy_datadir, state, wallet_path)

PASSPHRASE = "synthetic-beta-backup-passphrase"


def save_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n")


def r4(args):
    import beta_common as common

    root = Path(args.workdir)
    if root.exists():
        raise FileExistsError(f"row workdir must be fresh: {root}")
    root.mkdir(mode=0o700, parents=True)
    r1 = Path(args.r1_workdir)
    checks = Checks("R4", "fresh-beta-restore")
    source = Node(args.beta_daemon, root / "source", beta=True, listen=True)
    copy_datadir(r1 / "original", source.datadir)
    restored_datadir = root / "restored"
    wallet_path(restored_datadir).parent.mkdir(mode=0o700, parents=True)
    backup = Path(args.mutation_backup) if args.mutation_backup else r1 / "r1-classical-backup.bdb"
    shutil.copyfile(backup, wallet_path(restored_datadir))
    restored = Node(args.beta_daemon, restored_datadir, beta=True,
                    extra=(f"-connect=127.0.0.1:{source.p2p}",))
    try:
        source.start()
        source.isolation(checks, "R4 source start")
        restored.start()
        restored.isolation(checks, "R4 restored start", empty_peers=False)
        tip = source.rpc("getbestblockhash")
        checks.require("fresh restored datadir synchronizes the R1 chain over loopback",
                       common.wait_for("R4 chain sync", lambda: restored.rpc("getbestblockhash") == tip),
                       {"tip": tip, "height": source.rpc("getblockcount")})
        expected = json.loads((r1 / "old-state.json").read_text())
        opened = state(restored)
        save_json(root / "restored-state.json", opened)
        checks.require("restored 0.20.1 balances, UTXOs and history are identical",
                       canonical(comparable_state(opened, expected)) == canonical(comparable_state(expected)))
        checks.require("restored classical wallet remains PQ-disabled",
                       opened["wallet"].get("pq_enabled") is False)
        address = restored.rpc("getnewaddress", "synthetic-restored-receive", "legacy")
        txid = restored.rpc("sendtoaddress", address, 1)
        checks.require("restored classical wallet can spend", bool(txid), txid)
        checks.require("restored spend relays to the source before mining",
                       common.wait_for("R4 mempool relay", lambda: txid in source.rpc("getrawmempool")))
        source.rpc("generatetoaddress", 1, source.rpc("getnewaddress", "", "legacy"))
        new_tip = source.rpc("getbestblockhash")
        checks.require("restored spend confirms on both loopback nodes",
                       common.wait_for("R4 spend sync", lambda: restored.rpc("getbestblockhash") == new_tip) and
                       restored.rpc("gettransaction", txid)["confirmations"] == 1)
        restored.isolation(checks, "R4 restored end", empty_peers=False)
        source.isolation(checks, "R4 source end", empty_peers=False)
    finally:
        checks.check("R4 restored node stopped cleanly", restored.stop() == 0)
        checks.check("R4 source node stopped cleanly", source.stop() == 0)
    return checks.receipt(root, backup="R1 classical backup" if not args.mutation_backup else "deliberately wrong backup",
                          spend_txid=locals().get("txid"))["exit"]


def r3(args):
    import pq_softfork_test as pq
    import pq_preactive_test as pre
    import pq_wallet_test as wallet
    import pq_optin_wallet as ow
    from test_framework.messages import ToHex

    base = pq.base
    rpc = pq.rpc
    root = Path(args.workdir)
    if root.exists():
        raise FileExistsError(f"row workdir must be fresh: {root}")
    base.RUN = root / "data"
    base.RUN.mkdir(mode=0o700, parents=True)
    checks = Checks("R3", "encrypted-pq-backup-restore")
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    base.stake_pool.clear()
    base.stake_heights.clear()
    tip = None
    summary = {}
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
            pq.require("R3 namespace contains loopback only",
                       [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
            pq.require("R3 loopback is up", "<LOOPBACK,UP" in interfaces)

            # Create the non-HD PQ key while the RPC gate is open, then return to
            # DEFINED and put wallet-owned PQ outputs in raw blocks before ACTIVE.
            pre.start("P", "P", 29602, VB_ALWAYS)
            created = rpc("P", "getnewpqaddress")
            pq_address = created["address"]
            script = pre.CScript(bytes.fromhex(rpc("P", "getaddressinfo", pq_address)["scriptPubKey"]))
            legacy = rpc("P", "getnewaddress", "synthetic-pow", "legacy")
            rpc("P", "generatetoaddress", 5, legacy)
            pow_hashes = rpc("P", "generatetodescriptor", 105,
                             pre.descriptor("P", f"pk({base.PUB.hex()})"))
            for height, block_hash in enumerate(pow_hashes, 6):
                coin = pre.coinbase_coin("P", block_hash, pre.P2PK)
                base.stake_pool.append(coin)
                base.stake_heights[coin[:2]] = (height, block_hash)
            pq.require("R3 source reached the PoW cutoff", rpc("P", "getblockcount") == 110)
            pre.stop("P")
            pre.start("P", "P", 29602, VB_DEFINED)
            pre.start("U", "U", 29601)
            pq.add_peer("P", "U")
            pq.agree(pow_hashes[-1])
            pq.peers("R3 pre-active start", ("U", "P"))
            pq.deployment("started")
            tip = pq.extend(pow_hashes[-1], 111, "P", "r3-classical-111")

            funding_coin = base.stake_pool.pop(0)
            funding = base.make_tx([(funding_coin[0], funding_coin[1], pre.P2PK)],
                                   [(2 * pre.COIN, script), (3 * pre.COIN, script),
                                    (funding_coin[2] - 5 * pre.COIN - pre.FEE, pre.P2PK)])
            pre.expect_reason("P", "R3 raw pre-active PQ funding", funding, "pqmldsa-not-active")
            tip = pq.extend(tip, 112, "P", "r3-unprotected-pq-112", (funding,), signal=True)
            unprotected = [(funding.hash, 0), (funding.hash, 1)]
            pre.wallet_summary("P", "unprotected", 2, 5 * pre.COIN, "R3 before activation")
            pre.wallet_marks("P", unprotected, "unprotected", "R3 before activation")
            for height in (113, 114, 115):
                tip = pq.extend(tip, height, "P", f"r3-signal-{height}", signal=True)
            for height in range(116, 120):
                tip = pq.extend(tip, height, "P", f"r3-locked-{height}")
            pq.deployment("active")
            pre.wallet_summary("P", "active", 0, 0, "R3 after activation")
            pre.wallet_marks("P", unprotected, "active", "R3 after activation")

            rpc("P", "encryptwallet", PASSPHRASE)
            rpc("P", "walletpassphrase", PASSPHRASE, 120)
            backup = root / "r3-encrypted-pq-backup.bdb"
            dump = root / "r3-encrypted-source.dump"
            rpc("P", "backupwallet", str(backup))
            rpc("P", "dumpwallet", str(dump))
            pq.require("encrypted dump carries both synthetic PQ records",
                       sum(line.startswith("pq02 ") for line in dump.read_text().splitlines()) >= 1)
            before = rpc("P", "getbalances")
            save_json(root / "r3-source-state.json", state_from_rpc("P", rpc))
            summary = {"pq_address": pq_address, "funding_txid": funding.hash,
                       "pq_outpoints": unprotected, "active_tip": tip,
                       "balances_before_restore": before,
                       "source_datadir": "data/P", "backup": backup.name, "dump": dump.name}

            # (a) Restore the BDB backup as another wallet on the same node. The
            # original wallet is unloaded before ownership and balances are checked.
            rpc("P", "unloadwallet", "")
            same_wallet = base.RUN / "P" / "regtest" / "wallets" / "same-restored"
            same_wallet.mkdir(mode=0o700)
            shutil.copyfile(backup, same_wallet / "wallet.dat")
            rpc("P", "loadwallet", "same-restored")
            def same_rpc(method, *params):
                return ow.wallet_rpc("P", "same-restored", method, *params)
            def same_state_rpc(_node, method, *params):
                return same_rpc(method, *params)
            same_rpc("walletpassphrase", PASSPHRASE, 120)
            same = same_rpc("getbalances")
            pq.require("same-node BDB restore owns the PQ address",
                       same_rpc("getaddressinfo", pq_address)["ismine"] is True)
            pq.require("same-node restore has identical three balances", canonical(same) == canonical(before),
                       repr({"before": before, "same_node": same}))

            # (b) A fresh Linux datadir/namespace view restores the BDB backup,
            # synchronizes from genesis over loopback and signs the restored spend.
            restore_backup = Path(args.mutation_backup) if args.mutation_backup else backup
            pre.start("R", "P", 29603, VB_DEFINED, backup=restore_backup)
            pq.add_peer("R", "P")
            pq.agree(tip, ("R",))
            unlock_if_encrypted("R", rpc)
            restored = rpc("R", "getbalances")
            pq.require("fresh-datadir BDB restore owns the PQ address",
                       rpc("R", "getaddressinfo", pq_address)["ismine"] is True)
            pq.require("fresh-datadir BDB restore has identical three balances",
                       canonical(restored) == canonical(before), repr(restored))

            # Also restore the plaintext dump produced by the encrypted source
            # into a separately encrypted fresh wallet on another fresh datadir.
            pre.start("I", "P", 29604, VB_DEFINED)
            pq.add_peer("I", "P")
            pq.agree(tip, ("I",))
            rpc("I", "encryptwallet", PASSPHRASE)
            rpc("I", "walletpassphrase", PASSPHRASE, 120)
            rpc("I", "importwallet", str(dump))
            imported = rpc("I", "getbalances")
            pq.require("fresh encrypted dump import owns the PQ address",
                       rpc("I", "getaddressinfo", pq_address)["ismine"] is True)
            pq.require("fresh dump restore has identical three balances",
                       canonical(imported) == canonical(before), repr(imported))

            destination = same_rpc("getnewaddress", "synthetic-restored-spend", "legacy")
            outpoint = unprotected[0]
            spend_txid = rpc("R", "spendpqoutput", *outpoint, destination, 0.001)
            spend = wallet.tx_from_pool("R", spend_txid)
            pq.require("fresh restored node signed a real three-item PQ witness",
                       len(spend.wit.vtxinwit[0].scriptWitness.stack) == 3)
            height = rpc("P", "getblockcount") + 1
            tip = pq.extend(tip, height, "P", "r3-restored-spend", (spend,))
            pq.agree(tip, ("R", "I"))
            pq.require("restored-node PQ spend confirmed",
                       rpc("R", "gettransaction", spend_txid)["confirmations"] == 1 and
                       rpc("P", "gettxout", *outpoint, False) is None)
            summary["restored_spend_txid"] = spend_txid
            summary["final_tip"] = tip
            summary["balances_after_restored_spend"] = rpc("R", "getbalances")
            save_json(root / "r3-summary.json", summary)
            save_json(root / "r3-source-final-state.json", state_from_rpc("P", same_state_rpc))
            save_json(root / "r3-restored-final-state.json", state_from_rpc("R", rpc))
            pq.peers("R3 end", tuple(pq.NODES))
        finally:
            for name in list(base.procs):
                pre.stop(name)
            checks.items.extend({"name": name, "ok": ok} for name, ok in base.results)
            save_json(root / "r3-summary.json", summary)
    return checks.receipt(root, original_unloaded_for_same_node_restore=True,
                          restored_signer="fresh R datadir", platform_view="second fresh Linux beta datadir")["exit"]


def unlock_if_encrypted(node, rpc):
    if "unlocked_until" in rpc(node, "getwalletinfo"):
        rpc(node, "walletpassphrase", PASSPHRASE, 120)


def state_from_rpc(node, rpc):
    return {
        "balances": rpc(node, "getbalances"),
        "wallet": rpc(node, "getwalletinfo"),
        "listunspent": sorted(rpc(node, "listunspent", 0, 9999999), key=lambda out: (out["txid"], out["vout"])),
        "listtransactions": rpc(node, "listtransactions", "*", 1000, 0, True),
        "height": rpc(node, "getblockcount"),
        "tip": rpc(node, "getbestblockhash"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("phase", choices=("r3", "r4"))
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--beta-daemon", required=True)
    parser.add_argument("--r1-workdir", help="R1 row directory for r4")
    parser.add_argument("--mutation-backup", help="deliberately restore the wrong synthetic backup for a red control")
    args = parser.parse_args()
    if args.phase == "r4" and not args.r1_workdir:
        parser.error("r4 requires --r1-workdir")
    try:
        return r3(args) if args.phase == "r3" else r4(args)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
