#!/usr/bin/env python3
# Run the PQ encrypted-keystore matrix directly with the same run-01 --profile arguments as the other wallet suites.
"""Exercise encrypted PQ keys, lock/unlock, ACTIVE gating, and isolated backup/restore."""

import argparse
import os
import re
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pq_wallet_test as wallet

base = pq.base
rpc = pq.rpc
require = pq.require
log = pq.log
VB = f"pqmldsa:1:{pq.MAX_TIME}"
PASSPHRASE = "synthetic-pq-keystore-passphrase"
NEW_PASSPHRASE = "synthetic-pq-keystore-new-passphrase"
ACTIVE_REFUSAL = (
    "Refusing to create a PQ output before the PQ deployment is ACTIVE: "
    "such an output is anyone-can-spend at consensus level"
)


def rpc_error(node, code, method, *params):
    try:
        result = rpc(node, method, *params, quiet=True)
    except base.RPCError as error:
        require(f"{node} {method} returns RPC code {code}", error.code == code,
                f"actual={error.code} message={error.message!r}")
        return error.message
    require(f"{node} {method} is refused with RPC code {code}", False, repr(result))
    return ""


def read_pq_dump(path):
    records = {}
    with path.open() as stream:
        for line in stream:
            if not line.startswith("pq02 "):
                continue
            fields = line.split()
            require("encrypted dump uses pq02 profile records", len(fields) == 4)
            require("dump profile matches the selected chain profile", fields[1] == pq.PROFILE_NAME)
            records[fields[2]] = bytes.fromhex(fields[3])
    return records


def wallet_file(node):
    return base.RUN / node / "regtest" / "wallets" / "wallet.dat"


def assert_secret_absence(path, secrets, label):
    data = path.read_bytes()
    positions = [data.find(secret) for secret in secrets]
    require(label, bool(secrets) and all(position < 0 for position in positions),
            f"file-bytes={len(data)} synthetic-secrets={len(secrets)}")


def assert_secret_control(path, secret):
    data = path.read_bytes()
    require("plaintext control proves that the wallet-byte search is non-vacuous",
            bool(secret) and data.find(secret) >= 0,
            f"file-bytes={len(data)} synthetic-secret-bytes={len(secret)}")


def assert_bdb_log_secret_absence(node, secrets):
    paths = sorted(wallet_file(node).parent.glob("database/log.*"))
    require("BDB log scan is non-vacuous", bool(paths), repr(paths))
    for path in paths:
        assert_secret_absence(path, secrets, f"BDB log contains no plaintext PQ secret: {path.name}")


def create_active_chain():
    owned = []
    for height in range(1, 6):
        address = rpc("P", "getnewaddress", "", "legacy")
        public_key = rpc("P", "getaddressinfo", address)["pubkey"]
        descriptor = rpc("U", "getdescriptorinfo", f"pk({public_key})")["descriptor"]
        block_hash, = rpc("U", "generatetodescriptor", 1, descriptor)
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        output = coinbase["vout"][0]
        coin = coinbase["txid"], output["n"], round(output["value"] * pq.COIN)
        owned.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    descriptor = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("U", "generatetodescriptor", 105, descriptor)
    for height, block_hash in enumerate(hashes, 6):
        coinbase = rpc("U", "getblock", block_hash, 2)["tx"][0]
        output = coinbase["vout"][0]
        coin = coinbase["txid"], output["n"], round(output["value"] * pq.COIN)
        base.stake_pool.append(coin)
        base.stake_heights[coin[:2]] = (height, block_hash)
    tip = hashes[-1]
    pq.agree(tip)
    require("five synthetic wallet coins are mature", all(
        rpc("P", "gettransaction", txid)["confirmations"] >= 100 for txid, _, _ in owned))
    for height in range(111, 120):
        tip = pq.extend(tip, height, "P", f"keystore-activation-{height}",
                        signal=height in (112, 113, 114))
    pq.deployment("active")
    return tip


def confirm(tip, txs, label):
    height = rpc("P", "getblockcount") + 1
    return pq.extend(tip, height, "P", f"{label}-{height}", txs)


def output_index(node, txid, address):
    script = rpc(node, "getaddressinfo", address)["scriptPubKey"]
    return wallet.output_in_wallet(node, txid, script)


def start_restored(node, ordinal, backup, expected_tip):
    wallet.start(node, "P", 29400 + ordinal, backup=backup)
    require(f"{node} starts with a fresh chain datadir", rpc(node, "getblockcount") == 0)
    pq.add_peer(node, "P")
    pq.agree(expected_tip, (node,))
    require(f"{node} synchronized the same active chain", rpc(node, "getbestblockhash") == expected_tip)


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("keystore namespace contains only loopback",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("keystore loopback is up", "<LOOPBACK,UP" in interfaces)
    pq.NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    wallet.start("U", "U", 29401)
    wallet.start("P", "P", 29402)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))

    message = rpc_error("P", -4, "getnewpqaddress")
    require("getnewpqaddress uses the agreed anyone-can-spend refusal", ACTIVE_REFUSAL in message, message)
    tip = create_active_chain()

    created_a = rpc("P", "getnewpqaddress")
    address_a = created_a["address"]
    require("new PQ address carries mandatory backup fields",
            created_a["pq_profile"] == pq.PROFILE_NAME and created_a["backup_required"] is True and
            "not derived from the HD seed" in created_a["warning"] and
            "backup taken before this key" in created_a["warning"], repr(created_a))

    plaintext_dump = base.RUN / "synthetic-unencrypted-dump.txt"
    control_backup = base.RUN / "synthetic-unencrypted-control.bdb"
    rpc("P", "dumpwallet", str(plaintext_dump))
    rpc("P", "backupwallet", str(control_backup))
    control_records = read_pq_dump(plaintext_dump)
    require("unencrypted control contains exactly the first synthetic PQ key", len(control_records) == 1)
    public_a = next(iter(control_records))
    secret_a = control_records[public_a]
    assert_secret_control(control_backup, secret_a)

    rpc("P", "encryptwallet", PASSPHRASE)
    require("encryptwallet leaves the converted wallet locked", rpc("P", "getwalletinfo")["unlocked_until"] == 0)
    rpc_error("P", -13, "getnewpqaddress")
    rpc_error("P", -13, "dumpwallet", str(base.RUN / "locked-dump.txt"))
    rpc_error("P", -14, "walletpassphrase", "wrong-synthetic-passphrase", 60)
    rpc("P", "walletpassphrase", PASSPHRASE, 60, True)
    message = rpc_error("P", -13, "getnewpqaddress")
    require("staking-only unlock names its restriction", "staking only" in message, message)
    rpc("P", "walletlock")
    rpc("P", "walletpassphrase", PASSPHRASE, 120)

    converted_backup = base.RUN / "synthetic-converted.bdb"
    old_backup = base.RUN / "synthetic-before-second-key.bdb"
    rpc("P", "backupwallet", str(converted_backup))
    rpc("P", "backupwallet", str(old_backup))
    assert_secret_absence(wallet_file("P"), [secret_a], "encryptwallet rewrite removes the first plaintext secret")
    assert_secret_absence(converted_backup, [secret_a], "converted backup contains no plaintext PQ secret")
    assert_bdb_log_secret_absence("P", [secret_a])

    created_b = rpc("P", "getnewpqaddress")
    address_b = created_b["address"]
    require("encrypted unlocked wallet creates another backup-required PQ key",
            created_b["backup_required"] is True and created_b["pq_profile"] == pq.PROFILE_NAME)
    post_key_dump = base.RUN / "synthetic-post-key-dump.txt"
    rpc("P", "dumpwallet", str(post_key_dump))
    post_key_records = read_pq_dump(post_key_dump)
    public_b = next(public for public in post_key_records if public != public_a)
    secret_b = post_key_records[public_b]
    assert_secret_absence(wallet_file("P"), [secret_a, secret_b],
                          "wallet file has no plaintext secret immediately after encrypted getnewpqaddress")
    rpc("P", "walletpassphrasechange", PASSPHRASE, NEW_PASSPHRASE)
    rpc("P", "walletlock")
    rpc_error("P", -14, "walletpassphrase", PASSPHRASE, 60)
    rpc("P", "walletpassphrase", NEW_PASSPHRASE, 120)

    funding_a = rpc("P", "sendtoaddress", address_a, 3)
    funding_b = rpc("P", "sendtoaddress", address_b, 4)
    transactions = [wallet.tx_from_pool("P", txid) for txid in (funding_a, funding_b)]
    tip = confirm(tip, transactions, "keystore-funding")
    outpoint_a = funding_a, output_index("P", funding_a, address_a)
    outpoint_b = funding_b, output_index("P", funding_b, address_b)
    require("both pre-backup PQ outputs are confirmed", all(
        rpc("P", "gettxout", txid, index, False)["confirmations"] == 1
        for txid, index in (outpoint_a, outpoint_b)))

    rpc("P", "walletlock")
    rpc_error("P", -13, "spendpqoutput", *outpoint_b, rpc("U", "getnewaddress", "", "legacy"), 0.001)
    rpc_error("P", -14, "walletpassphrase", "wrong-synthetic-passphrase", 60)
    rpc_error("P", -13, "spendpqoutput", *outpoint_b, rpc("U", "getnewaddress", "", "legacy"), 0.001)
    rpc("P", "walletpassphrase", NEW_PASSPHRASE, 120, True)
    rpc_error("P", -13, "spendpqoutput", *outpoint_b, rpc("U", "getnewaddress", "", "legacy"), 0.001)
    rpc("P", "walletlock")
    rpc("P", "walletpassphrase", NEW_PASSPHRASE, 120)

    current_backup = base.RUN / "synthetic-current-encrypted.bdb"
    encrypted_dump = base.RUN / "synthetic-encrypted-dump.txt"
    rpc("P", "backupwallet", str(current_backup))
    rpc("P", "dumpwallet", str(encrypted_dump))
    records = read_pq_dump(encrypted_dump)
    require("decrypted-on-demand dump contains both synthetic PQ keys", len(records) == 2 and public_a in records)
    secrets = list(records.values())
    require("converted secret remains unchanged and the new secret has the profile length",
            records[public_a] == secret_a and len(records[public_b]) == pq.ACTIVE_PROFILE["secret"])
    assert_secret_absence(wallet_file("P"), secrets,
                          "wallet file has no plaintext secret after encrypted getnewpqaddress")
    assert_secret_absence(current_backup, secrets, "current encrypted backup has no plaintext PQ secrets")
    require("synthetic backups and dumps are private files", all(
        path.stat().st_mode & 0o077 == 0 for path in (control_backup, converted_backup, old_backup, current_backup, encrypted_dump)))

    destination = rpc("U", "getnewaddress", "", "legacy")
    rpc("P", "unloadwallet", "")
    require("original node has no wallet available to sign the restore spend", rpc("P", "listwallets") == [])

    start_restored("R", 3, current_backup, tip)
    require("restored node owns both pre-backup PQ addresses",
            rpc("R", "getaddressinfo", address_a)["ismine"] and rpc("R", "getaddressinfo", address_b)["ismine"])
    rpc_error("R", -13, "spendpqoutput", *outpoint_a, destination, 0.001)
    rpc_error("R", -14, "walletpassphrase", "wrong-synthetic-passphrase", 60)
    rpc("R", "walletpassphrase", NEW_PASSPHRASE, 120)
    restored_spend = rpc("R", "spendpqoutput", *outpoint_a, destination, 0.001)
    restored_tx = wallet.tx_from_pool("R", restored_spend)
    require("restored node produced the PQ witness with the restored public key",
            restored_tx.wit.vtxinwit[0].scriptWitness.stack[1].hex() == public_a)
    require("original node has still not reloaded a signing wallet", rpc("P", "listwallets") == [])
    tip = confirm(tip, (restored_tx,), "restored-node-spend")
    pq.agree(tip, ("R",))
    require("restored-node spend confirms on original and restored nodes",
            rpc("R", "gettransaction", restored_spend)["confirmations"] == 1 and
            rpc("P", "gettxout", *outpoint_a, False) is None and
            rpc("R", "gettxout", *outpoint_a, False) is None)

    start_restored("O", 4, old_backup, tip)
    rpc("O", "walletpassphrase", PASSPHRASE, 120)
    require("backup taken before the second key does not contain that key",
            not rpc("O", "getaddressinfo", address_b)["ismine"])
    rpc_error("O", -4, "spendpqoutput", *outpoint_b, destination, 0.001)
    require("old backup cannot spend the later key's still-unspent output",
            rpc("P", "gettxout", *outpoint_b, False) is not None)

    wallet.start("I", "P", 29405)
    pq.add_peer("I", "P")
    pq.agree(tip, ("I",))
    rpc("I", "encryptwallet", NEW_PASSPHRASE)
    rpc_error("I", -13, "importwallet", str(encrypted_dump))
    rpc("I", "walletpassphrase", NEW_PASSPHRASE, 120)
    rpc("I", "importwallet", str(encrypted_dump))
    require("fresh encrypted import recovers the second PQ key", rpc("I", "getaddressinfo", address_b)["ismine"])
    imported_backup = base.RUN / "synthetic-imported-encrypted.bdb"
    rpc("I", "backupwallet", str(imported_backup))
    assert_secret_absence(wallet_file("I"), secrets, "encrypted import writes no plaintext PQ secrets")
    assert_secret_absence(imported_backup, secrets, "encrypted import backup contains no plaintext PQ secrets")
    imported_spend = rpc("I", "spendpqoutput", *outpoint_b, destination, 0.001)
    imported_tx = wallet.tx_from_pool("I", imported_spend)
    require("imported encrypted key produces its own valid PQ witness",
            imported_tx.wit.vtxinwit[0].scriptWitness.stack[1].hex() == public_b)
    tip = confirm(tip, (imported_tx,), "encrypted-import-spend")
    pq.agree(tip, ("R", "O", "I"))
    require("encrypted import spend confirms across all restored nodes",
            rpc("I", "gettransaction", imported_spend)["confirmations"] == 1 and
            all(rpc(node, "gettxout", *outpoint_b, False) is None for node in ("P", "R", "O", "I")))
    pq.peers("end", tuple(pq.NODES))
    log("RESTORE GUARANTEE: original wallet was unloaded before the restored node signed and broadcast its spend")


def on_timeout(signum, frame):
    raise TimeoutError(f"keystore run interrupted by signal {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")
    signal.signal(signal.SIGTERM, on_timeout)
    workdir = Path(os.environ.get("PQ_WORKDIR", pq.HERE)).resolve()
    base.RUN = workdir / "run" / args.run_id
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
                wallet.stop(name)
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
