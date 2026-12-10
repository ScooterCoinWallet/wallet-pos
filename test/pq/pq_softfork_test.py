#!/usr/bin/env python3
# Run the native ML-DSA-44 consensus matrix, normally via: ./run.sh --suite consensus --u U --p P --workdir WORK
"""Exercise ML-DSA-44 consensus, policy, relay, reorg and sync on isolated regtest."""

import ctypes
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

import pos_softfork_test as base
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ToHex, hash256, ser_string, ser_uint256
from test_framework.script import CScript, OP_1, SIGHASH_ALL, SegwitV0SignatureHash

HERE = Path(__file__).resolve().parent
OQS_HARNESS = Path(os.environ.get("PQ_OQS_HARNESS", HERE / "oqs-harness.so"))
VERIFY_BENCH = Path(os.environ.get("PQ_VERIFY_BENCH", HERE / "pq-verify-bench"))
P2PK = base.P2PK
COIN = base.COIN
NODES = base.NODES
rpc = base.rpc
log = base.log
PROFILE = 1
DOMAIN = b"ScooterCoin/PQWitness/v1"
MAX_TIME = 9223372036854775807
SIGNAL = 1 << 3
BLOCK_FLAGS = (1 << 0) | (1 << 4) | (1 << 11) | (1 << 17)


def daemon_for(kind):
    default = HERE / ("pq-scootercoind" if kind == "P" else "base-scootercoind")
    return Path(os.environ.get(f"PQ_{kind}_DAEMON", default)).resolve()


def cli_for(kind):
    default = daemon_for(kind).with_name("scootercoin-cli")
    return Path(os.environ.get(f"PQ_{kind}_CLI", default)).resolve()


class MlDsaKey:
    def __init__(self):
        self.api = ctypes.CDLL(str(OQS_HARNESS))
        pointer = ctypes.c_void_p
        self.api.OQS_SIG_ml_dsa_44_keypair.argtypes = [pointer, pointer]
        self.api.OQS_SIG_ml_dsa_44_sign.argtypes = [pointer, ctypes.POINTER(ctypes.c_size_t), pointer, ctypes.c_size_t, pointer]
        self.public = ctypes.create_string_buffer(1312)
        self.secret = ctypes.create_string_buffer(2560)
        assert self.api.OQS_SIG_ml_dsa_44_keypair(self.public, self.secret) == 0

    def script(self, profile=PROFILE):
        return CScript([OP_1, hashlib.sha256(bytes([profile]) + self.public.raw).digest()])

    def witness(self, tx, index, script, amount, profile=PROFILE):
        digest = hash256(DOMAIN + bytes([profile]) + SegwitV0SignatureHash(script, tx, index, SIGHASH_ALL, amount))
        sig = ctypes.create_string_buffer(2420)
        size = ctypes.c_size_t()
        assert self.api.OQS_SIG_ml_dsa_44_sign(sig, ctypes.byref(size), digest, len(digest), self.secret) == 0
        assert size.value == len(sig)
        return [self.public.raw, sig.raw]


def set_witness(tx, index, stack):
    if not tx.wit.vtxinwit:
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    tx.wit.vtxinwit[index].scriptWitness.stack = stack
    tx.rehash()


class Block(base.PosBlock):
    def __init__(self, prev, height, timestamp, stake, txs, tag, signal, kernel_script, extra):
        self.version = 0x20000000 | (SIGNAL if signal else 0)
        self.kernel_script = kernel_script
        self.extra = extra
        super().__init__(prev, height, timestamp, stake, txs, tag)

    def build(self):
        cb = CTransaction()
        cb.nVersion = 2
        cb.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF), CScript([self.height, self.tag.encode()]), 0xFFFFFFFF)]
        cb.vout = [CTxOut(0, b"")]
        txid, index, amount = self.stake
        inputs = [(txid, index, self.kernel_script)]
        total = amount
        if self.extra:
            more_txid, more_index, more_amount = self.extra
            inputs.append((more_txid, more_index, None))
            total += more_amount
        subsidy = (150 * COIN) >> (self.height // 150)
        coinstake = base.make_tx(inputs, [(0, b""), (total + subsidy, P2PK)])
        if any(not tx.wit.is_null() for tx in self.txs):
            root = base.merkle([0, 0] + [tx.calc_sha256(True) for tx in self.txs])
            commitment = hash256(ser_uint256(root) + ser_uint256(0))
            cb.vout.append(CTxOut(0, b"\x6a\x24\xaa\x21\xa9\xed" + commitment))
            set_witness(cb, 0, [ser_uint256(0)])
        cb.rehash()
        self.vtx = [cb, coinstake] + self.txs
        self.merkle = base.merkle([tx.sha256 for tx in self.vtx])
        header = (
            struct.pack("<i", self.version) + ser_uint256(self.prev) + ser_uint256(self.merkle)
            + struct.pack("<III", self.ntime, base.POS_BITS, 0)
        )
        stake = ser_uint256(int(txid, 16)) + struct.pack("<I", index)
        self.hash = hash256(header)[::-1].hex()
        signature = base.KEY.sign_ecdsa(hash256(header + stake))
        assert len(self.vtx) < 253
        self.hex = (header + stake + ser_string(signature) + bytes([len(self.vtx)])
                    + b"".join(tx.serialize_with_witness() for tx in self.vtx)).hex()


def require(label, ok, detail=""):
    base.check(label, ok, detail)
    if not ok:
        raise RuntimeError(label)


def start(node, kind, ordinal, vbparams=None):
    p2p, port = 29100 + ordinal, 29110 + ordinal
    cfg = {"bin": daemon_for(kind), "cli": cli_for(kind),
           "p2p": p2p, "rpc": port, "password": secrets.token_hex(24), "now": base.last_time, "label": kind}
    NODES[node] = cfg
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-listen=1",
        f"-bind=127.0.0.1:{p2p}", f"-port={p2p}", "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1", f"-rpcport={port}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", "-debug=net",
        "-debug=validation", "-debug=mempool", "-debug=mempoolrej",
    ]
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    if vbparams:
        args.append(f"-vbparams={vbparams}")
    log(f"start {node} as {kind}: p2p=127.0.0.1:{p2p} rpc=127.0.0.1:{port} vbparams={vbparams or 'default'}")
    base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ready():
        try:
            return rpc(node, "getblockcount", quiet=True) >= 0
        except (OSError, base.RPCError):
            return False

    require(f"{node} RPC ready", base.wait_for(f"{node} RPC", ready, laps=50, pause=0.2))


def add_peer(node, target):
    addr = f"127.0.0.1:{NODES[target]['p2p']}"
    if not any(peer["addr"] == addr for peer in rpc(node, "getpeerinfo")):
        rpc(node, "addnode", addr, "onetry")
    require(f"{node} connected to {target}", base.wait_for(
        f"{node} => {target}", lambda: any(peer["addr"] == addr for peer in rpc(node, "getpeerinfo")), laps=24, pause=0.25))


def drop_peer(node, target):
    addr = f"127.0.0.1:{NODES[target]['p2p']}"
    rpc(node, "disconnectnode", addr)
    require(f"{node} disconnected from {target}", base.wait_for(
        f"{node} disconnect", lambda: rpc(node, "getconnectioncount") == 0, laps=24, pause=0.25))


def peers(when, nodes):
    for node in nodes:
        snapshot = [(p["addr"], p.get("addrbind", ""), p["subver"]) for p in rpc(node, "getpeerinfo")]
        require(f"{node} {when} has only loopback peers",
                bool(snapshot) and all(addr.startswith("127.0.0.1:") and bind.startswith("127.0.0.1:")
                                       for addr, bind, _ in snapshot), repr(snapshot))


def agree(block_hash, nodes=("U", "P")):
    def current():
        return all(rpc(n, "getbestblockhash", quiet=True) == block_hash for n in nodes)

    require(f"{','.join(nodes)} follow {block_hash[:16]}", base.wait_for("convergence", current, laps=40, pause=0.25),
            repr({n: rpc(n, "getbestblockhash", quiet=True)[:16] for n in nodes}))


def deployment(status, node="P"):
    height = rpc(node, "getblockcount")
    data = rpc(node, "getblockchaininfo")["softforks"]["pqmldsa"]
    require(f"{node} tip height {height}, next block deployment {status}",
            data["bip9"]["status"] == status, repr(data))


def make_block(prev, height, tag, txs=(), signal=False, kernel=None, extra=None, kernel_script=P2PK):
    stake = base.stake_pool.pop(0) if kernel is None else kernel
    parent = base.any_node("getblockheader", prev)
    now = max(base.last_time, parent["mediantime"], parent["time"]) // 16 * 16 + 16
    for _ in range(96):
        if base.kernel_ok(prev, now, stake):
            break
        now += 16
    else:
        raise RuntimeError("no synthetic kernel found")
    base.last_time = now
    base.set_time(now)
    for cfg in NODES.values():
        cfg["now"] = now
    return Block(prev, height, now, stake, list(txs), tag, signal, kernel_script, extra)


def send_block(node, block, expected="active", reason=None):
    pos = (base.RUN / node / "regtest/debug.log").stat().st_size
    ack = base.deliver_block(node, block)
    status = base.block_status(node, block.hash)
    _, lines = base.debug_tail(node, pos)
    relevant = [line for line in lines.splitlines()
                if (reason and reason in line) or (status != expected and "ERROR" in line)]
    log(f"block {block.tag} h={block.height} hash={block.hash} version={block.version:#x}"
        f" => {node} {status} ({ack})")
    for line in relevant:
        log(f"  {node} debug.log {line}")
    require(f"{node} {block.tag} is {expected}", status == expected)
    if reason:
        require(f"{node} {block.tag} reports {reason}", bool(relevant))


def extend(prev, height, node, tag, txs=(), signal=False, agree_nodes=True, kernel=None):
    block = make_block(prev, height, tag, txs, signal, kernel=kernel)
    send_block(node, block)
    if agree_nodes:
        agree(block.hash)
    return block.hash


def pool(tx, label, expected):
    for node, allowed in expected.items():
        data = rpc(node, "testmempoolaccept", [ToHex(tx)])[0]
        require(f"{node} mempool {label} allowed={allowed}", data["allowed"] == allowed, repr(data))
        if not allowed:
            ok, reason = base.rpc_try(node, "sendrawtransaction", ToHex(tx))
            require(f"{node} cannot source relay for {label}",
                    not ok and tx.hash not in rpc(node, "getrawmempool"), str(reason))


def relay_to_u(tx):
    pos = (base.RUN / "U/regtest/debug.log").stat().st_size
    require("P admits and announces valid ML-DSA spend", rpc("P", "sendrawtransaction", ToHex(tx)) == tx.hash)
    for _ in range(50):
        base.last_time += 1
        base.set_time(base.last_time)
        _, lines = base.debug_tail("U", pos)
        for line in lines.splitlines():
            if tx.hash in line and "was not accepted" in line:
                require("U receives PQ relay but retains its old policy",
                        "Witness version reserved" in line and tx.hash not in rpc("U", "getrawmempool"), line)
                return
        time.sleep(0.25)
    raise RuntimeError("U did not log its rejection of the P relay")


def outpoint(tx, index):
    return tx.hash, index, tx.vout[index].nValue


def unsigned_spend(coin, fee):
    return base.make_tx([(coin[0], coin[1], None)], [(coin[2] - fee, P2PK)])


def measure(name, tx, got, script, amount):
    stripped = len(tx.serialize_without_witness())
    size = len(tx.serialize_with_witness())
    weight = 3 * stripped + size
    vsize = (weight + 3) // 4
    fee = amount - sum(o.nValue for o in tx.vout)
    require(f"{name} size agrees with P RPC",
            (size, weight, vsize) == (got["size"], got["weight"], got["vsize"]))
    benchmark = subprocess.check_output(
        [str(VERIFY_BENCH), ToHex(tx), script.hex(), str(amount), str(BLOCK_FLAGS)],
        text=True, timeout=20).strip()
    log(f"MEASURE {name} bytes={size} weight={weight} vsize={vsize} fee_sat={fee} {benchmark}")


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("isolated network namespace has loopback only", [i.split(": ")[1] for i in interfaces.splitlines()] == ["lo"])
    NODES.clear()
    base.last_time = int(time.time()) // 16 * 16
    start("U", "U", 1)
    start("P", "P", 2, f"pqmldsa:1:{MAX_TIME}")
    add_peer("P", "U")
    peers("start", ("U", "P"))
    require("U has no PQ deployment", "pqmldsa" not in rpc("U", "getblockchaininfo")["softforks"])
    deployment("defined")
    desc = rpc("U", "getdescriptorinfo", f"pk({base.PUB.hex()})")["descriptor"]
    hashes = rpc("U", "generatetodescriptor", 110, desc)
    pow_coins = []
    for height, h in enumerate(hashes, 1):
        coinbase = rpc("U", "getblock", h, 2)["tx"][0]
        for out in coinbase["vout"]:
            if out["scriptPubKey"]["hex"] == P2PK.hex():
                coin = coinbase["txid"], out["n"], round(out["value"] * COIN)
                base.stake_heights[coin[:2]] = (height, h)
                pow_coins.append(coin)
    funding, legacy_funding, *base.stake_pool = pow_coins
    agree(hashes[-1])
    ok, value = base.rpc_try("U", "generatetodescriptor", 1, desc)
    require("both builds share the PoW cutoff at 110", not ok or not value)
    common = extend(hashes[-1], 111, "U", "legacy-before-signal")
    require("P confirms legacy PoS without signal", rpc("P", "getblock", common)["flags"] == "proof-of-stake")
    deployment("started")

    key = MlDsaKey()
    alternate = MlDsaKey()
    pq_script = key.script()
    fee = 100_000
    pkh_desc = rpc("U", "getdescriptorinfo", f"wpkh({base.PUB.hex()})")["descriptor"]
    address = rpc("U", "deriveaddresses", pkh_desc)[0]
    wpkh = bytes.fromhex(rpc("U", "validateaddress", address)["scriptPubKey"])
    p2pkh = b"\x76\xa9\x14" + wpkh[2:] + b"\x88\xac"
    outputs = [(10 * COIN, pq_script)] * 10 + [(10 * COIN, key.script(2))]
    fund = base.make_tx([(funding[0], funding[1], P2PK)],
                        outputs + [(funding[2] - sum(v for v, _ in outputs) - fee, P2PK)])
    pool(fund, "funding before activation (RPC probe only)", {"P": False, "U": True})

    start("B", "U", 3)
    add_peer("B", "U")
    agree(common, ("B",))
    drop_peer("B", "U")

    active = common
    branch_stakes = {}
    for height in range(112, 120):
        branch_stakes[height] = base.stake_pool.pop(0)
        active = extend(active, height, "P", f"signal-{height}", signal=height in (112, 113, 114),
                        kernel=branch_stakes[height])
        if height in (114, 115, 118, 119):
            deployment({114: "started", 115: "locked_in", 118: "locked_in", 119: "active"}[height])
    pool(fund, "funding after ACTIVE", {"P": True, "U": True})
    require("U admits PQ funding after P checks ACTIVE", rpc("U", "sendrawtransaction", ToHex(fund)) == fund.hash)
    require("U funding relays to P", base.relay_wait(fund.hash, "P"))
    legacy = base.make_tx([(legacy_funding[0], legacy_funding[1], P2PK)],
                          [(10 * COIN, wpkh), (legacy_funding[2] - 10 * COIN - fee, P2PK)])
    pool(legacy, "legacy funding", {"P": True, "U": True})
    require("P admits legacy funding", rpc("P", "sendrawtransaction", ToHex(legacy)) == legacy.hash)
    require("P legacy funding relays to U", base.relay_wait(legacy.hash, "U"))
    branch_stakes[120] = base.stake_pool.pop(0)
    active = extend(active, 120, "P", "fund-active", (fund, legacy), kernel=branch_stakes[120])
    branch_stakes[121] = base.stake_pool[0]

    # Fee at the daemon default minrelaytxfee. RPC verifies admission at this fee.
    sat_per_k = round(rpc("P", "getmempoolinfo")["minrelaytxfee"] * COIN)
    log(f"policy minrelaytxfee_sat_per_kvb={sat_per_k}")
    coin = outpoint(fund, 0)
    pq = unsigned_spend(coin, 0)
    estimated_vsize = len(pq.serialize_without_witness()) + (2 + 1 + 3 + 1312 + 3 + 2420 + 3) // 4
    pq.vout[0].nValue = coin[2] - max(1, estimated_vsize * sat_per_k // 1000)
    set_witness(pq, 0, key.witness(pq, 0, pq_script, coin[2]))
    pool(pq, "valid ML-DSA spend", {"P": True, "U": False})
    relay_to_u(pq)

    # Preserve the signalling branch on A while both test nodes switch to B.
    start("A", "P", 4, f"pqmldsa:1:{MAX_TIME}")
    add_peer("A", "P")
    agree(active, ("A",))
    drop_peer("A", "P")
    alternate_tip = common
    for height in range(112, 122):
        alternate_tip = extend(alternate_tip, height, "B", f"no-signal-{height}", agree_nodes=False,
                               kernel=branch_stakes[height])
    add_peer("B", "U")
    agree(alternate_tip)
    deployment("started")
    for node in ("P", "U"):
        require(f"{node} disconnected PQ funding and spend on inactive branch",
                rpc(node, "gettxout", fund.hash, 0, False) is None and pq.hash not in rpc(node, "getrawmempool"))
    require("P evicted the now nonstandard funding transaction", fund.hash not in rpc("P", "getrawmempool"))
    require("U retained its original funding policy", fund.hash in rpc("U", "getrawmempool"))
    drop_peer("B", "U")

    active = extend(active, 121, "A", "active-return-121", agree_nodes=False)
    active = extend(active, 122, "A", "active-return-122", agree_nodes=False)
    add_peer("A", "P")
    agree(active)
    deployment("active")
    require("P restored the protected UTXO from active branch", base.gettxout("P", fund.hash, 0) is not None)
    drop_peer("A", "P")
    pool(pq, "ML-DSA spend after reactivation", {"P": True, "U": False})
    rpc("P", "sendrawtransaction", ToHex(pq))

    ecdsa_coin = outpoint(legacy, 0)
    ecdsa = unsigned_spend(ecdsa_coin, 0)
    for _ in range(8):
        digest = SegwitV0SignatureHash(p2pkh, ecdsa, 0, SIGHASH_ALL, ecdsa_coin[2])
        set_witness(ecdsa, 0, [base.KEY.sign_ecdsa(digest) + bytes([SIGHASH_ALL]), base.PUB])
        stripped = len(ecdsa.serialize_without_witness())
        vsize = (3 * stripped + len(ecdsa.serialize_with_witness()) + 3) // 4
        pay = max(1, vsize * sat_per_k // 1000)
        if ecdsa.vout[0].nValue == ecdsa_coin[2] - pay:
            break
        ecdsa.vout[0].nValue = ecdsa_coin[2] - pay
    else:
        raise RuntimeError("P2WPKH fee did not stabilize")
    pool(ecdsa, "P2WPKH spend", {"P": True, "U": True})
    rpc("P", "sendrawtransaction", ToHex(ecdsa))
    require("P2WPKH relays P to U", base.relay_wait(ecdsa.hash, "U"))
    good = make_block(active, 123, "valid-pq-and-p2wpkh", (pq, ecdsa))
    send_block("P", good)
    agree(good.hash)
    log(f"U and P accepted the same valid ML-DSA spend {pq.hash}")
    block_data = {tx["txid"]: tx for tx in rpc("P", "getblock", good.hash, 2)["tx"]}
    cpu = next(l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("model name"))
    log(f"CPU {cpu}")
    measure("ML-DSA-44", pq, block_data[pq.hash], pq_script, coin[2])
    measure("P2WPKH", ecdsa, block_data[ecdsa.hash], wpkh, ecdsa_coin[2])

    height, active = 123, good.hash
    malformed = (
        ("missing-signature", "witness requires"),
        ("wrong-signature", "signature verification failed"),
        ("altered-output", "signature verification failed"),
        ("wrong-key", "key/profile does not match"),
        ("wrong-length", "witness requires"),
        ("extra-item", "witness requires"),
        ("wrong-signed-amount", "signature verification failed"),
        ("wrong-signed-script", "signature verification failed"),
        ("wrong-profile", "key/profile does not match"),
        ("wrong-signed-profile", "signature verification failed"),
        ("classical-only", "witness requires"),
    )
    for i, (label, reason) in enumerate(malformed, 1):
        if label == "wrong-profile":
            index = 10
        elif label == "wrong-signed-profile":
            index = 9
        else:
            index = 8 if label == "classical-only" else i
        prevout = outpoint(fund, index)
        spend = unsigned_spend(prevout, fee)
        script = fund.vout[index].scriptPubKey
        witness = key.witness(spend, 0, pq_script if label != "wrong-signed-script" else alternate.script(),
                              prevout[2] + (label == "wrong-signed-amount"),
                              profile=2 if label == "wrong-signed-profile" else PROFILE)
        if label == "missing-signature":
            witness = []
        elif label == "wrong-signature":
            sig = witness[1]
            witness[1] = sig[:-1] + bytes([sig[-1] ^ 1])
        elif label == "altered-output":
            spend.vout[0].nValue -= 1
        elif label == "wrong-key":
            witness = alternate.witness(spend, 0, script, prevout[2])
        elif label == "wrong-length":
            witness[0] = witness[0][:-1]
        elif label == "extra-item":
            witness.append(b"classical")
        elif label == "classical-only":
            sighash = SegwitV0SignatureHash(script, spend, 0, SIGHASH_ALL, prevout[2])
            witness = [base.PUB, base.KEY.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])]
        set_witness(spend, 0, witness)
        pool(spend, label, {"P": False, "U": False})
        # P rejects the bad block, so its stake remains unspent on the shared parent.
        # Reuse that exact mature coin for the competing repair block at the same height.
        bad_stake = base.stake_pool.pop(0)
        bad = make_block(active, height + 1, label, (spend,), kernel=bad_stake)
        send_block("P", bad, "invalid", reason)
        send_block("U", bad)
        first = extend(active, height + 1, "P", f"repair-1-{i}", agree_nodes=False, kernel=bad_stake)
        active = extend(first, height + 2, "P", f"repair-2-{i}")
        height += 2
        require(f"U reorganized away from {label}", base.block_status("U", bad.hash) == "valid-fork")
        require(f"P still marks {label} invalid", base.block_status("P", bad.hash) == "invalid")
        for node in ("P", "U"):
            require(f"{node} restored input after {label}",
                    base.gettxout(node, prevout[0], prevout[1]) is not None)

    kernel_coin = outpoint(fund, 1)
    base.stake_heights[kernel_coin[:2]] = (120, rpc("P", "getblockhash", 120))
    kernel = make_block(active, height + 1, "pq-kernel", kernel=kernel_coin, kernel_script=None)
    probe = subprocess.check_output(
        [str(VERIFY_BENCH), ToHex(kernel.vtx[1]), pq_script.hex(), str(kernel_coin[2]), "0"],
        text=True, timeout=20).strip()
    require("the exact PQ kernel script passes SCRIPT_VERIFY_NONE without a signature",
            probe.startswith("median_ns="), probe)
    send_block("P", kernel, "unknown", "bad-pqmldsa-stake-prevout")
    send_block("U", kernel, "unknown", "Failed signature check")
    coinstake = make_block(active, height + 1, "pq-coinstake-extra", extra=outpoint(fund, 2))
    pool(coinstake.vtx[1], "coinstake cannot enter either mempool", {"P": False, "U": False})
    send_block("P", coinstake, "invalid", "bad-pqmldsa-coinstake-input")
    send_block("U", coinstake)
    first = extend(active, height + 1, "P", "stake-repair-1", agree_nodes=False)
    active = extend(first, height + 2, "P", "stake-repair-2")
    require("U reorganized away from the PQ coinstake", base.block_status("U", coinstake.hash) == "valid-fork")

    # Reconnect both branch builders and bring fresh U and P up from genesis via P2P.
    add_peer("A", "P")
    add_peer("B", "U")
    agree(active, ("A", "B"))
    for node, kind, ordinal in (("fresh-U", "U", 5), ("fresh-P", "P", 6)):
        start(node, kind, ordinal, f"pqmldsa:1:{MAX_TIME}" if kind == "P" else None)
        require(f"{node} starts at synthetic genesis", rpc(node, "getblockcount") == 0)
        add_peer(node, "P")
        agree(active, (node,))
    deployment("active", "fresh-P")
    states = {}
    for node in NODES:
        info = rpc(node, "getblockchaininfo")
        states[node] = (info["blocks"], info["bestblockhash"], info["chainwork"])
        log(f"FINAL {node} height={states[node][0]} tip={states[node][1]} chainwork={states[node][2]}")
    require("all nodes end with same tip and chainwork", len(set(states.values())) == 1)
    peers("end", NODES)


if __name__ == "__main__":
    run_id = sys.argv[1]
    if not re.fullmatch(r"run-[0-9]+", run_id):
        sys.exit("expected a fresh run-NN identifier")
    workdir = Path(os.environ.get("PQ_WORKDIR", HERE)).resolve()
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
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
