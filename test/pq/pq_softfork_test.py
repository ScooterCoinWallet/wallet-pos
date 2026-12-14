#!/usr/bin/env python3
# Run the two-profile PQ consensus matrix, normally via: ./run.sh --suite consensus --profile mldsa65 --u U --p P --workdir WORK
"""Exercise ML-DSA-44/65 consensus, policy, relay, reorg and sync on isolated regtest."""

import argparse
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
# Mirror PqProfiles() in src/script/interpreter.cpp. The harness needs the
# secret-key size only to allocate liboqs' synthetic, in-memory signing key.
PROFILES = {
    "mldsa44": {"name": "mldsa44", "id": 0x01, "algorithm": "ml_dsa_44", "pubkey": 1312,
                "signature": 2420, "secret": 2560, "flag": 1 << 18},
    "mldsa65": {"name": "mldsa65", "id": 0x02, "algorithm": "ml_dsa_65", "pubkey": 1952,
                "signature": 3309, "secret": 4032, "flag": 1 << 19},
}
DOMAIN = b"ScooterCoin/PQWitness/v1"
MAX_TIME = 9223372036854775807
SIGNAL = 1 << 3
ERR_STACK = "PQ witness requires exactly three items"
ERR_PROFILE_SIZE = "PQ witness requires a profile element of exactly one byte"
ERR_UNKNOWN = "PQ witness profile is unknown"
ERR_DISABLED = "PQ witness profile is not enabled on this chain"
ERR_ELEMENT = "PQ witness requires the exact public key and signature lengths"
ERR_COMMITMENT = "PQ profile/public key does not match the witness program"
ERR_SIGNATURE = "PQ signature verification failed"


def set_profile(name):
    if name not in PROFILES:
        raise ValueError(f"unknown PQ profile: {name}")
    global ACTIVE_PROFILE, OTHER_PROFILE, PROFILE, PROFILE_NAME, BLOCK_FLAGS
    PROFILE_NAME = name
    ACTIVE_PROFILE = PROFILES[name]
    OTHER_PROFILE = PROFILES["mldsa44" if name == "mldsa65" else "mldsa65"]
    PROFILE = ACTIVE_PROFILE["id"]
    BLOCK_FLAGS = (1 << 0) | (1 << 4) | (1 << 11) | (1 << 17) | ACTIVE_PROFILE["flag"]


set_profile(os.environ.get("PQ_PROFILE", "mldsa65"))

PQ_WALLET_CONFIRM = "enable-pq-wallet"


def enable_pq_wallet(node):
    """Explicitly opt a patched suite wallet into PQ without adding check-count changes."""
    if rpc(node, "getwalletinfo", quiet=True).get("pq_enabled") is True:
        return
    result = rpc(node, "enablepqwallet", PQ_WALLET_CONFIRM, quiet=True)
    if result.get("pq_enabled") is not True or rpc(node, "getwalletinfo", quiet=True).get("pq_enabled") is not True:
        raise RuntimeError(f"{node} did not enable its PQ wallet flag")
    log(f"OPT-IN {node}: enablepqwallet confirmation accepted; no key or transaction created")


def daemon_for(kind):
    default = HERE / ("pq-scootercoind" if kind == "P" else "base-scootercoind")
    return Path(os.environ.get(f"PQ_{kind}_DAEMON", default)).resolve()


def cli_for(kind):
    default = daemon_for(kind).with_name("scootercoin-cli")
    return Path(os.environ.get(f"PQ_{kind}_CLI", default)).resolve()


class MlDsaKey:
    def __init__(self, profile=None):
        self.profile = profile or ACTIVE_PROFILE
        self.api = ctypes.CDLL(str(OQS_HARNESS))
        pointer = ctypes.c_void_p
        algorithm = self.profile["algorithm"]
        self.keypair = getattr(self.api, f"OQS_SIG_{algorithm}_keypair")
        self.sign = getattr(self.api, f"OQS_SIG_{algorithm}_sign")
        self.keypair.argtypes = [pointer, pointer]
        self.sign.argtypes = [pointer, ctypes.POINTER(ctypes.c_size_t), pointer, ctypes.c_size_t, pointer]
        self.public = ctypes.create_string_buffer(self.profile["pubkey"])
        self.secret = ctypes.create_string_buffer(self.profile["secret"])
        assert self.keypair(self.public, self.secret) == 0

    def script(self, profile=None):
        profile = self.profile["id"] if profile is None else profile
        return CScript([OP_1, hashlib.sha256(bytes([profile]) + self.public.raw).digest()])

    def witness(self, tx, index, script, amount, profile=None, hash_profile=None):
        profile = self.profile["id"] if profile is None else profile
        hash_profile = profile if hash_profile is None else hash_profile
        digest = hash256(DOMAIN + bytes([hash_profile]) + SegwitV0SignatureHash(script, tx, index, SIGHASH_ALL, amount))
        sig = ctypes.create_string_buffer(self.profile["signature"])
        size = ctypes.c_size_t()
        assert self.sign(sig, ctypes.byref(size), digest, len(digest), self.secret) == 0
        assert size.value == len(sig)
        return [bytes([profile]), self.public.raw, sig.raw]


def set_witness(tx, index, stack):
    if not tx.wit.vtxinwit:
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    tx.wit.vtxinwit[index].scriptWitness.stack = stack
    tx.rehash()


class Block(base.PosBlock):
    def __init__(self, prev, height, timestamp, stake, txs, tag, signal, kernel_script, extra, input_overrides):
        self.version = 0x20000000 | (SIGNAL if signal else 0)
        self.kernel_script = kernel_script
        self.extra = extra
        self.input_overrides = input_overrides or {}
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
        for input_index, (script_sig, witness) in self.input_overrides.items():
            if script_sig is not None:
                coinstake.vin[input_index].scriptSig = script_sig
            if witness is not None:
                set_witness(coinstake, input_index, witness)
        coinstake.rehash()
        if any(not tx.wit.is_null() for tx in [coinstake] + self.txs):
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
    if kind == "P":
        args.append(f"-pqprofile={PROFILE_NAME}")
    log(f"start {node} as {kind}: p2p=127.0.0.1:{p2p} rpc=127.0.0.1:{port} "
        f"vbparams={vbparams or 'default'} pqprofile={PROFILE_NAME if kind == 'P' else 'unsupported'}")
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
    require(f"{node} reports only enabled profile {PROFILE_NAME}",
            len(data["pq_profiles"]) == 1 and data["pq_profiles"][0]["name"] == PROFILE_NAME
            and data["pq_profiles"][0]["id"] == PROFILE, repr(data["pq_profiles"]))


def make_block(prev, height, tag, txs=(), signal=False, kernel=None, extra=None, kernel_script=P2PK, input_overrides=None):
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
    return Block(prev, height, now, stake, list(txs), tag, signal, kernel_script, extra, input_overrides)


def send_block(node, block, expected="active", reason=None, mandatory=False):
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
    if mandatory:
        require(f"{node} {block.tag} is a mandatory script failure",
                any("mandatory-script-verify-flag-failed" in line for line in lines.splitlines()))


def extend(prev, height, node, tag, txs=(), signal=False, agree_nodes=True, kernel=None):
    block = make_block(prev, height, tag, txs, signal, kernel=kernel)
    send_block(node, block)
    if agree_nodes:
        agree(block.hash)
    return block.hash


def pool(tx, label, expected, p_reason=None):
    for node, allowed in expected.items():
        data = rpc(node, "testmempoolaccept", [ToHex(tx)])[0]
        require(f"{node} mempool {label} allowed={allowed}", data["allowed"] == allowed, repr(data))
        if node == "P" and not allowed and p_reason:
            actual_reason = data.get("reject-reason", "")
            require(f"P mempool {label} reject reason: {p_reason}",
                    p_reason in actual_reason, repr(data))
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


def p2sh_script(redeem):
    # Use the same HASH160 primitive as CScriptID; some Python/OpenSSL builds
    # do not expose RIPEMD-160 through hashlib.
    encoded = subprocess.check_output([str(VERIFY_BENCH), "--p2sh", redeem.hex()], text=True, timeout=20).strip()
    return CScript(bytes.fromhex(encoded))


def wrapped_spend(coin, redeem, fee):
    spend = unsigned_spend(coin, fee)
    spend.vin[0].scriptSig = CScript([bytes(redeem)])
    spend.rehash()
    return spend


def mixed_wrapped_spend(classical_coin, pq_coin, redeem, fee):
    spend = base.make_tx(
        [(classical_coin[0], classical_coin[1], P2PK), (pq_coin[0], pq_coin[1], None)],
        [(classical_coin[2] + pq_coin[2] - fee, P2PK)])
    spend.vin[1].scriptSig = CScript([bytes(redeem)])
    spend.rehash()
    return spend


def new_profile_cases(key, other_key):
    """Eight negative fixtures per form, all with a committed program and signature."""
    cases = []
    for unknown in (0x00, 0x03, 0xff):
        cases.append({"label": f"unknown-profile-{unknown:02x}", "script": key.script(unknown),
                      "signer": key, "witness_profile": unknown, "reason": ERR_UNKNOWN})
    cases.extend([
        {"label": "empty-profile", "script": key.script(), "signer": key,
         "witness_profile": PROFILE, "shape": "empty-profile", "reason": ERR_PROFILE_SIZE},
        {"label": "two-byte-profile", "script": key.script(), "signer": key,
         "witness_profile": PROFILE, "shape": "two-byte-profile", "reason": ERR_PROFILE_SIZE},
        {"label": f"disabled-{other_key.profile['name']}", "script": other_key.script(), "signer": other_key,
         "witness_profile": other_key.profile["id"], "reason": ERR_DISABLED},
        {"label": "old-two-item-witness", "script": key.script(), "signer": key,
         "witness_profile": PROFILE, "shape": "old-two-item", "reason": ERR_STACK},
        {"label": f"{other_key.profile['name']}-lengths-labelled-{key.profile['name']}",
         "script": other_key.script(PROFILE), "signer": other_key,
         "witness_profile": PROFILE, "reason": ERR_ELEMENT},
    ])
    return cases


def profile_case_spend(spec, prevout, form, fee):
    if form == "wrapped":
        spend = wrapped_spend(prevout, spec["script"], fee)
    else:
        spend = unsigned_spend(prevout, fee)
    witness = spec["signer"].witness(spend, 0, spec["script"], prevout[2],
                                     profile=spec["witness_profile"])
    shape = spec.get("shape")
    if shape == "empty-profile":
        witness[0] = b""
    elif shape == "two-byte-profile":
        witness[0] = bytes([PROFILE, 0])
    elif shape == "old-two-item":
        witness = witness[1:]
    set_witness(spend, 0, witness)
    return spend


def exercise_profile_case(spec, form, prevout, fee, height, active):
    """P rejects by the expected rule; U accepts, then follows P's valid repair branch."""
    label = f"{form}-{spec['label']}"
    spend = profile_case_spend(spec, prevout, form, fee)
    pool(spend, label, {"P": False, "U": False}, p_reason=spec["reason"])
    bad_stake = base.stake_pool.pop(0)
    bad = make_block(active, height + 1, label, (spend,), kernel=bad_stake)
    send_block("P", bad, "invalid", spec["reason"], mandatory=True)
    send_block("U", bad)
    first = extend(active, height + 1, "P", f"{label}-repair-1", agree_nodes=False, kernel=bad_stake)
    active = extend(first, height + 2, "P", f"{label}-repair-2")
    height += 2
    require(f"U reorganized away from {label}", base.block_status("U", bad.hash) == "valid-fork")
    require(f"P still marks {label} invalid", base.block_status("P", bad.hash) == "invalid")
    for node in ("P", "U"):
        require(f"{node} restored {form} input after {spec['label']}",
                base.gettxout(node, prevout[0], prevout[1]) is not None)
    return height, active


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


def activation_boundary_case(parent, boundary_fund, key, fee, branch_stakes):
    """Derive the parent boundary from RPC and test both rules on either side."""
    cap_weight = 400_000
    cap_inputs = 74 if PROFILE_NAME == "mldsa65" else 103
    require("activation boundary starts on a shared LOCKED_IN tip", rpc("P", "getbestblockhash") == parent
            and rpc("U", "getbestblockhash") == parent)
    deployment("locked_in")

    # Do not infer the boundary from a height or from VersionBits' since value.
    # Extend ordinary blocks until the node reports ACTIVE for the next block,
    # then invalidate that probe. Its parent T is exactly the last tip for which
    # the next block is not ACTIVE. Retain every kernel for the later no-signal
    # branch, including the invalidated probe at T+1.
    for _ in range(16):
        height = rpc("P", "getblockcount")
        branch_stakes[height + 1] = base.stake_pool.pop(0)
        probe = extend(parent, height + 1, "P", f"boundary-probe-{height + 1}",
                       kernel=branch_stakes[height + 1])
        status = rpc("P", "getblockchaininfo")["softforks"]["pqmldsa"]["bip9"]["status"]
        if status == "active":
            deployment("active")
            for node in ("P", "U"):
                rpc(node, "invalidateblock", probe)
                require(f"{node} discards the ACTIVE probe and returns to its parent",
                        rpc(node, "getblockcount") == height and rpc(node, "getbestblockhash") == parent)
            agree(parent)
            deployment("locked_in")
            break
        require("ordinary boundary probes remain LOCKED_IN until the RPC transition", status == "locked_in")
        parent = probe
    else:
        raise RuntimeError("PQ deployment did not reach ACTIVE within 16 boundary probes")

    boundary_height = rpc("P", "getblockcount")
    require("activation boundary is the last shared parent whose child uses old rules",
            rpc("P", "getbestblockhash") == parent and rpc("U", "getbestblockhash") == parent)

    def spend(index, valid):
        coin = outpoint(boundary_fund, index)
        tx = unsigned_spend(coin, fee)
        witness = key.witness(tx, 0, key.script(), coin[2])
        if not valid:
            tx.vout[0].nValue -= 1
            tx.rehash()
        set_witness(tx, 0, witness)
        return tx

    def over_cap_spend(first):
        coins = [outpoint(boundary_fund, index) for index in range(first, first + cap_inputs)]
        tx = base.make_tx([(coin[0], coin[1], None) for coin in coins],
                          [(sum(coin[2] for coin in coins) - fee, P2PK)])
        for index, coin in enumerate(coins):
            set_witness(tx, index, key.witness(tx, index, key.script(), coin[2]))
        return tx

    # These two kernels are restored by invalidateblock and are deliberately
    # reused on the independent cap branch below.
    boundary_stake = base.stake_pool.pop(0)
    active_stake = base.stake_pool.pop(0)
    bad_signature = spend(0, False)
    deployment("locked_in")
    before = make_block(parent, boundary_height + 1, "boundary-invalid-signature-pre-active", (bad_signature,),
                        kernel=boundary_stake)
    send_block("P", before)
    send_block("U", before)
    agree(before.hash)
    require("invalid signature is valid in the last block whose parent is not ACTIVE",
            rpc("P", "getblock", before.hash)["confirmations"] == 1
            and rpc("U", "getblock", before.hash)["confirmations"] == 1)

    next_bad_signature = spend(1, False)
    deployment("active")
    after = make_block(before.hash, boundary_height + 2, "boundary-invalid-signature-parent-active",
                       (next_bad_signature,), kernel=active_stake)
    send_block("P", after, "invalid", ERR_SIGNATURE, mandatory=True)
    send_block("U", after)
    require("signature rule tightens exactly when the parent becomes ACTIVE",
            rpc("P", "getbestblockhash") == before.hash and rpc("U", "getbestblockhash") == after.hash)

    # Build a separate branch from the same parent for the cap boundary. U's
    # accepted child and P's rejected candidate disappear with this invalidation.
    drop_peer("P", "U")
    for node in ("P", "U"):
        rpc(node, "invalidateblock", before.hash)
        require(f"{node} returns to the shared pre-ACTIVE parent after signature fixture",
                rpc(node, "getbestblockhash") == parent)
    deployment("locked_in")

    cap_spend = over_cap_spend(2)
    spend_weight = 3 * len(cap_spend.serialize_without_witness()) + len(cap_spend.serialize_with_witness())
    require("boundary transaction exceeds the default block cap", spend_weight > cap_weight)
    cap_before = make_block(parent, boundary_height + 1, "boundary-over-cap-pre-active", (cap_spend,),
                            kernel=boundary_stake)
    send_block("P", cap_before)
    send_block("U", cap_before)
    agree(cap_before.hash)
    require("over-cap block is valid in the last block whose parent is not ACTIVE",
            rpc("P", "getblock", cap_before.hash)["confirmations"] == 1
            and rpc("U", "getblock", cap_before.hash)["confirmations"] == 1)

    next_cap_spend = over_cap_spend(2 + cap_inputs)
    next_weight = 3 * len(next_cap_spend.serialize_without_witness()) + len(next_cap_spend.serialize_with_witness())
    require("next boundary transaction also exceeds the block cap", next_weight > cap_weight)
    deployment("active")
    cap_after = make_block(cap_before.hash, boundary_height + 2, "boundary-over-cap-parent-active",
                           (next_cap_spend,), kernel=active_stake)
    send_block("P", cap_after, "invalid", "bad-pqcap-weight")
    send_block("U", cap_after)
    require("cap rule tightens exactly when the parent becomes ACTIVE",
            rpc("P", "getbestblockhash") == cap_before.hash and rpc("U", "getbestblockhash") == cap_after.hash)
    log(f"ACTIVATION-BOUNDARY profile={PROFILE_NAME} parent_height={boundary_height} "
        f"pre_active_height={boundary_height + 1} active_parent_height={boundary_height + 1} "
        f"cap={cap_weight} first_weight={spend_weight} second_weight={next_weight} inputs_per_spend={cap_inputs}")

    for node in ("P", "U"):
        rpc(node, "invalidateblock", cap_before.hash)
        require(f"{node} returns to the shared pre-ACTIVE parent after cap fixture",
                rpc(node, "getbestblockhash") == parent)
        require(f"{node} restores every boundary fixture input",
                all(base.gettxout(node, boundary_fund.hash, index) is not None
                    for index in range(2 + 2 * cap_inputs)))
    add_peer("P", "U")
    agree(parent)
    deployment("locked_in")
    return parent, boundary_height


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
    funding, legacy_funding, boundary_funding, *base.stake_pool = pow_coins
    agree(hashes[-1])
    ok, value = base.rpc_try("U", "generatetodescriptor", 1, desc)
    require("both builds share the PoW cutoff at 110", not ok or not value)
    common = extend(hashes[-1], 111, "U", "legacy-before-signal")
    require("P confirms legacy PoS without signal", rpc("P", "getblock", common)["flags"] == "proof-of-stake")
    deployment("started")

    log(f"PQ consensus profile: {PROFILE_NAME} (id={PROFILE:#04x})")
    key = MlDsaKey()
    alternate = MlDsaKey()
    other_key = MlDsaKey(OTHER_PROFILE)
    profile_cases = new_profile_cases(key, other_key)
    pq_script = key.script()
    fee = 100_000
    pkh_desc = rpc("U", "getdescriptorinfo", f"wpkh({base.PUB.hex()})")["descriptor"]
    address = rpc("U", "deriveaddresses", pkh_desc)[0]
    wpkh = bytes.fromhex(rpc("U", "validateaddress", address)["scriptPubKey"])
    p2pkh = b"\x76\xa9\x14" + wpkh[2:] + b"\x88\xac"
    boundary_output_count = 2 + 2 * (74 if PROFILE_NAME == "mldsa65" else 103)
    boundary_outputs = [(COIN // 100, pq_script)] * boundary_output_count
    boundary_fund = base.make_tx(
        [(boundary_funding[0], boundary_funding[1], P2PK)],
        boundary_outputs + [(boundary_funding[2] - sum(value for value, _ in boundary_outputs) - fee, P2PK)])
    outputs = [(10 * COIN, pq_script)] * 10 + [(10 * COIN, key.script(OTHER_PROFILE["id"]))]
    outputs += [(COIN, spec["script"]) for spec in profile_cases]
    native_change_index = len(outputs)
    fund = base.make_tx([(funding[0], funding[1], P2PK)],
                        outputs + [(funding[2] - sum(v for v, _ in outputs) - fee, P2PK)])
    pool(fund, "funding before activation (RPC probe only)", {"P": False, "U": True})

    start("B", "U", 3)
    add_peer("B", "U")
    agree(common, ("B",))
    drop_peer("B", "U")

    active = common
    branch_stakes = {}
    for height in range(112, 116):
        branch_stakes[height] = base.stake_pool.pop(0)
        boundary_txs = (boundary_fund,) if height == 112 else ()
        active = extend(active, height, "P", f"signal-{height}", boundary_txs,
                        signal=height in (112, 113, 114), kernel=branch_stakes[height])
        if height in (114, 115):
            deployment({114: "started", 115: "locked_in"}[height])
    active, boundary_height = activation_boundary_case(active, boundary_fund, key, fee, branch_stakes)
    active = extend(active, boundary_height + 1, "P", "signal-first-active",
                    kernel=branch_stakes[boundary_height + 1])
    deployment("active")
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
    for _ in range(8):
        set_witness(pq, 0, key.witness(pq, 0, pq_script, coin[2]))
        stripped = len(pq.serialize_without_witness())
        vsize = (3 * stripped + len(pq.serialize_with_witness()) + 3) // 4
        pay = max(1, vsize * sat_per_k // 1000)
        if pq.vout[0].nValue == coin[2] - pay:
            break
        pq.vout[0].nValue = coin[2] - pay
    else:
        raise RuntimeError("PQ fee did not stabilize")
    set_witness(pq, 0, key.witness(pq, 0, pq_script, coin[2]))
    pool(pq, f"valid {PROFILE_NAME} spend", {"P": True, "U": False})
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
    measure(ACTIVE_PROFILE["algorithm"].replace("ml_dsa_", "ML-DSA-").upper(), pq,
            block_data[pq.hash], pq_script, coin[2])
    measure("P2WPKH", ecdsa, block_data[ecdsa.hash], wpkh, ecdsa_coin[2])

    height, active = 123, good.hash
    malformed = (
        ("missing-signature", ERR_STACK),
        ("wrong-signature", ERR_SIGNATURE),
        ("altered-output", ERR_SIGNATURE),
        ("wrong-key", ERR_COMMITMENT),
        ("wrong-length", ERR_ELEMENT),
        ("extra-item", ERR_STACK),
        ("wrong-signed-amount", ERR_SIGNATURE),
        ("wrong-signed-script", ERR_SIGNATURE),
        ("wrong-profile", ERR_COMMITMENT),
        ("wrong-signed-profile", ERR_SIGNATURE),
        ("classical-only", ERR_ELEMENT),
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
                              hash_profile=OTHER_PROFILE["id"] if label == "wrong-signed-profile" else PROFILE)
        if label == "missing-signature":
            witness = witness[:2]
        elif label == "wrong-signature":
            sig = witness[2]
            witness[2] = sig[:-1] + bytes([sig[-1] ^ 1])
        elif label == "altered-output":
            spend.vout[0].nValue -= 1
        elif label == "wrong-key":
            witness = alternate.witness(spend, 0, script, prevout[2])
        elif label == "wrong-length":
            witness[1] = witness[1][:-1]
        elif label == "extra-item":
            witness.append(b"classical")
        elif label == "classical-only":
            sighash = SegwitV0SignatureHash(script, spend, 0, SIGHASH_ALL, prevout[2])
            witness = [bytes([PROFILE]), base.PUB, base.KEY.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])]
        set_witness(spend, 0, witness)
        pool(spend, label, {"P": False, "U": False}, p_reason=reason)
        # P rejects the bad block, so its stake remains unspent on the shared parent.
        # Reuse that exact mature coin for the competing repair block at the same height.
        bad_stake = base.stake_pool.pop(0)
        bad = make_block(active, height + 1, label, (spend,), kernel=bad_stake)
        send_block("P", bad, "invalid", reason, mandatory=True)
        send_block("U", bad)
        first = extend(active, height + 1, "P", f"repair-1-{i}", agree_nodes=False, kernel=bad_stake)
        active = extend(first, height + 2, "P", f"repair-2-{i}")
        height += 2
        require(f"U reorganized away from {label}", base.block_status("U", bad.hash) == "valid-fork")
        require(f"P still marks {label} invalid", base.block_status("P", bad.hash) == "invalid")
        for node in ("P", "U"):
            require(f"{node} restored input after {label}",
                    base.gettxout(node, prevout[0], prevout[1]) is not None)

    # New profile rules are exercised against committed programs and signatures,
    # not merely against malformed data that would fail for an unrelated reason.
    for offset, spec in enumerate(profile_cases):
        height, active = exercise_profile_case(spec, "native", outpoint(fund, 11 + offset),
                                               fee, height, active)

    # Fund native-equivalent P2SH-wrapped programs only after ACTIVE. Output 12
    # uses the other known profile for the commitment failure; outputs 13-16
    # exercise mixed spends and both coinstake positions. Output 17 is the
    # classical input. Outputs 18 onward are the new wrapped profile cases.
    wrapped_redeem = pq_script
    wrapped_script = p2sh_script(wrapped_redeem)
    wrong_profile_redeem = key.script(OTHER_PROFILE["id"])
    wrong_profile_wrapped = p2sh_script(wrong_profile_redeem)
    wrapped_outputs = [(COIN, wrapped_script)] * 12
    wrapped_outputs.append((COIN, wrong_profile_wrapped))
    wrapped_outputs += [(COIN, wrapped_script)] * 4
    wrapped_outputs.append((COIN, P2PK))
    wrapped_outputs += [(COIN, p2sh_script(spec["script"])) for spec in profile_cases]
    wrapped_change = fund.vout[native_change_index].nValue - sum(value for value, _ in wrapped_outputs) - fee
    wrapped_fund = base.make_tx([(fund.hash, native_change_index, P2PK)],
                                wrapped_outputs + [(wrapped_change, P2PK)])
    pool(wrapped_fund, "wrapped PQ funding after ACTIVE", {"P": True, "U": True})
    require("U admits wrapped PQ funding", rpc("U", "sendrawtransaction", ToHex(wrapped_fund)) == wrapped_fund.hash)
    require("wrapped funding relays to P", base.relay_wait(wrapped_fund.hash, "P"))
    height += 1
    active = extend(active, height, "P", "wrapped-fund-active", (wrapped_fund,))
    wrapped_fund_height = height
    wrapped_fund_hash = active
    for node in ("P", "U"):
        require(f"{node} confirms wrapped PQ funding", base.gettxout(node, wrapped_fund.hash, 0) is not None)

    # A valid wrapped spend uses the redeem script OP_1 <32> as its BIP143
    # spent script. U must accept exactly the same block as P (soft-fork rule).
    wrapped_valid = wrapped_spend(outpoint(wrapped_fund, 0), wrapped_redeem, fee)
    set_witness(wrapped_valid, 0, key.witness(wrapped_valid, 0, wrapped_redeem, outpoint(wrapped_fund, 0)[2]))
    wrapped_good = make_block(active, height + 1, "valid-wrapped-pq", (wrapped_valid,))
    send_block("P", wrapped_good)
    agree(wrapped_good.hash)
    height, active = height + 1, wrapped_good.hash
    for node in ("P", "U"):
        require(f"{node} spent the valid wrapped input", base.gettxout(node, wrapped_fund.hash, 0) is None)
    log(f"U and P accepted the same valid wrapped ML-DSA spend {wrapped_valid.hash}")

    # Keep every native 1B negative variant in wrapped form, and add a signature
    # over the outer P2SH script. The latter must not replace the effective
    # redeem script in the PQ sighash.
    wrapped_malformed = (
        ("missing-signature", 1, ERR_STACK),
        ("wrong-signature", 2, ERR_SIGNATURE),
        ("wrong-key", 3, ERR_COMMITMENT),
        ("wrong-length", 4, ERR_ELEMENT),
        ("extra-item", 5, ERR_STACK),
        ("outer-script-signature", 6, ERR_SIGNATURE),
        ("altered-output", 7, ERR_SIGNATURE),
        ("wrong-signed-amount", 8, ERR_SIGNATURE),
        ("wrong-signed-script", 9, ERR_SIGNATURE),
        ("wrong-signed-profile", 10, ERR_SIGNATURE),
        ("classical-only", 11, ERR_ELEMENT),
        ("wrong-profile", 12, ERR_COMMITMENT),
    )
    for i, (label, index, reason) in enumerate(wrapped_malformed, 1):
        prevout = outpoint(wrapped_fund, index)
        redeem = wrong_profile_redeem if label == "wrong-profile" else wrapped_redeem
        outer = wrapped_fund.vout[index].scriptPubKey
        spend = wrapped_spend(prevout, redeem, fee)
        sign_script = outer if label == "outer-script-signature" else redeem
        if label == "wrong-signed-script":
            sign_script = alternate.script()
        witness = key.witness(spend, 0, sign_script,
                              prevout[2] + (label == "wrong-signed-amount"),
                              hash_profile=OTHER_PROFILE["id"] if label == "wrong-signed-profile" else PROFILE)
        if label == "missing-signature":
            witness = witness[:2]
        elif label == "wrong-signature":
            sig = witness[2]
            witness[2] = sig[:-1] + bytes([sig[-1] ^ 1])
        elif label == "altered-output":
            spend.vout[0].nValue -= 1
        elif label == "wrong-key":
            witness = alternate.witness(spend, 0, redeem, prevout[2])
        elif label == "wrong-length":
            witness[1] = witness[1][:-1]
        elif label == "extra-item":
            witness.append(b"classical")
        elif label == "classical-only":
            sighash = SegwitV0SignatureHash(redeem, spend, 0, SIGHASH_ALL, prevout[2])
            witness = [bytes([PROFILE]), base.PUB, base.KEY.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])]
        set_witness(spend, 0, witness)
        wrapped_label = f"wrapped-{label}"
        pool(spend, wrapped_label, {"P": False, "U": False}, p_reason=reason)
        bad_stake = base.stake_pool.pop(0)
        bad = make_block(active, height + 1, wrapped_label, (spend,), kernel=bad_stake)
        send_block("P", bad, "invalid", reason, mandatory=True)
        send_block("U", bad)
        first = extend(active, height + 1, "P", f"wrapped-repair-1-{i}", agree_nodes=False, kernel=bad_stake)
        active = extend(first, height + 2, "P", f"wrapped-repair-2-{i}")
        height += 2
        require(f"U reorganized away from {wrapped_label}", base.block_status("U", bad.hash) == "valid-fork")
        require(f"P still marks {wrapped_label} invalid", base.block_status("P", bad.hash) == "invalid")
        for node in ("P", "U"):
            require(f"{node} restored wrapped input after {label}",
                    base.gettxout(node, prevout[0], prevout[1]) is not None)

    for offset, spec in enumerate(profile_cases):
        height, active = exercise_profile_case(spec, "wrapped", outpoint(wrapped_fund, 18 + offset),
                                               fee, height, active)

    # A classical input cannot hide an invalid wrapped PQ input in the same tx.
    classical_coin = outpoint(wrapped_fund, 17)
    mixed_bad = mixed_wrapped_spend(classical_coin, outpoint(wrapped_fund, 13), wrapped_redeem, fee)
    mixed_witness = key.witness(mixed_bad, 1, wrapped_redeem, outpoint(wrapped_fund, 13)[2])
    mixed_witness[2] = mixed_witness[2][:-1] + bytes([mixed_witness[2][-1] ^ 1])
    set_witness(mixed_bad, 1, mixed_witness)
    pool(mixed_bad, "mixed classical and invalid wrapped PQ", {"P": False, "U": False}, p_reason=ERR_SIGNATURE)
    mixed_stake = base.stake_pool.pop(0)
    mixed_bad_block = make_block(active, height + 1, "mixed-invalid-wrapped", (mixed_bad,), kernel=mixed_stake)
    send_block("P", mixed_bad_block, "invalid", "signature verification failed", mandatory=True)
    send_block("U", mixed_bad_block)
    first = extend(active, height + 1, "P", "mixed-repair-1", agree_nodes=False, kernel=mixed_stake)
    active = extend(first, height + 2, "P", "mixed-repair-2")
    height += 2
    require("U reorganized away from mixed invalid wrapped spend",
            base.block_status("U", mixed_bad_block.hash) == "valid-fork")
    for node in ("P", "U"):
        require(f"{node} restored mixed wrapped input", base.gettxout(node, wrapped_fund.hash, 13) is not None)
        require(f"{node} restored mixed classical input", base.gettxout(node, classical_coin[0], classical_coin[1]) is not None)

    mixed_good = mixed_wrapped_spend(classical_coin, outpoint(wrapped_fund, 14), wrapped_redeem, fee)
    set_witness(mixed_good, 1, key.witness(mixed_good, 1, wrapped_redeem, outpoint(wrapped_fund, 14)[2]))
    mixed_good_block = make_block(active, height + 1, "mixed-valid-wrapped", (mixed_good,))
    send_block("P", mixed_good_block)
    agree(mixed_good_block.hash)
    height, active = height + 1, mixed_good_block.hash
    for node in ("P", "U"):
        require(f"{node} spent mixed valid wrapped input", base.gettxout(node, wrapped_fund.hash, 14) is None)
        require(f"{node} spent mixed valid classical input", base.gettxout(node, classical_coin[0], classical_coin[1]) is None)

    # Wrapped PQ is forbidden as an extra coinstake input even though the
    # classical kernel is valid. U accepts under its old rules, then reorgs.
    wrapped_extra = outpoint(wrapped_fund, 16)
    base.stake_heights[wrapped_extra[:2]] = (wrapped_fund_height, wrapped_fund_hash)
    wrapped_script_sig = CScript([bytes(wrapped_redeem)])
    wrapped_coinstake = make_block(active, height + 1, "wrapped-pq-coinstake-extra",
                                   extra=wrapped_extra, input_overrides={1: (wrapped_script_sig, [])})
    pool(wrapped_coinstake.vtx[1], "wrapped coinstake cannot enter either mempool", {"P": False, "U": False})
    send_block("P", wrapped_coinstake, "invalid", "bad-pqmldsa-coinstake-input")
    send_block("U", wrapped_coinstake)
    first = extend(active, height + 1, "P", "wrapped-stake-repair-1", agree_nodes=False)
    active = extend(first, height + 2, "P", "wrapped-stake-repair-2")
    height += 2
    require("U reorganized away from the wrapped PQ coinstake",
            base.block_status("U", wrapped_coinstake.hash) == "valid-fork")
    for node in ("P", "U"):
        require(f"{node} restored wrapped extra coinstake input",
                base.gettxout(node, wrapped_extra[0], wrapped_extra[1]) is not None)

    # The wrapped prevoutStake fixture is rejected by both nodes during legacy
    # block-signature recovery before ConnectBlock can classify the input. The
    # separate extra-input case above proves the PQ-specific coinstake ban.
    wrapped_kernel_coin = outpoint(wrapped_fund, 15)
    base.stake_heights[wrapped_kernel_coin[:2]] = (wrapped_fund_height, wrapped_fund_hash)
    wrapped_kernel = make_block(active, height + 1, "wrapped-pq-kernel", kernel=wrapped_kernel_coin,
                                kernel_script=None, input_overrides={0: (wrapped_script_sig, [])})
    wrapped_probe = subprocess.check_output(
        [str(VERIFY_BENCH), ToHex(wrapped_kernel.vtx[1]), wrapped_script.hex(), str(wrapped_kernel_coin[2]), "0"],
        text=True, timeout=20).strip()
    require("the exact wrapped PQ kernel script passes SCRIPT_VERIFY_NONE without a signature",
            wrapped_probe.startswith("median_ns="), wrapped_probe)
    send_block("P", wrapped_kernel, "unknown", "Failed signature check")
    send_block("U", wrapped_kernel, "unknown", "Failed signature check")
    first = extend(active, height + 1, "P", "wrapped-kernel-repair-1", agree_nodes=False)
    active = extend(first, height + 2, "P", "wrapped-kernel-repair-2")
    height += 2
    for node in ("P", "U"):
        require(f"{node} kept wrapped prevoutStake unspent",
                base.gettxout(node, wrapped_kernel_coin[0], wrapped_kernel_coin[1]) is not None)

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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(PROFILES),
                        default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    set_profile(args.profile)
    run_id = args.run_id
    if not re.fullmatch(r"run-[0-9]+", run_id):
        sys.exit("expected a fresh run-NN identifier")
    workdir = Path(os.environ.get("PQ_WORKDIR", HERE)).resolve()
    base.RUN = workdir / "run" / run_id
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
