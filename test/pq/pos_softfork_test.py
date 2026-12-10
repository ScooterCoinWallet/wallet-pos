#!/usr/bin/env python3
# Shared synthetic PoS staker for the PQ suites; syntax check: python3 -m py_compile pos_softfork_test.py
"""Reusable regtest chain builder imported by the ML-DSA and wallet suites.

The retired 1A marker suite used this file directly. Its fixed-height marker
rule is not present on this branch, so only the imported chain machinery is
maintained here. The harness creates synthetic keys in memory, builds and signs
PoS fixtures, and delivers blocks over loopback P2P. Nodes perform full PoS and
script validation themselves.
"""

import hashlib
import http.client
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import time
import base64
import socket
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
FRAMEWORK = Path(os.environ.get("PQ_FUNCTIONAL_FRAMEWORK", REPO_ROOT / "test" / "functional")).resolve()
sys.path.insert(0, str(FRAMEWORK))

from test_framework.key import ECKey  # noqa: E402
from test_framework.messages import (  # noqa: E402
    COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, hash256,
    ser_string, ser_uint256, uint256_from_str, FromHex, ToHex,
)
from test_framework.script import (  # noqa: E402
    CScript, LegacySignatureHash, OP_1, OP_CHECKSIG, SIGHASH_ALL,
)

COIN = 100_000_000
ACTIVATION_HEIGHT = 117      # must match v1-marker-softfork.patch
LAST_POW_BLOCK = 110         # must match regtest-pos-adaptation.patch
POS_BITS = 0x207FFFFF        # compact form of the regtest posLimit
MARKER = b"poc"
RUN = Path(os.environ.get("PQ_WORKDIR", HERE / "run"))
LOG = HERE / "pos-softfork-run.log"

NODES = {
    "U": {"bin": Path(os.environ.get("PQ_U_DAEMON", HERE / "base-scootercoind")),
          "p2p": 29001, "rpc": 29011, "label": "regtest-adaptation build"},
    "P": {"bin": Path(os.environ.get("PQ_P_DAEMON", HERE / "pq-scootercoind")),
          "p2p": 29002, "rpc": 29012, "label": "PQ branch build"},
}

_log = None
results = []


def log(msg=""):
    print(msg)
    _log.write(msg + "\n")
    _log.flush()


def check(label, ok, detail=""):
    results.append((label, bool(ok)))
    log(f"CHECK {'PASS' if ok else 'FAIL'}: {label}" + (f" ({detail})" if detail else ""))


# ---------------------------------------------------------------- RPC

class RPCError(Exception):
    def __init__(self, err):
        super().__init__(err.get("message"))
        self.code = err.get("code")
        self.message = err.get("message")


def rpc(node, method, *params, quiet=False):
    cfg = NODES[node]
    conn = http.client.HTTPConnection("127.0.0.1", cfg["rpc"], timeout=120)
    auth = base64.b64encode(f"poc:{cfg['password']}".encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
    conn.request("POST", "/", body, {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    resp = json.loads(conn.getresponse().read().decode())
    conn.close()
    if resp.get("error"):
        if not quiet:
            log(f"  rpc {node} {method} -> error code={resp['error'].get('code')} message={resp['error'].get('message')!r}")
        raise RPCError(resp["error"])
    return resp["result"]


def rpc_try(node, method, *params):
    """Logged call that returns (ok, result_or_message)."""
    try:
        res = rpc(node, method, *params, quiet=True)
        shown = res if not isinstance(res, (dict, list)) or len(json.dumps(res)) < 300 else "<json>"
        log(f"  rpc {node} {method} -> ok result={shown!r}")
        return True, res
    except RPCError as e:
        log(f"  rpc {node} {method} -> error code={e.code} message={e.message!r}")
        return False, e.message


def wait_for(desc, fn, laps=120, pause=0.5):
    for _ in range(laps):
        if fn():
            return True
        time.sleep(pause)
    log(f"  wait_for timed out: {desc}")
    return False


# ---------------------------------------------------------------- nodes

procs = {}


def start_node(node):
    cfg = NODES[node]
    datadir = RUN / node
    datadir.mkdir(parents=True)
    cfg["password"] = secrets.token_hex(24)
    pwfile = RUN / f"rpcpassword-{node}"
    pwfile.write_text(cfg["password"] + "\n")
    os.chmod(pwfile, 0o600)
    conf = datadir / "scootercoin.conf"
    lines = ["regtest=1", "[regtest]", "rpcuser=poc", f"rpcpassword={cfg['password']}"]
    conf.write_text("\n".join(lines) + "\n")
    os.chmod(conf, 0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", f"-conf={conf}", "-regtest", "-server=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4",
        f"-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={cfg['rpc']}",
        f"-port={cfg['p2p']}", "-par=1", "-persistmempool=0", "-printtoconsole=0",
        f"-mocktime={cfg['mocktime']}", "-debug=net", "-debug=validation",
    ]
    args += ["-listen=1", f"-bind=127.0.0.1:{cfg['p2p']}"]
    if node == "P":
        args += [f"-connect=127.0.0.1:{NODES['U']['p2p']}"]
    shown = [a if "conf=" not in a and "datadir=" not in a else a.split("=")[0] + "=<run>/" + node for a in args[1:]]
    log(f"start {node} ({cfg['label']}): {cfg['bin'].name} {' '.join(shown)}")
    procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def up():
        try:
            rpc(node, "getblockcount", quiet=True)
            return True
        except Exception:
            return False
    assert wait_for(f"{node} RPC", up, laps=240), f"{node} did not start"


def stop_nodes():
    for node in list(procs):
        try:
            rpc_try(node, "stop")
        except Exception as e:  # pragma: no cover - reported, not hidden
            log(f"  stop {node} raised {e!r}")
    for node, p in procs.items():
        try:
            code = p.wait(timeout=120)
            log(f"node {node} process exited with code {code}")
        except subprocess.TimeoutExpired:
            log(f"node {node} did not exit within 120 s after RPC stop")


def set_time(t):
    for node in NODES:
        rpc(node, "setmocktime", t, quiet=True)


# ---------------------------------------------------------------- P2P delivery
# v0.20.1's submitblock decodes a CBlockPoW and drops prevoutStake and vchBlockSig
# (src/core_read.cpp DecodeHexBlk), so a PoS block cannot be handed over by RPC.
# The harness therefore delivers each block the way a staker's block propagates:
# as a "block" message from a peer on 127.0.0.1.

MAGIC = bytes.fromhex("f1ed86c2")   # regtest pchMessageStart


def p2p_frame(cmd, payload):
    return MAGIC + cmd.encode().ljust(12, b"\x00") + struct.pack("<I", len(payload)) + hash256(payload)[:4] + payload


def p2p_addr(port):
    return struct.pack("<Q", 9) + bytes(10) + b"\xff\xff" + bytes([127, 0, 0, 1]) + struct.pack(">H", port)


class Peer:
    def __init__(self, node):
        self.sock = socket.create_connection(("127.0.0.1", NODES[node]["p2p"]), timeout=60)
        self.buf = b""
        version = (struct.pack("<iQq", 70015, 9, NODES[node].get("now", 0)) + p2p_addr(NODES[node]["p2p"])
                   + p2p_addr(0) + struct.pack("<Q", secrets.randbits(64))
                   + ser_string(b"/pq-softfork-poc-harness/") + struct.pack("<i", 0) + b"\x00")
        self.send("version", version)
        got_version = got_verack = False
        while not (got_version and got_verack):
            cmd, payload = self.recv()
            if cmd == "version":
                got_version = True
                self.send("verack", b"")
            elif cmd == "verack":
                got_verack = True

    def send(self, cmd, payload):
        self.sock.sendall(p2p_frame(cmd, payload))

    def recv(self):
        while len(self.buf) < 24:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed the connection")
            self.buf += chunk
        length = struct.unpack("<I", self.buf[16:20])[0]
        while len(self.buf) < 24 + length:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed the connection")
            self.buf += chunk
        cmd = self.buf[4:16].rstrip(b"\x00").decode()
        payload = self.buf[24:24 + length]
        self.buf = self.buf[24 + length:]
        return cmd, payload

    def deliver(self, raw):
        """Send a block, then a ping; the pong proves the block message was processed."""
        self.send("block", raw)
        nonce = struct.pack("<Q", secrets.randbits(64))
        self.send("ping", nonce)
        while True:
            cmd, payload = self.recv()
            if cmd == "ping":
                self.send("pong", payload)
            elif cmd == "pong" and payload == nonce:
                return "processed (pong received)"

    def close(self):
        self.sock.close()


def deliver_block(node, blk):
    try:
        peer = Peer(node)
    except Exception as e:
        return f"handshake failed: {e}"
    try:
        return peer.deliver(bytes.fromhex(blk.hex))
    except (ConnectionError, OSError) as e:
        return f"node closed the harness connection: {e}"
    finally:
        peer.close()


def debug_tail(node, start):
    path = RUN / node / "regtest" / "debug.log"
    data = path.read_bytes()[start:]
    return len(path.read_bytes()), data.decode(errors="replace")


# ---------------------------------------------------------------- chain objects

KEY = ECKey()
KEY.set(secrets.token_bytes(32), True)  # synthetic, in memory only, never written
PUB = KEY.get_pubkey().get_bytes()
P2PK = CScript([PUB, OP_CHECKSIG])


def v1_script(label):
    return CScript([OP_1, hashlib.sha256(b"pq-softfork-poc " + label.encode()).digest()])


def sign_p2pk_input(tx, idx, script):
    sighash, err = LegacySignatureHash(script, tx, idx, SIGHASH_ALL)
    assert err is None
    tx.vin[idx].scriptSig = CScript([KEY.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])])


def make_tx(inputs, outputs, witnesses=None):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), n), b"", 0xFFFFFFFF) for txid, n, _ in inputs]
    tx.vout = [CTxOut(v, s) for v, s in outputs]
    for i, (_, _, script) in enumerate(inputs):
        if script is not None:
            sign_p2pk_input(tx, i, script)
    if witnesses:
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for i, stack in witnesses.items():
            tx.wit.vtxinwit[i].scriptWitness.stack = list(stack)
    tx.rehash()
    return tx


def merkle(hashes):
    level = [ser_uint256(h) for h in hashes]
    if not level:
        return 0
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return uint256_from_str(level[0])


class PosBlock:
    def __init__(self, prev_hash, height, ntime, stake, txs, tag):
        self.prev = int(prev_hash, 16)
        self.height = height
        self.ntime = ntime
        self.stake = stake            # (txid, n, value)
        self.txs = txs
        self.tag = tag
        self.build()

    def build(self):
        has_witness = any(not t.wit.is_null() for t in self.txs)
        cb = CTransaction()
        cb.nVersion = 2
        cb.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF), CScript([self.height, self.tag.encode()]), 0xFFFFFFFF)]
        cb.vout = [CTxOut(0, b"")]
        stake_txid, stake_n, stake_value = self.stake
        subsidy = (150 * COIN) >> (self.height // 150)
        cs = make_tx([(stake_txid, stake_n, P2PK)], [(0, b""), (stake_value + subsidy, P2PK)])
        body = [cs] + self.txs
        if has_witness:
            # ScooterCoin (src/consensus/merkle.cpp BlockWitnessMerkleRoot): the coinbase AND the
            # coinstake leaves are zero in a PoS block's witness tree.
            wroot = merkle([0, 0] + [t.calc_sha256(True) for t in self.txs])
            commitment = hash256(ser_uint256(wroot) + ser_uint256(0))
            cb.vout.append(CTxOut(0, b"\x6a\x24\xaa\x21\xa9\xed" + commitment))
            cb.wit.vtxinwit = [CTxInWitness()]
            cb.wit.vtxinwit[0].scriptWitness.stack = [ser_uint256(0)]
        cb.rehash()
        self.vtx = [cb] + body
        self.merkle = merkle([t.sha256 for t in self.vtx])
        base = struct.pack("<i", 0x20000000) + ser_uint256(self.prev) + ser_uint256(self.merkle) + \
            struct.pack("<III", self.ntime, POS_BITS, 0)
        stake_bytes = ser_uint256(int(stake_txid, 16)) + struct.pack("<I", stake_n)
        self.hash = hash256(base)[::-1].hex()            # v0.20.1 block ID: 80-byte header
        sign_hash = hash256(base + stake_bytes)          # GetHashWithoutSign
        self.sig = KEY.sign_ecdsa(sign_hash)
        raw = base + stake_bytes + ser_string(self.sig)
        raw += bytes([len(self.vtx)]) if len(self.vtx) < 253 else b""
        assert len(self.vtx) < 253
        for t in self.vtx:
            raw += t.serialize_with_witness()
        self.hex = raw.hex()


def any_node(method, block_hash, *extra):
    """Ask U first, then P: a side-branch block may be known by only one node."""
    for node in NODES:
        try:
            return rpc(node, method, block_hash, *extra, quiet=True)
        except RPCError:
            continue
    raise RPCError({"code": -5, "message": f"{block_hash} unknown to both nodes"})


def kernel_ok(prev_hash, ntime, stake):
    """Pre-compute the kernel so we do not hand the nodes a block that fails it."""
    prev = any_node("getblock", prev_hash)
    txid, n, value = stake
    coin_block = any_node("getblockheader", stake_heights[(txid, n)][1])
    ss = ser_uint256(int(prev["modifier"], 16)) + struct.pack("<I", coin_block["time"]) + \
        ser_uint256(int(txid, 16)) + struct.pack("<II", n, ntime)
    proof = uint256_from_str(hash256(ss))
    base_target = 0x7FFFFF << (8 * (0x20 - 3))
    target = (base_target * value) % (1 << 256)        # arith_uint256 multiplication wraps
    return proof <= target


stake_heights = {}
stake_pool = []
last_time = 0


all_blocks = {}


def stake_block(prev_hash, height, txs=(), tag="", via=()):
    """Build a valid PoS block on prev_hash. via: nodes to submitblock to, in order."""
    global last_time
    stake = stake_pool.pop(0)
    assert height - stake_heights[(stake[0], stake[1])][0] >= 100, "immature stake"
    prev = any_node("getblockheader", prev_hash)
    t = (max(last_time, prev["time"], prev["mediantime"]) // 16 + 1) * 16
    for _ in range(64):
        if kernel_ok(prev_hash, t, stake):
            break
        t += 16
    else:
        raise RuntimeError("no kernel found in 64 slots")
    last_time = t
    set_time(t)
    blk = PosBlock(prev_hash, height, t, stake, list(txs), tag or f"h{height}")
    all_blocks[blk.hash] = {"time": t, "height": height}
    outcome = {}
    for node in via:
        NODES[node]["now"] = t
        pos = (RUN / node / "regtest" / "debug.log").stat().st_size
        delivery = deliver_block(node, blk)
        _, text = debug_tail(node, pos)
        reasons = sorted({line.split("Z ", 1)[-1][:220] for line in text.splitlines()
                          if blk.hash in line and ("invalid" in line.lower() or "ERROR" in line or "failed" in line)
                          or "InvalidChainFound" in line or "ConnectBlock" in line and "fail" in line})
        status = block_status(node, blk.hash)
        outcome[node] = status
        log(f"  P2P block {tag or height} ({blk.hash[:16]}..., height {height}, {len(blk.hex)//2} bytes) to {node}: {delivery}; "
            f"node status: {status}")
        for r in reasons:
            log(f"    {node} debug.log: {r}")
    return blk, outcome


def relay_wait(txid, node):
    """Transaction inventory is trickled on a mockable Poisson timer, so a frozen
    mocktime stops relay. Advance both clocks one second per lap while waiting."""
    global last_time
    for _ in range(90):
        last_time += 1
        set_time(last_time)
        time.sleep(0.5)
        if txid in rpc(node, "getrawmempool", quiet=True):
            log(f"  {txid[:16]}... reached {node}'s mempool after the clock advanced to {last_time}")
            return True
    log(f"  {txid[:16]}... did not reach {node}'s mempool")
    return False


def tips():
    return {n: rpc(n, "getbestblockhash", quiet=True) for n in NODES}


def same_tip(expected=None, laps=120):
    def ok():
        t = tips()
        return t["U"] == t["P"] and (expected is None or t["U"] == expected)
    good = wait_for("same tip", ok, laps=laps)
    t = tips()
    return good, t


def block_status(node, h):
    for tip in rpc(node, "getchaintips", quiet=True):
        if tip["hash"] == h:
            return tip["status"]
    try:
        hdr = rpc(node, "getblockheader", h, quiet=True)
        return "in active chain" if hdr["confirmations"] > 0 else "known, not active"
    except RPCError:
        return "unknown"


def mempool_check(tx, label):
    """testmempoolaccept on both nodes; consensus is tested separately with blocks."""
    out = {}
    for node in NODES:
        ok, res = rpc_try(node, "testmempoolaccept", [ToHex(tx)])
        out[node] = res[0] if ok else res
        log(f"  mempool {node} {label}: allowed={out[node].get('allowed') if isinstance(out[node], dict) else out[node]}"
            f" reason={out[node].get('reject-reason') if isinstance(out[node], dict) else ''}")
    return out


def gettxout(node, txid, n):
    return rpc(node, "gettxout", txid, n, True, quiet=True)


# ---------------------------------------------------------------- scenario

def main():
    # Mock time starts at the real clock: v0.20.1 schedules inbound transaction trickle from
    # GetTimeMicros() (real time) but compares it with mockable time, so a mock clock far in
    # the past would silently stop relay towards inbound peers.
    t0 = int(time.time()) // 16 * 16
    if RUN.exists():
        shutil.rmtree(RUN)
    RUN.mkdir(mode=0o700)
    for n in NODES:
        NODES[n]["mocktime"] = t0
    interfaces = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True).stdout
    names = [line.split(": ")[1] for line in interfaces.splitlines()]
    log(f"network namespace interfaces: {names}")
    check("isolated network namespace has loopback only", names == ["lo"])
    for n in NODES:
        h = hashlib.sha256(NODES[n]["bin"].read_bytes()).hexdigest()
        log(f"binary {n}: {NODES[n]['bin'].name} sha256={h}")
    start_node("U")
    start_node("P")
    wait_for("peer connection", lambda: rpc("U", "getconnectioncount", quiet=True) >= 1
             and rpc("P", "getconnectioncount", quiet=True) >= 1, laps=120)
    peers_check("after start")

    # -- PoW prefix, allowed only up to LAST_POW_BLOCK (test adaptation, same in both builds)
    log("\n== 1. PoW prefix 1..110 (regtest adaptation) generated by U")
    desc = rpc("U", "getdescriptorinfo", f"pk({PUB.hex()})", quiet=True)["descriptor"]
    hashes = rpc("U", "generatetodescriptor", LAST_POW_BLOCK, desc, quiet=True)
    log(f"  rpc U generatetodescriptor {LAST_POW_BLOCK} pk(<synthetic pubkey>) -> {len(hashes)} blocks")
    for h, hsh in enumerate(hashes, start=1):
        blk = rpc("U", "getblock", hsh, 2, quiet=True)
        cb = blk["tx"][0]
        for v in cb["vout"]:
            if v["scriptPubKey"]["hex"] == P2PK.hex():
                stake_heights[(cb["txid"], v["n"])] = (h, hsh)
                if h >= 3:
                    stake_pool.append((cb["txid"], v["n"], round(v["value"] * COIN)))
                elif h == 1:
                    fund_coin = (cb["txid"], v["n"], round(v["value"] * COIN))
                else:
                    legacy_coin = (cb["txid"], v["n"], round(v["value"] * COIN))
        all_blocks[hsh] = {"time": blk["time"], "height": h}
    global last_time
    last_time = max(b["time"] for b in all_blocks.values())
    ok, t = same_tip(hashes[-1])
    check("both nodes on the same PoW tip at height 110", ok, t["U"][:16])
    ok, res = rpc_try("U", "generatetodescriptor", 1, desc)
    check("U refuses a PoW block at height 111 (nLastPOWBlock=110)", not ok or res == [], str(res)[:120])

    # -- 2. ordinary legacy PoS, alternately handed to each node
    log("\n== 2. Legacy PoS history 111..112")
    tip = hashes[-1]
    b111, _ = stake_block(tip, 111, tag="legacy-111", via=("U",))
    ok, t = same_tip(b111.hash)
    check("PoS block 111 staked via unpatched U is followed by P", ok)
    info = rpc("P", "getblock", b111.hash, quiet=True)
    log(f"  P getblock 111: flags={info.get('flags')} proofhash={info.get('proofhash', '')[:16]}...")
    check("block 111 is recorded as proof-of-stake", info.get("flags") == "proof-of-stake")
    b112, _ = stake_block(b111.hash, 112, tag="legacy-112", via=("P",))
    ok, t = same_tip(b112.hash)
    check("PoS block 112 staked via patched P is followed by U", ok)

    # -- 3. funding: create four 32-byte witness v1 outputs
    log("\n== 3. Funding block 113 creates witness v1 outputs (pre-activation)")
    fee = 100_000
    outs = [(10 * COIN, v1_script(f"V{i}")) for i in range(1, 5)]
    change = fund_coin[2] - sum(v for v, _ in outs) - fee
    fund = make_tx([(fund_coin[0], fund_coin[1], P2PK)], outs + [(change, P2PK)])
    log(f"  funding tx {fund.hash} outputs 0..3 = OP_1 <32 bytes>, size {len(fund.serialize())} bytes")
    m = mempool_check(fund, "funding tx (creates v1 outputs)")
    check("funding tx is standard on U", m["U"].get("allowed") is True)
    check("funding tx is standard on P", m["P"].get("allowed") is True)
    ok, _ = rpc_try("U", "sendrawtransaction", ToHex(fund))
    relayed = relay_wait(fund.hash, "P")
    check("funding tx relayed from U's mempool to P's mempool", ok and relayed)
    b113, _ = stake_block(b112.hash, 113, [fund], tag="fund-113", via=("U",))
    ok, t = same_tip(b113.hash)
    check("block 113 creating v1 outputs accepted by both", ok)
    check("mempools empty after 113", not rpc("U", "getrawmempool", quiet=True) and not rpc("P", "getrawmempool", quiet=True))
    V = {i: (fund.hash, i - 1, 10 * COIN) for i in range(1, 5)}
    for node in NODES:
        o = gettxout(node, fund.hash, 0)
        log(f"  {node} gettxout V1: type={o['scriptPubKey'].get('type')} address={o['scriptPubKey'].get('addresses')}")

    def spend(i, with_marker):
        vin_txid, vin_n, value = V[i]
        wit = {0: [MARKER]} if with_marker else None
        return make_tx([(vin_txid, vin_n, None)], [(value - fee, P2PK)], wit)

    # -- 4. pre-activation spend without the marker
    log("\n== 4. Block 114 (pre-activation) spends V1 WITHOUT the marker")
    s1 = spend(1, False)
    mempool_check(s1, "V1 spend without marker, pre-activation")
    b114, out = stake_block(b113.hash, 114, [s1], tag="nomark-114", via=("P", "U"))
    ok, t = same_tip(b114.hash)
    check("pre-activation spend without marker accepted by both (rule not yet active)", ok)
    b115, _ = stake_block(b114.hash, 115, tag="legacy-115", via=("U",))
    ok, t = same_tip(b115.hash)
    check("legacy block 115 followed by both", ok)

    # -- 5. reorganisation across the activation boundary
    log("\n== 5. Reorg across the boundary: 116x (V2 no marker, valid pre-activation) vs 116y-117y")
    s2 = spend(2, False)
    b116x, _ = stake_block(b115.hash, 116, [s2], tag="branch-x-116", via=("U",))
    ok, t = same_tip(b116x.hash)
    check("116x with V2 spend without marker (height 116 < 117) accepted by both", ok)
    check("V2 spent on U after 116x", gettxout("U", V[2][0], V[2][1]) is None)
    b116y, out = stake_block(b115.hash, 116, tag="branch-y-116", via=("P",))
    log(f"  P status of 116y after submit: {block_status('P', b116y.hash)}")
    b117y, out = stake_block(b116y.hash, 117, tag="branch-y-117", via=("P",))
    ok, t = same_tip(b117y.hash)
    check("both nodes reorganise from 116x to 116y-117y (crossing height 117)", ok, f"U={t['U'][:16]} P={t['P'][:16]}")
    for node in NODES:
        log(f"  {node}: 116x status={block_status(node, b116x.hash)}; mempool={rpc(node, 'getrawmempool', quiet=True)}")
        check(f"V2 unspent again on {node} after the reorg", gettxout(node, V[2][0], V[2][1]) is not None)
        check(f"V2 spend without marker not back in {node}'s mempool (policy)", s2.hash not in rpc(node, "getrawmempool", quiet=True))

    # -- 6. post-activation spend WITH the marker
    log("\n== 6. Block 118 (active) spends V3 WITH the marker")
    s3 = spend(3, True)
    log(f"  V3 spend {s3.hash} wtxid {s3.calc_sha256(True):064x} witness=[{MARKER!r}]")
    mempool_check(s3, "V3 spend with marker, post-activation")
    b118, out = stake_block(b117y.hash, 118, [s3], tag="mark-118", via=("P", "U"))
    ok, t = same_tip(b118.hash)
    check("post-activation spend WITH marker accepted by both", ok and out.get("P") == "active")

    # -- 7. post-activation spend WITHOUT the marker: the soft-fork split
    log("\n== 7. Block 119bad (active) spends V2 WITHOUT the marker (the same tx that was valid in 116x)")
    mempool_check(s2, "V2 spend without marker, post-activation")
    b119bad, out = stake_block(b118.hash, 119, [s2], tag="bad-119", via=("P", "U"))
    check("P rejects 119bad", out.get("P") == "invalid", str(out.get("P")))
    check("U accepts 119bad", out.get("U") == "active", str(out.get("U")))
    time.sleep(3)
    t = tips()
    log(f"  tips: U={t['U'][:16]} P={t['P'][:16]}")
    check("U's tip is 119bad, P's tip stays 118", t["U"] == b119bad.hash and t["P"] == b118.hash)
    log(f"  P status of 119bad: {block_status('P', b119bad.hash)}")
    check("P marks 119bad invalid", block_status("P", b119bad.hash) == "invalid")
    peers_check("after the invalid block")

    log("\n== 8. Upgraded stake extends 118; U reorganises away from its own 119bad")
    b119g, _ = stake_block(b118.hash, 119, tag="good-119", via=("P",))
    b120g, _ = stake_block(b119g.hash, 120, tag="good-120", via=("P",))
    ok, t = same_tip(b120g.hash)
    check("U reorganises from 119bad to 119g-120g", ok, f"U={t['U'][:16]} P={t['P'][:16]}")
    log(f"  U status of 119bad: {block_status('U', b119bad.hash)}; P status: {block_status('P', b119bad.hash)}")
    check("119bad is a valid side branch on U", block_status("U", b119bad.hash) == "valid-fork")
    for node in NODES:
        check(f"V2 unspent on {node} after the reorg", gettxout(node, V[2][0], V[2][1]) is not None)
        check(f"V3 spent on {node}", gettxout(node, V[3][0], V[3][1]) is None)

    log("\n== 9. Legacy payment relayed and staked by U after activation")
    pkh_desc = rpc("U", "getdescriptorinfo", f"pkh({PUB.hex()})", quiet=True)["descriptor"]
    pkh_addr = rpc("U", "deriveaddresses", pkh_desc, quiet=True)[0]
    P2PKH = bytes.fromhex(rpc("U", "validateaddress", pkh_addr, quiet=True)["scriptPubKey"])
    log(f"  legacy P2PKH destination {pkh_addr} script {P2PKH.hex()}")
    pay = make_tx([(legacy_coin[0], legacy_coin[1], P2PK)], [(COIN, P2PKH), (legacy_coin[2] - COIN - fee, P2PK)])
    mempool_check(pay, "legacy P2PK -> P2PKH payment")
    ok, _ = rpc_try("P", "sendrawtransaction", ToHex(pay))
    relayed = relay_wait(pay.hash, "U")
    check("legacy payment relayed from P to U", ok and relayed)
    b121, _ = stake_block(b120g.hash, 121, [pay], tag="legacy-121", via=("U",))
    ok, t = same_tip(b121.hash)
    check("U-staked block 121 with a legacy payment followed by P", ok)
    for node in NODES:
        info = rpc(node, "getblockchaininfo", quiet=True)
        log(f"  {node} getblockchaininfo: blocks={info['blocks']} bestblockhash={info['bestblockhash'][:16]} chainwork={info['chainwork'][-8:]}")
        log(f"  {node} getchaintips: " + json.dumps([{k: x[k] for k in ('height', 'status', 'branchlen')} | {'hash': x['hash'][:16]} for x in rpc(node, 'getchaintips', quiet=True)]))
    peers_check("at the end")


def peers_check(when):
    for node in NODES:
        peers = rpc(node, "getpeerinfo", quiet=True)
        rows = [(p["addr"], p.get("addrbind", ""), "inbound" if p["inbound"] else "outbound") for p in peers]
        log(f"  {node} getpeerinfo {when}: {rows}")
        external = [r for r in rows if not r[0].startswith("127.0.0.1:")]
        check(f"{node} has only 127.0.0.1 peers {when}", peers and not external, f"{len(peers)} peer(s)")


if __name__ == "__main__":
    status = 1
    with open(LOG, "w") as fh:
        _log = fh
        try:
            main()
            status = 0 if all(ok for _, ok in results) else 1
        except Exception as e:
            log(f"EXCEPTION {type(e).__name__}: {e}")
            import traceback
            log(traceback.format_exc())
        finally:
            stop_nodes()
            left = subprocess.run(["pgrep", "-f", str(RUN) + "/.*scootercoind"], capture_output=True, text=True).stdout.split()
            log(f"scootercoind processes from this run still alive: {len(left)}")
            if left:
                status = 1
            passed = sum(ok for _, ok in results)
            log(f"\nSUMMARY {passed}/{len(results)} checks passed; exit={status}")
    sys.exit(status)
