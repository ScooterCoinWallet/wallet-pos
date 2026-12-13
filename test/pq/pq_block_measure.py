#!/usr/bin/env python3
# Measure PQ verify, block validation and sync cost on isolated regtest; example: unshare -Urn python3 pq_block_measure.py --p-daemon P/scootercoind --u-daemon U/scootercoind --oqs-harness oqs-harness.so --verify-bench pq-verify-bench --workdir FRESH --phase chain-pq --profile mldsa65
"""Timing measurements for PQ verification, full blocks and fresh sync.

All keys and values are synthetic. Every node runs on regtest in a
loopback-only network namespace. The script reuses the PQ measurement helpers
in ``pq_measure.py`` and ``pq_cap_measure.py``. It asserts correctness
invariants only (every block within the PQ cap, every node reaches the same
tip, fixtures verify) and never asserts a timing threshold. Each phase prints
``SUMMARY-JSON`` with the measured values and writes ``block-measurements.json``.

Phases:
  verify-bench   VerifyScript microbenchmark (pq-verify-bench) for P2WPKH,
                 ML-DSA-44 and ML-DSA-65 single-input spends, for the primary
                 bench binary and every ``--extra-verify-bench LABEL=PATH``.
  library-bench  liboqs-only OQS_SIG_verify timing loop through ctypes for each
                 ``--oqs-library LABEL=PATH`` (outside ScooterCoin VerifyScript).
  chain-pq       Build activation history plus ``--blocks`` PQ blocks filled to
                 the 400000 PQ-WU cap with single-input spends of ``--profile``;
                 then sync fresh P (and U with ``--u-daemon``) nodes from it.
  chain-classical  Same chain length with classical-only blocks of the same
                 transaction weight budget (single-input P2WPKH spends).
  cap-probe      Offer the assembler one spend more than the cap, and submit a
                 directly built block one spend over the cap.
"""

import argparse
import ctypes
import datetime
import hashlib
import json
import math
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

from pq_measure import (
    BASE_FLAGS, COIN, PROFILES, SIGNAL, CScript, CTransaction, CTxIn, CTxInWitness, OP_CHECKSIG, OP_DUP,
    OP_EQUALVERIFY, OP_HASH160, SIGHASH_ALL, SegwitV0SignatureHash, ToHex, hash256, interfaces,
    ser_string, ser_uint256,
)
from pq_cap_measure import (
    FEE, VALUE, WEIGHT_FORMULAS, WEIGHT_LIMIT, CapMeasurement, cpu_seconds, du_bytes,
    load_average, standalone_rpc, tx_weight, wait_for_timed_run,
)
from test_framework.messages import COutPoint, CTxOut, ser_compact_size  # noqa: E402

PHASES = ("verify-bench", "library-bench", "chain-pq", "chain-classical", "cap-probe")
LIBRARY_ALGORITHMS = (
    "ML-DSA-44", "ML-DSA-65", "Falcon-512", "Falcon-1024",
    "SPHINCS+-SHA2-128s-simple", "SPHINCS+-SHA2-128f-simple",
)
FUNDING_BLOCKS = 6
FUNDING_BATCH = 1000
STAKE_MATURITY = 100  # COINBASE_MATURITY, also enforced for PoS stake prevouts


def percentile(sorted_values, percentage):
    """Nearest-rank percentile, identical to pq-verify-bench."""
    index = max(0, math.ceil(percentage * len(sorted_values) / 100.0) - 1)
    return sorted_values[min(len(sorted_values) - 1, index)]


def stats(values):
    values = sorted(values)
    if not values:
        return {"n": 0}
    return {"n": len(values), "median": values[len(values) // 2] if len(values) % 2
            else (values[len(values) // 2 - 1] + values[len(values) // 2]) / 2,
            "p95": percentile(values, 95), "p99": percentile(values, 99),
            "min": values[0], "max": values[-1]}


def peak_rss_bytes(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return int(re.search(r"^VmHWM:\s+(\d+) kB", status, re.M).group(1)) * 1024


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def host_info():
    cpuinfo = Path("/proc/cpuinfo").read_text()
    model = re.search(r"^model name\s*:\s*(.*)$", cpuinfo, re.M)
    flags = set(re.search(r"^flags\s*:\s*(.*)$", cpuinfo, re.M).group(1).split())
    return {
        "date_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "cpu_model": model.group(1).strip() if model else platform.processor(),
        "machine": platform.machine(), "kernel": platform.release(),
        "logical_cpus": os.cpu_count(),
        "cpu_flags": sorted(flags & {"avx", "avx2", "avx512f", "bmi1", "bmi2", "adx", "aes",
                                     "sha_ni", "pclmulqdq", "popcnt", "sse4_2"}),
        "loadavg": Path("/proc/loadavg").read_text().split()[:3],
    }


class OQSSig(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p), ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8), ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool), ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t), ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
    ]


class BlockMeasurement(CapMeasurement):
    def __init__(self, workdir, daemon, harness, verify_bench, u_daemon=None):
        super().__init__(workdir, daemon, harness, verify_bench)
        # Stay below the Linux ephemeral range (32768+) used by outbound sockets.
        self.port_cursor = 22100
        self.u_daemon = u_daemon
        self.fresh = []
        self.results = {"host": host_info(), "verify_bench": [], "library_bench": [],
                        "chains": [], "sync": [], "cap_probe": []}
        self.wpkh = None
        self.p2pkh_code = None

    # ---- block construction -------------------------------------------------

    def mine(self, previous_hash, height, txs=(), signal=False):
        """Measurement.mine, but return the coinstake to the stake pool like mine_block."""
        block_hash = super().mine(previous_hash, height, txs, signal)
        coinstake = self.rpc("getblock", block_hash, 2)["tx"][1]
        stake = (coinstake["txid"], 1, round(coinstake["vout"][1]["value"] * COIN))
        self.stake_heights[stake[:2]] = (height, block_hash)
        self.stakes.append(stake)
        return block_hash

    def make_pos_block(self, previous_hash, height, txs=(), signal=False):
        """Synthetic PoS block as in Measurement, with a CompactSize tx count.

        Long chains need more than the PoW stake coins, so the oldest stake
        that is mature at this height and meets the kernel is used; candidates
        that are skipped stay in the pool instead of being discarded.
        """
        previous = self.rpc("getblockheader", previous_hash)
        previous_block = self.rpc("getblock", previous_hash)
        initial_time = (max(self.now, previous["time"], previous["mediantime"]) // 16 + 1) * 16
        tried, chosen = 0, None
        for index, stake in enumerate(self.stakes):
            if height - self.stake_heights[stake[:2]][0] < STAKE_MATURITY:
                continue
            tried += 1
            ntime = initial_time
            for _ in range(96):
                if self.kernel_ok(previous_block, ntime, stake):
                    chosen = index
                    break
                ntime += 16
            if chosen is not None or tried >= 8:
                break
        if chosen is None:
            raise RuntimeError(f"no mature synthetic stake kernel at height {height}: pool={len(self.stakes)}")
        stake = self.stakes.pop(chosen)
        self.set_time(ntime)
        coinbase = CTransaction()
        coinbase.nVersion = 2
        coinbase.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF), CScript([height, b"pq-measure"]), 0xFFFFFFFF)]
        coinbase.vout = [CTxOut(0, b"")]
        subsidy = (150 * COIN) >> (height // 150)
        coinstake = self.transaction([stake], [(0, b""), (stake[2] + subsidy, self.p2pk)])
        self.sign_p2pk(coinstake, 0)
        coinstake.rehash()
        if any(not tx.wit.is_null() for tx in txs):
            root = self.merkle([0, 0] + [tx.calc_sha256(True) for tx in txs])
            commitment = hash256(ser_uint256(root) + ser_uint256(0))
            coinbase.vout.append(CTxOut(0, b"\x6a\x24\xaa\x21\xa9\xed" + commitment))
            coinbase.wit.vtxinwit = [CTxInWitness()]
            coinbase.wit.vtxinwit[0].scriptWitness.stack = [ser_uint256(0)]
        coinbase.rehash()
        block_txs = [coinbase, coinstake] + list(txs)
        header = (struct.pack("<i", 0x20000000 | (SIGNAL if signal else 0))
                  + ser_uint256(int(previous_hash, 16)) + ser_uint256(self.merkle([tx.sha256 for tx in block_txs]))
                  + struct.pack("<III", ntime, 0x207FFFFF, 0))
        stake_data = ser_uint256(int(stake[0], 16)) + struct.pack("<I", stake[1])
        signature = self.key.sign_ecdsa(hash256(header + stake_data))
        raw = (header + stake_data + ser_string(signature) + ser_compact_size(len(block_txs))
               + b"".join(tx.serialize_with_witness() for tx in block_txs))
        return hash256(header)[::-1].hex(), raw

    def deliver_lenient(self, raw):
        """Send one block over P2P; tolerate the peer disconnecting after a reject."""
        peer = socket.create_connection(("127.0.0.1", self.p2p_port), timeout=60)
        peer.settimeout(60)
        buffer = b""

        def receive():
            nonlocal buffer
            while len(buffer) < 24 or len(buffer) < 24 + struct.unpack("<I", buffer[16:20])[0]:
                chunk = peer.recv(65536)
                if not chunk:
                    return None, b""
                buffer += chunk
            length = struct.unpack("<I", buffer[16:20])[0]
            command = buffer[4:16].rstrip(b"\x00").decode()
            payload = buffer[24:24 + length]
            buffer = buffer[24 + length:]
            return command, payload

        try:
            version = (struct.pack("<iQq", 70015, 9, self.now) + self.p2p_address(self.p2p_port)
                       + self.p2p_address(0) + struct.pack("<Q", secrets.randbits(64))
                       + ser_string(b"/pq-block-measurement/") + struct.pack("<i", 0) + b"\x00")
            peer.sendall(self.frame("version", version))
            got_version = got_verack = False
            while not (got_version and got_verack):
                command, _ = receive()
                if command is None:
                    raise RuntimeError("peer closed during handshake")
                if command == "version":
                    got_version = True
                    peer.sendall(self.frame("verack", b""))
                elif command == "verack":
                    got_verack = True
            peer.sendall(self.frame("block", raw))
            nonce = struct.pack("<Q", secrets.randbits(64))
            peer.sendall(self.frame("ping", nonce))
            while True:
                command, payload = receive()
                if command is None or (command == "pong" and payload == nonce):
                    break
                if command == "ping":
                    peer.sendall(self.frame("pong", payload))
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            peer.close()

    def deliver(self, raw):
        # A rejected block must end the run with a failed check, not a hang.
        self.deliver_lenient(raw)

    def classical_scripts(self):
        descriptor = self.rpc("getdescriptorinfo", f"wpkh({self.pubkey.hex()})")["descriptor"]
        address = self.rpc("deriveaddresses", descriptor)[0]
        self.wpkh = CScript(bytes.fromhex(self.rpc("validateaddress", address)["scriptPubKey"]))
        self.p2pkh_code = CScript([OP_DUP, OP_HASH160, bytes(self.wpkh)[2:], OP_EQUALVERIFY, OP_CHECKSIG])

    def fund_outputs(self, tip, coins, scripts, height):
        """Create one VALUE output per entry of scripts, then pad the funding history.

        Extra mature PoW coins are taken from the front of the stake list only
        when the first coin is exhausted.
        """
        sources = [coins[0]]
        txs, funded = [], []
        cursor = 0
        while cursor < len(scripts):
            if not sources:
                self.check("spare synthetic PoW coin available for funding", len(self.stakes) > 60,
                           str(len(self.stakes)))
                sources.append(self.stakes.pop(0))
            source = sources.pop()
            take = min(len(scripts) - cursor, FUNDING_BATCH, (source[2] - 2000) // VALUE - 1)
            if take <= 0:
                continue
            change = source[2] - take * VALUE - 2000
            tx = self.transaction([source], [(VALUE, script) for script in scripts[cursor:cursor + take]]
                                  + [(change, self.p2pk)])
            self.sign_p2pk(tx, 0)
            tx.rehash()
            txs.append(tx)
            funded.extend((tx.hash, n, VALUE) for n in range(take))
            sources.append((tx.hash, take, change))
            cursor += take
        blocks = 0
        for start in range(0, len(txs), 21):
            tip, _ = self.mine_block(tip, height + blocks, txs[start:start + 21])
            blocks += 1
        self.check("funding fits the fixed funding history", blocks <= FUNDING_BLOCKS,
                   f"blocks={blocks} limit={FUNDING_BLOCKS}")
        while blocks < FUNDING_BLOCKS:
            tip, _ = self.mine_block(tip, height + blocks, [])
            blocks += 1
        self.check("all synthetic funding outputs confirmed",
                   self.rpc("gettxout", funded[-1][0], funded[-1][1]) is not None)
        self.window_counts = [0]
        return tip, funded, height + blocks

    def classical_spend(self, coin):
        tx = self.transaction([coin], [(coin[2] - FEE, self.wpkh)])
        sighash = SegwitV0SignatureHash(self.p2pkh_code, tx, 0, SIGHASH_ALL, coin[2])
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [self.key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL]),
                                                  self.pubkey]
        tx.rehash()
        return tx

    # ---- fresh nodes ----------------------------------------------------------

    def start_fresh(self, kind, name, profile, connect):
        rpc_port, p2p_port = self.ports()
        datadir = self.workdir / name / "node"
        self.check(f"{name} datadir is fresh", not datadir.exists())
        datadir.mkdir(mode=0o700, parents=True)
        password = secrets.token_hex(24)
        config = datadir / "scootercoin.conf"
        config.write_text(f"regtest=1\n[regtest]\nrpcuser=measure\nrpcpassword={password}\n")
        config.chmod(0o600)
        daemon = self.daemon if kind == "P" else self.u_daemon
        args = [
            str(daemon), f"-datadir={datadir}", "-regtest", "-server=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4",
            "-listen=1", f"-bind=127.0.0.1:{p2p_port}", f"-port={p2p_port}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={rpc_port}",
            "-par=1", "-persistmempool=0", "-printtoconsole=0", f"-mocktime={self.now}",
            "-debug=bench", f"-connect=127.0.0.1:{connect}",
        ]
        if kind == "P":
            args += [f"-pqprofile={profile}", "-vbparams=pqmldsa:1:9223372036854775807", "-pqcap=weight"]
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.owned_processes.append(proc)
        state = {"proc": proc, "datadir": datadir, "rpc": rpc_port, "p2p": p2p_port,
                 "password": password, "kind": kind}
        self.fresh.append(state)
        return state

    def stop_fresh(self, state):
        try:
            standalone_rpc(state, "stop", quiet=True)
        except (OSError, RuntimeError):
            pass
        code = state["proc"].wait(timeout=120)
        self.fresh.remove(state)
        self.check(f"fresh {state['kind']} node stopped over RPC", code == 0, str(code))

    @staticmethod
    def block_bench(text):
        """Pair every '- Verify N txins' bench line with its '- Connect block' line."""
        pairs, pending = [], None
        for line in text.splitlines():
            found = re.search(r"- Verify (\d+) txins: ([0-9.]+)ms", line)
            if found:
                pending = (int(found.group(1)), float(found.group(2)))
                continue
            found = re.search(r"- Connect block: ([0-9.]+)ms", line)
            if found and pending:
                pairs.append({"txins": pending[0], "verify_ms": pending[1],
                              "connect_ms": float(found.group(1))})
                pending = None
        return pairs

    def sync_fresh(self, chain, kind, run):
        name = f"sync-{chain['name']}-{kind}-r{run}"
        load_before = wait_for_timed_run()
        started = time.perf_counter()
        state = self.start_fresh(kind, name, chain["profile"], self.current["p2p"])
        ready = None
        deadline = time.monotonic() + 900
        while True:
            try:
                tip = standalone_rpc(state, "getbestblockhash", quiet=True)
                if ready is None:
                    ready = time.perf_counter() - started
                if tip == chain["tip"]:
                    break
            except (OSError, RuntimeError):
                tip = None
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{name} did not reach the source tip")
            if state["proc"].poll() is not None:
                raise RuntimeError(f"{name} exited during sync")
            time.sleep(0.05)
        wall = time.perf_counter() - started
        load_after = load_average()
        peers = standalone_rpc(state, "getpeerinfo")
        self.check(f"{name} has loopback peers only",
                   peers and all(peer["addr"].startswith("127.0.0.1:") for peer in peers), repr(peers))
        self.check(f"{name} reaches the same tip hash and height",
                   standalone_rpc(state, "getbestblockhash") == chain["tip"]
                   and standalone_rpc(state, "getblockcount") == chain["height"])
        self.check(f"{name} validated without a mempool warm-up", standalone_rpc(state, "getrawmempool") == [])
        cpu = cpu_seconds(state["proc"].pid)
        peak = peak_rss_bytes(state["proc"].pid)
        self.stop_fresh(state)
        debug = (state["datadir"] / "regtest" / "debug.log").read_text(errors="replace")
        pairs = [pair for pair in self.block_bench(debug) if pair["txins"] == chain["txins_per_block"]]
        self.check(f"{name} has one cold ConnectBlock sample per measured block",
                   len(pairs) == chain["blocks"], f"samples={len(pairs)} blocks={chain['blocks']}")
        inputs = chain["inputs_per_block"]
        row = {
            "chain": chain["name"], "node": kind, "run": run, "profile": chain["profile"],
            "kind": chain["kind"], "chain_height": chain["height"], "measured_blocks": chain["blocks"],
            "wall_s": wall, "rpc_ready_s": ready, "blocks_per_s": chain["height"] / wall,
            "sync_after_rpc_ready_s": wall - ready,
            "cpu_s": cpu, "peak_rss_bytes": peak, "datadir_bytes": du_bytes(state["datadir"]),
            "connect_ms": stats([pair["connect_ms"] for pair in pairs]),
            "verify_ms": stats([pair["verify_ms"] for pair in pairs]),
            "verify_us_per_measured_input": stats([1000 * pair["verify_ms"] / inputs for pair in pairs]),
            "load_before": load_before, "load_after": load_after,
            "under_load": max(load_before, load_after) > 2,
        }
        self.results["sync"].append(row)
        self.log("SYNC " + json.dumps(row, sort_keys=True))
        return row

    # ---- chains ---------------------------------------------------------------

    def build_chain(self, kind, profile, blocks):
        name = f"{kind}-{profile}" if kind == "pq" else "classical"
        self.log(f"== CHAIN {name} blocks={blocks} ==")
        tip, coins = self.prepare_node(profile, "weight", 4, f"chain-{name}")
        self.classical_scripts()
        height = 120
        weights, rpc_weights, tx_counts = [], [], []
        if kind == "pq":
            per_block = WEIGHT_LIMIT // WEIGHT_FORMULAS[profile][0]
            # One extra funded spend: the assembler is always offered one more
            # transaction than fits, and the carried spend fills the next block.
            tip, funded, height = self.fund_outputs(tip, coins, [self.pq["script"]] * (blocks * per_block + 1),
                                                    height)
            pending = []
            cursor = 0
            for index in range(blocks):
                wanted = per_block + 1 - len(pending)
                fresh = [self.make_spend([coin]) for coin in funded[cursor:cursor + wanted]]
                cursor += wanted
                for tx in fresh:
                    if self.rpc("sendrawtransaction", ToHex(tx)) != tx.hash:
                        raise RuntimeError("synthetic PQ spend was not accepted")
                pending += fresh
                self.check(f"{name} block {index + 1} offers the assembler one spend over the cap",
                           len(pending) == per_block + 1 and len(self.rpc("getrawmempool")) == per_block + 1)
                tip, selected, block = self.assemble(tip, height, pending)
                pq_weight = self.audit(selected, block, "weight", 4)
                self.check(f"{name} block {index + 1} fills the cap exactly",
                           len(selected) == per_block and pq_weight + WEIGHT_FORMULAS[profile][0] > WEIGHT_LIMIT,
                           f"selected={len(selected)} pq_weight={pq_weight}")
                chosen = {tx.hash for tx in selected}
                pending = [tx for tx in pending if tx.hash not in chosen]
                weights.append(pq_weight)
                rpc_weights.append(block["weight"])
                tx_counts.append(len(selected))
                height += 1
            self.check(f"{name} leaves exactly the one carried spend unconfirmed", len(pending) == 1)
            inputs = per_block
        else:
            # A low-S DER signature varies by up to two bytes; size for the
            # largest so every block has the same input count within the budget.
            sample = self.classical_spend(("11" * 32, 0, VALUE))
            per_block = WEIGHT_LIMIT // (tx_weight(sample) + 2)
            tip, funded, height = self.fund_outputs(tip, coins, [self.wpkh] * (blocks * per_block), height)
            for index in range(blocks):
                spends = [self.classical_spend(coin)
                          for coin in funded[index * per_block:(index + 1) * per_block]]
                total = sum(tx_weight(tx) for tx in spends)
                block_hash, block = self.mine_block(tip, height, spends)
                tip = block_hash
                self.check(f"{name} block {index + 1} carries no PQ input or output",
                           all(vin.get("txinwitness", [None])[0] not in ("01", "02")
                               for entry in block["tx"][2:] for vin in entry["vin"]))
                weights.append(total)
                rpc_weights.append(block["weight"])
                tx_counts.append(len(spends))
                height += 1
            inputs = per_block
        chain_height = height - 1
        self.check(f"{name} tip height", self.rpc("getblockcount") == chain_height)
        self.check(f"{name} every block transaction weight within {WEIGHT_LIMIT}",
                   max(weights) <= WEIGHT_LIMIT, str(max(weights)))
        # Restart with -persistmempool=0 so the source relays no transaction
        # that could warm a fresh validator's script cache.
        tip_hash = self.rpc("getbestblockhash")
        self.stop()
        self.start(profile, "weight", 4, reuse=True)
        self.check(f"{name} source mempool empty after restart", self.rpc("getrawmempool") == [])
        self.check(f"{name} source tip unchanged after restart", self.rpc("getbestblockhash") == tip_hash)
        chain = {"name": name, "kind": kind, "profile": profile, "blocks": blocks,
                 "height": chain_height, "tip": tip_hash, "funding_blocks": FUNDING_BLOCKS,
                 "first_measured_height": chain_height - blocks + 1,
                 "inputs_per_block": inputs, "txins_per_block": inputs + 1,
                 "tx_per_block": stats(tx_counts), "tx_weight_per_block": stats(weights),
                 "block_weight": stats(rpc_weights)}
        self.check(f"{name} blocks have a single input count", set(tx_counts) == {inputs},
                   repr(sorted(set(tx_counts))))
        self.results["chains"].append(chain)
        self.log("CHAIN " + json.dumps(chain, sort_keys=True))
        return chain

    def run_chain(self, kind, profile, blocks, runs):
        chain = self.build_chain(kind, profile, blocks)
        nodes = ["P"] + (["U"] if self.u_daemon else [])
        tips = {}
        for node in nodes:
            for run in range(1, runs + 1):
                self.sync_fresh(chain, node, run)
                tips[node] = chain["tip"]
        self.check(f"all nodes reached the same tip on {chain['name']}",
                   len(set(tips.values())) == 1 and set(tips) == set(nodes), repr(tips))
        self.check(f"{chain['name']} source ends with loopback peers only",
                   all(peer["addr"].startswith("127.0.0.1:") for peer in self.rpc("getpeerinfo")))
        self.stop()

    # ---- cap probe --------------------------------------------------------------

    def run_cap_probe(self, profile):
        tip, coins = self.prepare_node(profile, "weight", 4, f"cap-probe-{profile}")
        base = WEIGHT_FORMULAS[profile][0]
        per_block = WEIGHT_LIMIT // base
        tip, funded, height = self.fund_outputs(tip, coins, [self.pq["script"]] * (2 * (per_block + 1)), 120)
        offered = [self.make_spend([coin]) for coin in funded[:per_block + 1]]
        for tx in offered:
            self.rpc("sendrawtransaction", ToHex(tx))
        tip, selected, block = self.assemble(tip, height, offered)
        pq_weight = self.audit(selected, block, "weight", 4)
        self.check("assembler offered one over the cap selects exactly the cap",
                   len(selected) == per_block, f"selected={len(selected)} per_block={per_block}")
        height += 1
        over = [self.make_spend([coin]) for coin in funded[per_block + 1:]]
        over_weight = sum(tx_weight(tx) for tx in over)
        self.check("direct probe block is independently over the cap",
                   over_weight > WEIGHT_LIMIT and over_weight - base <= WEIGHT_LIMIT, str(over_weight))
        debug_path = self.current["datadir"] / "regtest" / "debug.log"
        offset = debug_path.stat().st_size
        block_hash, raw = self.make_pos_block(tip, height, over)
        self.deliver_lenient(raw)
        reasons = sorted(set(re.findall(r"bad-pqcap-[a-z-]+", self.debug_delta(self.current["datadir"], offset)[1])))
        self.check("direct over-cap block is rejected by consensus",
                   self.rpc("getbestblockhash") == tip and reasons == ["bad-pqcap-weight"],
                   f"tip_moved={self.rpc('getbestblockhash') != tip} reasons={reasons}")
        # Control: the same construction one spend shorter is exactly at the
        # cap and must connect, so the rejection above is the cap and nothing else.
        control_hash, control = self.make_pos_block(tip, height, over[:-1])
        self.deliver_lenient(control)
        self.check("same construction at the cap connects",
                   self.rpc("getbestblockhash") == control_hash and
                   sum(tx_weight(tx) for tx in over[:-1]) <= WEIGHT_LIMIT)
        row = {"profile": profile, "per_block": per_block, "assembled_pq_weight": pq_weight,
               "assembled_tx": len(selected), "probe_tx": len(over), "probe_pq_weight": over_weight,
               "probe_reject_reasons": reasons, "control_tx": len(over) - 1,
               "control_pq_weight": over_weight - tx_weight(over[-1])}
        self.results["cap_probe"].append(row)
        self.log("CAP-PROBE " + json.dumps(row, sort_keys=True))
        self.stop()

    # ---- verify benchmarks --------------------------------------------------------

    def bench_fixtures(self):
        fixtures = {}
        for profile in ("mldsa44", "mldsa65"):
            tip, coins = self.prepare_node(profile, "weight", 4, f"bench-{profile}")
            self.classical_scripts()
            tip, funded, height = self.fund_outputs(tip, coins, [self.pq["script"], self.wpkh], 120)
            spends = [self.make_spend(funded[:1])]
            flags = BASE_FLAGS | PROFILES[profile]["flag"]
            if profile == "mldsa65":
                classical = self.classical_spend(funded[1])
                spends.append(classical)
                fixtures["P2WPKH"] = {"tx": ToHex(classical), "script": bytes(self.wpkh).hex(),
                                      "amount": VALUE, "flags": flags}
            fixtures[{"mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}[profile]] = {
                "tx": ToHex(spends[0]), "script": bytes(self.pq["script"]).hex(),
                "amount": VALUE, "flags": flags}
            for tx in spends:
                self.check(f"{profile} bench fixture accepted", self.rpc("sendrawtransaction", ToHex(tx)) == tx.hash)
            tip, selected, block = self.assemble(tip, height, spends)
            self.check(f"{profile} bench fixtures confirmed", len(selected) == len(spends))
            self.stop()
        (self.workdir / "bench-inputs.json").write_text(json.dumps(fixtures, indent=2, sort_keys=True) + "\n")
        return fixtures

    def run_verify_bench(self, benches, iterations, runs):
        fixtures = self.bench_fixtures()
        for label, binary in benches:
            for case, fixture in fixtures.items():
                for run in range(1, runs + 1):
                    load_before = wait_for_timed_run()
                    out = subprocess.run(
                        ["taskset", "-c", "0", str(binary), fixture["tx"], fixture["script"],
                         str(fixture["amount"]), str(fixture["flags"]), "0", str(iterations)],
                        capture_output=True, text=True, timeout=900)
                    load_after = load_average()
                    self.check(f"{label} {case} run {run} verifies every iteration",
                               out.returncode == 0, out.stderr.strip()[-200:])
                    values = dict(item.split("=") for item in out.stdout.split())
                    row = {"bench": label, "binary_sha256": sha256_file(binary), "case": case,
                           "run": run, "n": int(values["verifications"]),
                           "median_ns": int(values["median_ns"]), "p95_ns": int(values["p95_ns"]),
                           "p99_ns": int(values["p99_ns"]), "min_ns": int(values["min_ns"]),
                           "max_ns": int(values["max_ns"]), "flags": fixture["flags"],
                           "load_before": load_before, "load_after": load_after,
                           "under_load": max(load_before, load_after) > 2}
                    self.results["verify_bench"].append(row)
                    self.log("VERIFY-BENCH " + json.dumps(row, sort_keys=True))

    def run_library_bench(self, libraries, iterations):
        os.sched_setaffinity(0, {0})
        message = secrets.token_bytes(32)
        for label, path in libraries:
            api = ctypes.CDLL(str(path))
            api.OQS_SIG_new.restype = ctypes.POINTER(OQSSig)
            api.OQS_SIG_new.argtypes = [ctypes.c_char_p]
            api.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            api.OQS_SIG_sign.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                         ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
            api.OQS_SIG_verify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                           ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
            api.OQS_SIG_free.argtypes = [ctypes.c_void_p]
            api.OQS_SIG_alg_count.argtypes = []
            overhead = []
            for _ in range(iterations):
                start = time.perf_counter_ns()
                api.OQS_SIG_alg_count()
                overhead.append(time.perf_counter_ns() - start)
            for algorithm in LIBRARY_ALGORITHMS:
                sig = api.OQS_SIG_new(algorithm.encode())
                self.check(f"{label} {algorithm} enabled", bool(sig))
                info = sig.contents
                public = ctypes.create_string_buffer(info.length_public_key)
                secret = ctypes.create_string_buffer(info.length_secret_key)
                signature = ctypes.create_string_buffer(info.length_signature)
                size = ctypes.c_size_t()
                self.check(f"{label} {algorithm} keypair", api.OQS_SIG_keypair(sig, public, secret) == 0)
                self.check(f"{label} {algorithm} sign", api.OQS_SIG_sign(
                    sig, signature, ctypes.byref(size), message, len(message), secret) == 0)
                for profile, parameters in PROFILES.items():
                    if algorithm == {"mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}[profile]:
                        self.check(f"{label} {algorithm} sizes match the consensus profile",
                                   (info.length_public_key, size.value) ==
                                   (parameters["pubkey"], parameters["signature"]))
                samples = []
                verify = api.OQS_SIG_verify
                for _ in range(iterations):
                    start = time.perf_counter_ns()
                    status = verify(sig, message, len(message), signature, size.value, public)
                    samples.append(time.perf_counter_ns() - start)
                    if status != 0:
                        self.check(f"{label} {algorithm} verifies every iteration", False)
                tampered = bytearray(signature.raw[:size.value])
                tampered[len(tampered) // 2] ^= 1
                tampered = ctypes.create_string_buffer(bytes(tampered), size.value)
                self.check(f"{label} {algorithm} rejects a tampered signature",
                           verify(sig, message, len(message), tampered, size.value, public) != 0)
                row = {"library": label, "library_sha256": sha256_file(path),
                       "algorithm": algorithm, "method_name": info.method_name.decode(),
                       "alg_version": info.alg_version.decode(), "nist_level": info.claimed_nist_level,
                       "public_key_bytes": info.length_public_key,
                       "signature_bytes": size.value, "signature_max_bytes": info.length_signature,
                       "verify_ns": stats(samples), "ctypes_call_overhead_ns": stats(overhead),
                       "cpu_pinned": 0, "loadavg": Path("/proc/loadavg").read_text().split()[:3]}
                api.OQS_SIG_free(sig)
                self.results["library_bench"].append(row)
                self.log("LIBRARY-BENCH " + json.dumps(row, sort_keys=True))

    def finish(self):
        path = self.workdir / "block-measurements.json"
        path.write_text(json.dumps(self.results, indent=2, sort_keys=True) + "\n")
        summary = {"host": self.results["host"], "checks": f"{sum(self.checks)}/{len(self.checks)}"}
        summary["verify_bench"] = [{key: row[key] for key in ("bench", "case", "run", "n", "median_ns",
                                                              "p95_ns", "p99_ns", "under_load")}
                                   for row in self.results["verify_bench"]]
        summary["library_bench"] = [{"library": row["library"], "algorithm": row["algorithm"],
                                     "pk": row["public_key_bytes"], "sig": row["signature_bytes"],
                                     "verify_ns": row["verify_ns"]} for row in self.results["library_bench"]]
        summary["chains"] = self.results["chains"]
        summary["sync"] = [{key: row[key] for key in ("chain", "node", "run", "wall_s", "blocks_per_s",
                                                      "sync_after_rpc_ready_s",
                                                      "peak_rss_bytes", "connect_ms", "verify_ms",
                                                      "verify_us_per_measured_input", "under_load")}
                           for row in self.results["sync"]]
        summary["cap_probe"] = self.results["cap_probe"]
        self.log("SUMMARY-JSON " + json.dumps(summary, sort_keys=True))
        self.log(f"RESULTS {path.name}")
        self.log(f"SUMMARY {sum(self.checks)}/{len(self.checks)} checks passed; exit=0")


def labelled(values, option):
    result = []
    for value in values or ():
        label, separator, path = value.partition("=")
        if not separator or not label or not path:
            raise SystemExit(f"{option} expects LABEL=PATH: {value}")
        result.append((label, Path(path).resolve()))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--p-daemon", default=os.environ.get("PQ_P_DAEMON"))
    parser.add_argument("--u-daemon", default=os.environ.get("PQ_U_DAEMON"))
    parser.add_argument("--oqs-harness", default=os.environ.get("PQ_OQS_HARNESS"))
    parser.add_argument("--verify-bench", default=os.environ.get("PQ_VERIFY_BENCH"))
    parser.add_argument("--extra-verify-bench", action="append", metavar="LABEL=PATH")
    parser.add_argument("--oqs-library", action="append", metavar="LABEL=PATH")
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--phase", choices=PHASES, required=True)
    parser.add_argument("--profile", choices=tuple(PROFILES), default="mldsa65")
    parser.add_argument("--blocks", type=int, default=100)
    parser.add_argument("--sync-runs", type=int, default=3)
    parser.add_argument("--bench-iterations", type=int, default=10001)
    parser.add_argument("--bench-runs", type=int, default=3)
    args = parser.parse_args()
    if not args.p_daemon or not args.oqs_harness or not args.verify_bench:
        parser.error("--p-daemon, --oqs-harness and --verify-bench are required (or PQ_* environment variables)")
    if args.phase == "library-bench" and not args.oqs_library:
        parser.error("library-bench needs at least one --oqs-library LABEL=PATH")
    workdir = Path(args.workdir).resolve()
    if workdir.exists():
        parser.error("workdir must be fresh")
    workdir.mkdir(mode=0o700, parents=True)
    measurement = BlockMeasurement(workdir, Path(args.p_daemon).resolve(), Path(args.oqs_harness).resolve(),
                                   Path(args.verify_bench).resolve(),
                                   Path(args.u_daemon).resolve() if args.u_daemon else None)
    status = 1
    try:
        measurement.check("network namespace contains loopback only", interfaces() == ["lo"], repr(interfaces()))
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        measurement.check("loopback is up", "<LOOPBACK,UP" in subprocess.check_output(
            ["ip", "-o", "link", "show", "lo"], text=True))
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        measurement.check("no scootercoind exists at measurement start", left == "0", left)
        measurement.log("HOST " + json.dumps(measurement.results["host"], sort_keys=True))
        measurement.log(f"ISOLATION interfaces={interfaces()} initial_pgrep={left}")
        for variable in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            os.environ.pop(variable, None)
        measurement.log(f"== PHASE {args.phase} ==")
        if args.phase == "verify-bench":
            benches = [("primary", measurement.verify_bench)] + labelled(args.extra_verify_bench,
                                                                        "--extra-verify-bench")
            measurement.run_verify_bench(benches, args.bench_iterations, args.bench_runs)
        elif args.phase == "library-bench":
            measurement.run_library_bench(labelled(args.oqs_library, "--oqs-library"), args.bench_iterations)
        elif args.phase == "chain-pq":
            measurement.run_chain("pq", args.profile, args.blocks, args.sync_runs)
        elif args.phase == "chain-classical":
            measurement.run_chain("classical", args.profile, args.blocks, args.sync_runs)
        else:
            measurement.run_cap_probe(args.profile)
        measurement.check("network namespace still contains loopback only", interfaces() == ["lo"])
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        owned_left = [proc.pid for proc in measurement.owned_processes if proc.poll() is None]
        measurement.check("every daemon owned by this measurement stopped", owned_left == [], repr(owned_left))
        measurement.check("no scootercoind remains at measurement end", left == "0", left)
        measurement.log(f"ISOLATION final_pgrep={left}; owned_processes={len(measurement.owned_processes)}; owned_running=0")
        measurement.finish()
        status = 0
    except Exception:
        measurement.log(traceback.format_exc())
        for state in list(measurement.fresh):
            try:
                measurement.stop_fresh(state)
            except Exception:
                measurement.log(traceback.format_exc())
        try:
            measurement.stop()
        except Exception:
            measurement.log(traceback.format_exc())
    finally:
        if status:
            measurement.log(f"SUMMARY {sum(measurement.checks)}/{len(measurement.checks)} checks passed; exit={status}")
        measurement.logfile.close()
    return status


if __name__ == "__main__":
    sys.exit(main())
