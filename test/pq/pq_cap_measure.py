#!/usr/bin/env python3
# Measure PQ cap variants on isolated regtest; example: unshare -Urn python3 pq_cap_measure.py --p-daemon P/scootercoind --oqs-harness oqs-harness.so --verify-bench pq-verify-bench --workdir FRESH --phase capacity
"""Compare the implemented weight and count+window PQ block caps.

All keys and values are synthetic. The script uses the existing PQ measurement
helpers, real block-assembler templates and fully validated PoS blocks. It is a
measurement and independent-cap-audit tool, not a replacement for consensus
correctness tests.
"""

import argparse
import ctypes
import hashlib
import json
import os
import re
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

from pq_measure import (
    COIN, DOMAIN, Measurement, PROFILES, COutPoint, CScript, CTransaction,
    CTxInWitness, CTxOut, OP_1, SegwitV0SignatureHash, SIGHASH_ALL, ToHex, hash256,
    interfaces, ser_string,
)

TARGET_DAY = 576
WEIGHT_LIMIT = 400000
WINDOW = 24
WINDOW_MAX = 48
WEIGHT_FORMULAS = {
    "mldsa44": (4123, 3905),
    "mldsa65": (5652, 5434),
}
VALUE = 100000
FEE = 20000
PHASES = ("capacity", "reorg", "sync-weight", "sync-count")


def tx_weight(tx):
    return 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())


def load_average():
    return float(Path("/proc/loadavg").read_text().split()[0])


def du_bytes(path):
    return int(subprocess.check_output(["du", "-sb", str(path)], text=True).split()[0])


def rss_bytes(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return int(re.search(r"^VmRSS:\s+(\d+) kB", status, re.M).group(1)) * 1024


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().split()
    return (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")


def median_spread(values):
    values = list(values)
    return {"median": statistics.median(values), "min": min(values),
            "max": max(values), "spread": max(values) - min(values)}


def standalone_rpc(node, method, *params, quiet=False):
    # Reuse the battle-tested HTTP implementation by temporarily binding a
    # lightweight Measurement-compatible object to its RPC method.
    class RPCShim:
        rpc_port = node["rpc"]
        password = node["password"]
        @staticmethod
        def log(message):
            if not quiet:
                print(message, flush=True)
    return Measurement.rpc(RPCShim(), method, *params, quiet=quiet)


def trace_counts(path, offset=0):
    if not path or not Path(path).exists():
        return {"block_opens": 0, "undo_opens": 0}
    data = Path(path).read_bytes()[offset:].decode(errors="replace")
    return {
        "block_opens": len(re.findall(r'openat\([^\n]*"/[^"\n]*/blk\d+\.dat"', data)),
        "undo_opens": len(re.findall(r'openat\([^\n]*"/[^"\n]*/rev\d+\.dat"', data)),
    }


def bench_times(text):
    return {
        "disconnect_ms": [float(x) for x in re.findall(r"- Disconnect block: ([0-9.]+)ms", text)],
        "connect_ms": [float(x) for x in re.findall(r"- Connect block: ([0-9.]+)ms", text)],
        "verify_ms": [float(x) for x in re.findall(r"- Verify \d+ txins: ([0-9.]+)ms", text)],
    }


class CapMeasurement(Measurement):
    def __init__(self, workdir, daemon, harness, verify_bench):
        super().__init__(workdir, daemon, harness, verify_bench)
        self.port_cursor = 31100
        self.results = {"capacity": [], "reorg": [], "verify": [], "sync": [], "restart": []}
        self.current = None
        self.pq = None
        self.window_counts = []
        self.held_peer = None
        self.owned_processes = []

    def ports(self):
        self.port_cursor += 10
        return self.port_cursor + 2, self.port_cursor + 3

    def start(self, profile, mode="weight", count=4, name=None, reuse=False,
              connect=None, trace=None, auxiliary=False):
        if not auxiliary:
            self.rpc_port, self.p2p_port = self.ports()
        datadir = self.workdir / (name or f"{profile}-{mode}-{count}") / "node"
        if reuse:
            state = self.current if not auxiliary else self.aux
            datadir = state["datadir"]
            if auxiliary:
                self.aux_rpc_port = state["rpc"]
            else:
                self.rpc_port, self.p2p_port = state["rpc"], state["p2p"]
        else:
            datadir.mkdir(mode=0o700, parents=True)
            if not auxiliary:
                self.password = __import__("secrets").token_hex(24)
        rpc_port = self.aux_rpc_port if auxiliary else self.rpc_port
        p2p_port = self.aux_p2p_port if auxiliary else self.p2p_port
        password = self.aux_password if auxiliary else self.password
        config = datadir / "scootercoin.conf"
        if not reuse:
            config.write_text(f"regtest=1\n[regtest]\nrpcuser=measure\nrpcpassword={password}\n")
            config.chmod(0o600)
        args = [
            str(self.daemon), f"-datadir={datadir}", "-regtest", "-server=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4",
            "-listen=1", f"-bind=127.0.0.1:{p2p_port}", f"-port={p2p_port}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={rpc_port}",
            "-par=1", "-persistmempool=0", "-printtoconsole=0", f"-mocktime={self.now}",
            "-debug=validation", "-debug=bench", f"-pqprofile={profile}",
            "-vbparams=pqmldsa:1:9223372036854775807", f"-pqcap={mode}",
            f"-pqcapcount={count}", f"-pqcapwindow={WINDOW}", f"-pqcapwindowmax={WINDOW_MAX}",
        ]
        if connect:
            args.append(f"-connect=127.0.0.1:{connect}")
        if trace:
            args = ["strace", "-f", "-qq", "-e", "trace=openat", "-o", str(trace)] + args
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.owned_processes.append(proc)
        state = {"proc": proc, "datadir": datadir, "rpc": rpc_port, "p2p": p2p_port,
                 "password": password, "profile": profile, "mode": mode, "count": count,
                 "trace": Path(trace) if trace else None}
        if auxiliary:
            self.aux = state
            self.aux_proc = proc
        else:
            self.current = state
            self.node = proc
        for _ in range(600):
            try:
                if auxiliary:
                    standalone_rpc(state, "getblockcount", quiet=True)
                else:
                    self.rpc("getblockcount", quiet=True)
                break
            except (OSError, RuntimeError):
                if proc.poll() is not None:
                    raise RuntimeError("measurement daemon exited during startup")
                time.sleep(0.1)
        else:
            raise RuntimeError("measurement daemon did not become ready")
        info = standalone_rpc(state, "getblockchaininfo") if auxiliary else self.rpc("getblockchaininfo")
        cap = info["softforks"]["pqmldsa"]["pq_cap"]
        expected = {"mode": mode, "weight_limit": WEIGHT_LIMIT, "count_limit": count,
                    "window": WINDOW, "window_max": WINDOW_MAX}
        self.check(f"{datadir.parent.name} cap RPC matches startup", cap == expected, repr(cap))
        return state

    def start_aux(self, profile, mode, count, name, connect):
        self.aux_rpc_port, self.aux_p2p_port = self.ports()
        self.aux_password = __import__("secrets").token_hex(24)
        return self.start(profile, mode, count, name=name, connect=connect, auxiliary=True)

    def stop_aux(self):
        if not hasattr(self, "aux_proc") or self.aux_proc is None:
            return
        try:
            standalone_rpc(self.aux, "stop", quiet=True)
        except (OSError, RuntimeError):
            pass
        code = self.aux_proc.wait(timeout=120)
        self.check("fresh sync node stopped over RPC", code == 0, str(code))
        self.aux_proc = None

    def hold_loopback_peer(self):
        """Keep one synthetic peer so regtest getblocktemplate is available."""
        peer = socket.create_connection(("127.0.0.1", self.p2p_port), timeout=30)
        peer.settimeout(30)
        buffer = b""
        version = (struct.pack("<iQq", 70015, 9, self.now) + self.p2p_address(self.p2p_port)
                   + self.p2p_address(0) + struct.pack("<Q", secrets.randbits(64))
                   + ser_string(b"/pq-cap-measurement/") + struct.pack("<i", 0) + b"\x00")
        peer.sendall(self.frame("version", version))
        got_version = got_verack = False
        while not (got_version and got_verack):
            while len(buffer) < 24:
                buffer += peer.recv(65536)
            length = struct.unpack("<I", buffer[16:20])[0]
            while len(buffer) < 24 + length:
                buffer += peer.recv(65536)
            command = buffer[4:16].rstrip(b"\x00").decode()
            buffer = buffer[24 + length:]
            if command == "version":
                got_version = True
                peer.sendall(self.frame("verack", b""))
            elif command == "verack":
                got_verack = True
        self.held_peer = peer

    def stop(self):
        if self.held_peer is not None:
            self.held_peer.close()
            self.held_peer = None
        return super().stop()

    def make_pq_key(self, profile):
        parameters = PROFILES[profile]
        api = ctypes.CDLL(str(self.harness))
        pointer = ctypes.c_void_p
        keypair = getattr(api, parameters["function"] + "_keypair")
        sign = getattr(api, parameters["function"] + "_sign")
        keypair.argtypes = [pointer, pointer]
        sign.argtypes = [pointer, ctypes.POINTER(ctypes.c_size_t), pointer, ctypes.c_size_t, pointer]
        public = ctypes.create_string_buffer(parameters["pubkey"])
        secret = ctypes.create_string_buffer(parameters["secret"])
        self.check(f"{profile} synthetic keypair", keypair(public, secret) == 0)
        profile_byte = bytes([parameters["id"]])
        program = hashlib.sha256(profile_byte + public.raw).digest()
        self.pq = {"parameters": parameters, "api": api, "sign": sign, "public": public,
                   "secret": secret, "byte": profile_byte, "script": CScript([OP_1, program])}

    def sign_pq(self, tx, index, amount):
        p = self.pq
        digest = hash256(DOMAIN + p["byte"] + SegwitV0SignatureHash(
            p["script"], tx, index, SIGHASH_ALL, amount))
        signature = ctypes.create_string_buffer(p["parameters"]["signature"])
        size = ctypes.c_size_t()
        if p["sign"](signature, ctypes.byref(size), digest, len(digest), p["secret"]) != 0:
            raise RuntimeError("synthetic PQ signing failed")
        if not tx.wit.vtxinwit:
            tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        tx.wit.vtxinwit[index].scriptWitness.stack = [p["byte"], p["public"].raw, signature.raw]

    def make_spend(self, coins):
        tx = self.transaction(coins, [(len(coins) * VALUE - FEE, self.p2pk)])
        for index, coin in enumerate(coins):
            self.sign_pq(tx, index, coin[2])
        tx.rehash()
        return tx

    def mine_block(self, tip, height, txs):
        block_hash, raw = self.make_pos_block(tip, height, txs)
        self.deliver(raw)
        self.check(f"assembled block {height} active", self.rpc("getbestblockhash") == block_hash)
        block = self.rpc("getblock", block_hash, 2)
        actual = [entry["txid"] for entry in block["tx"]]
        self.check(f"assembled block {height} preserves assembler selection",
                   actual == [actual[0], actual[1]] + [tx.hash for tx in txs])
        coinstake = block["tx"][1]
        stake = (coinstake["txid"], 1, round(coinstake["vout"][1]["value"] * COIN))
        self.stake_heights[stake[:2]] = (height, block_hash)
        self.stakes.append(stake)
        return block_hash, block

    def fund(self, tip, coins, output_count, height=120):
        groups = []
        remaining = output_count
        source = coins[0]
        txs = []
        while remaining:
            take = min(remaining, 1000)
            outputs = [(VALUE, self.pq["script"])] * take
            change = source[2] - take * VALUE - 2000
            if change < 0:
                raise RuntimeError("synthetic funding value exhausted")
            outputs.append((change, self.p2pk))
            tx = self.transaction([source], outputs)
            self.sign_p2pk(tx, 0)
            tx.rehash()
            txs.append(tx)
            groups.extend((tx.hash, n, VALUE) for n in range(take))
            source = (tx.hash, take, change)
            remaining -= take
        self.funding_blocks = 0
        for start in range(0, len(txs), 21):
            batch = txs[start:start + 21]
            tip, _ = self.mine_block(tip, height + self.funding_blocks, batch)
            self.funding_blocks += 1
        self.check("all synthetic PQ funding outputs confirmed",
                   self.rpc("gettxout", groups[-1][0], groups[-1][1]) is not None)
        self.window_counts = [0]
        return tip, groups

    def template(self):
        return self.rpc("getblocktemplate", {"rules": ["segwit", "pqmldsa"]})

    def assemble(self, tip, height, pending):
        template = self.template()
        order = [entry["txid"] for entry in template["transactions"]]
        by_id = {tx.hash: tx for tx in pending}
        selected = [by_id[txid] for txid in order if txid in by_id]
        tip, block = self.mine_block(tip, height, selected)
        return tip, selected, block

    def audit(self, selected, block, mode, count):
        expected_ids = [tx.hash for tx in selected]
        actual_ids = [entry["txid"] for entry in block["tx"][2:]]
        self.check("independent block audit sees exactly assembler PQ ids", actual_ids == expected_ids)
        pq_weight = sum(tx_weight(tx) for tx in selected)
        pq_count = len(selected)
        if mode == "weight":
            self.check("independent block audit enforces weight cap", pq_weight <= WEIGHT_LIMIT,
                       f"measured={pq_weight} limit={WEIGHT_LIMIT}")
        else:
            self.check("independent block audit enforces count cap", pq_count <= count,
                       f"measured={pq_count} limit={count}")
            window_total = sum(self.window_counts[-(WINDOW - 1):]) + pq_count
            self.check("independent block audit enforces sliding window", window_total <= WINDOW_MAX,
                       f"measured={window_total} limit={WINDOW_MAX}")
        self.window_counts.append(pq_count)
        return pq_weight

    def prepare_node(self, profile, mode, count, name, trace=None):
        self.start(profile, mode, count, name=name, trace=trace)
        self.check(f"{name} starts without peers", self.rpc("getpeerinfo") == [])
        tip, coins = self.pow_prefix()
        tip = self.activate(tip)
        self.make_pq_key(profile)
        self.hold_loopback_peer()
        self.check(f"{name} has loopback measurement peer only",
                   all(peer["addr"].startswith("127.0.0.1:") for peer in self.rpc("getpeerinfo")))
        return tip, coins

    def capacity_case(self, profile, mode, count):
        name = f"capacity-{profile}-{mode}-{count}"
        self.log(f"== CAPACITY {profile} {mode} N={count if mode == 'count' else '-'} ==")
        tip, coins = self.prepare_node(profile, mode, count, name)
        group_sizes = []
        for k in (1, 2, 4, 8):
            base, extra = WEIGHT_FORMULAS[profile]
            weight = base + (k - 1) * extra
            per_block = WEIGHT_LIMIT // weight
            group_sizes.append(5 * per_block if mode == "weight" else WINDOW_MAX)
        tip, funded = self.fund(tip, coins, sum(k * size for k, size in zip((1, 2, 4, 8), group_sizes)))
        cursor = 0
        height = 121
        for k, size in zip((1, 2, 4, 8), group_sizes):
            coins_for_group = funded[cursor:cursor + k * size]
            cursor += k * size
            spends = [self.make_spend(coins_for_group[i:i + k]) for i in range(0, len(coins_for_group), k)]
            expected_weight = WEIGHT_FORMULAS[profile][0] + (k - 1) * WEIGHT_FORMULAS[profile][1]
            self.check(f"{profile} k={k} fixture matches published W(k)",
                       all(tx_weight(tx) == expected_weight for tx in spends),
                       f"expected={expected_weight} actual={tx_weight(spends[0])}")
            for tx in spends:
                if self.rpc("sendrawtransaction", ToHex(tx)) != tx.hash:
                    raise RuntimeError("synthetic spend was not accepted")
            counts, weights = [], []
            history_before = list(self.window_counts)
            blocks = 5 if mode == "weight" else WINDOW
            remaining = list(spends)
            for _ in range(blocks):
                tip, selected, block = self.assemble(tip, height, remaining)
                selected_ids = {tx.hash for tx in selected}
                remaining = [tx for tx in remaining if tx.hash not in selected_ids]
                pq_weight = self.audit(selected, block, mode, count)
                counts.append(len(selected))
                weights.append(pq_weight)
                height += 1
            self.check(f"{profile} {mode} k={k} leaves no pending fixture", not remaining)
            self.check(f"{profile} {mode} k={k} mempool drained", self.rpc("getrawmempool") == [])
            if mode == "weight":
                expected = WEIGHT_LIMIT // expected_weight
                self.check(f"{profile} weight k={k} matches formula each block",
                           all(value == expected for value in counts), repr(counts))
            else:
                replay = list(history_before)
                for observed in counts:
                    expected = min(count, WINDOW_MAX - sum(replay[-(WINDOW - 1):]))
                    self.check(f"{profile} count N={count} k={k} matches immediate window capacity",
                               observed == expected, f"observed={observed} expected={expected}")
                    replay.append(observed)
                self.check(f"{profile} count N={count} k={k} sustained window total",
                           sum(counts) == WINDOW_MAX, repr(counts))
            row = {"profile": profile, "mode": mode, "count": count if mode == "count" else None,
                   "k": k, "tx_weight": expected_weight, "blocks": blocks,
                   "pq_tx_per_block": counts, "pq_weight_per_block": weights,
                   "pq_inputs_per_block": [value * k for value in counts],
                   "outputs_per_target_day": sum(counts) * k * TARGET_DAY // blocks}
            self.results["capacity"].append(row)
            self.log("CAPACITY " + json.dumps(row, sort_keys=True))
        self.check(f"{name} ends with loopback peers only",
                   all(peer["addr"].startswith("127.0.0.1:") for peer in self.rpc("getpeerinfo")))
        self.stop()

    def run_capacity(self):
        for profile in PROFILES:
            self.capacity_case(profile, "weight", 4)
            for count in (2, 3, 4):
                self.capacity_case(profile, "count", count)

    def mutation_smoke(self):
        """Two weight-cap blocks' worth of transactions, one assembler call."""
        tip, coins = self.prepare_node("mldsa44", "weight", 4, "mutation-smoke")
        expected = WEIGHT_LIMIT // WEIGHT_FORMULAS["mldsa44"][0]
        tip, funded = self.fund(tip, coins, 2 * expected)
        spends = [self.make_spend([coin]) for coin in funded]
        for tx in spends:
            self.rpc("sendrawtransaction", ToHex(tx))
        tip, selected, block = self.assemble(tip, 121, spends)
        self.audit(selected, block, "weight", 4)
        self.check("normal assembler selects exactly one weight-cap block", len(selected) == expected,
                   f"selected={len(selected)} expected={expected}")
        self.stop()

    def full_chain(self, profile, mode, count, blocks, name, trace=None):
        """Build consecutive blocks filled to the immediate assembler cap."""
        tip, coins = self.prepare_node(profile, mode, count, name, trace=trace)
        if mode == "weight":
            weight = WEIGHT_FORMULAS[profile][0]
            schedule = [WEIGHT_LIMIT // weight] * blocks
        else:
            schedule = []
            for _ in range(blocks):
                allowed = WINDOW_MAX - sum(self.window_counts[-(WINDOW - 1):]) if self.window_counts else 0
                # At construction time self.window_counts refers to funding only;
                # use the schedule itself for the deterministic branch history.
                allowed = WINDOW_MAX - sum(schedule[-(WINDOW - 1):])
                schedule.append(min(count, allowed))
        tip, funded = self.fund(tip, coins, sum(schedule))
        cursor = 0
        height = 120 + self.funding_blocks
        for index, wanted in enumerate(schedule):
            spends = [self.make_spend([funded[cursor + j]]) for j in range(wanted)]
            cursor += wanted
            for tx in spends:
                self.rpc("sendrawtransaction", ToHex(tx))
            tip, selected, block = self.assemble(tip, height, spends)
            self.audit(selected, block, mode, count)
            self.check(f"{name} block {index + 1} fills immediate cap", len(selected) == wanted,
                       f"selected={len(selected)} expected={wanted}")
            height += 1
        self.check(f"{name} built requested full-cap chain", cursor == len(funded))
        self.full_chain_tip_height = height - 1
        return tip

    @staticmethod
    def debug_delta(datadir, offset):
        path = datadir / "regtest" / "debug.log"
        data = path.read_bytes()
        return len(data), data[offset:].decode(errors="replace")

    def reorg_cycle(self, depth, name):
        state = self.current
        target = self.rpc("getblockhash", self.full_chain_tip_height - depth + 1)
        debug_path = state["datadir"] / "regtest" / "debug.log"
        debug_offset = debug_path.stat().st_size
        trace_offset = state["trace"].stat().st_size if state["trace"] else 0
        before_disconnect = time.perf_counter()
        self.rpc("invalidateblock", target)
        after_disconnect = time.perf_counter()
        self.rpc("reconsiderblock", target)
        after_reconnect = time.perf_counter()
        _, debug = self.debug_delta(state["datadir"], debug_offset)
        reads = trace_counts(state["trace"], trace_offset)
        self.check(f"{name} D={depth} restored active tip", self.rpc("getbestblockhash") == self.saved_tip)
        times = bench_times(debug)
        self.check(f"{name} D={depth} disconnected every block", len(times["disconnect_ms"]) == depth,
                   repr(times))
        self.check(f"{name} D={depth} reconnected every block", len(times["connect_ms"]) == depth,
                   repr(times))
        # Disconnect: block + undo. Reconnect: block. The cap adds no reads
        # while branch-local counts are resident, including after a reorg.
        self.check(f"{name} D={depth} has bounded reorg disk reads",
                   reads["block_opens"] == 2 * depth and reads["undo_opens"] == depth,
                   repr(reads))
        return {"disconnect_wall_s": after_disconnect - before_disconnect,
                "reconnect_wall_s": after_reconnect - after_disconnect,
                "disconnect_bench_ms": sum(times["disconnect_ms"]),
                "reconnect_bench_ms": sum(times["connect_ms"]),
                "reads": reads, "verify_samples_ms": times["verify_ms"]}

    def reorg_case(self, profile, mode):
        count = 4
        name = f"reorg-{profile}-{mode}"
        trace = self.workdir / f"{name}.trace"
        self.saved_tip = self.full_chain(profile, mode, count, 25, name, trace=trace)
        for depth in (1, 6, 24, 25):
            for repetition in range(3):
                accepted = False
                for attempt in range(1, 4):
                    load_before = load_average()
                    row = self.reorg_cycle(depth, name)
                    load_after = load_average()
                    accepted = max(load_before, load_after) <= 2
                    if accepted:
                        break
                row.update({"profile": profile, "mode": mode, "depth": depth,
                            "run": repetition + 1, "attempts": attempt,
                            "load_before": load_before, "load_after": load_after,
                            "under_load": not accepted})
                verify_samples = row.pop("verify_samples_ms")
                self.results["verify"].extend({"profile": profile, "mode": mode,
                                               "depth": depth, "verify_ms": value}
                                              for value in verify_samples)
                self.results["reorg"].append(row)
                self.log("REORG " + json.dumps(row, sort_keys=True))
        self.check(f"{name} ends without non-loopback peers",
                   all(peer["addr"].startswith("127.0.0.1:") for peer in self.rpc("getpeerinfo")))
        self.stop()

    def run_reorg(self):
        for profile in PROFILES:
            for mode in ("weight", "count"):
                self.reorg_case(profile, mode)

    def sync_once(self, mode, repetition):
        source = self.current
        attempt = 0
        for attempt in range(1, 4):
            load_before = load_average()
            name = f"sync-{mode}-r{repetition}-a{attempt}"
            started = time.perf_counter()
            aux = self.start_aux(source["profile"], mode, source["count"], name, source["p2p"])
            deadline = time.monotonic() + 300
            while standalone_rpc(aux, "getbestblockhash", quiet=True) != self.saved_tip:
                if time.monotonic() >= deadline:
                    raise RuntimeError("fresh loopback sync timed out")
                if aux["proc"].poll() is not None:
                    raise RuntimeError("fresh sync node exited")
                time.sleep(0.1)
            wall = time.perf_counter() - started
            load_after = load_average()
            peers = standalone_rpc(aux, "getpeerinfo")
            self.check("fresh sync has loopback peers only",
                       peers and all(peer["addr"].startswith("127.0.0.1:") for peer in peers), repr(peers))
            self.check("fresh sync reaches exact source tip",
                       standalone_rpc(aux, "getblockcount") == self.full_chain_tip_height)
            cpu = cpu_seconds(aux["proc"].pid)
            rss = rss_bytes(aux["proc"].pid)
            self.stop_aux()
            disk = du_bytes(aux["datadir"])
            accepted = max(load_before, load_after) <= 2
            if accepted:
                break
        row = {"mode": mode, "profile": source["profile"], "run": repetition,
               "attempts": attempt, "wall_s": wall, "cpu_s": cpu, "rss_bytes": rss,
               "datadir_bytes": disk, "chain_blocks": self.full_chain_tip_height + 1, "full_cap_pq_blocks": 300,
               "window_state_disk_bytes": 0, "window_state_logical_bytes": (4 * (self.full_chain_tip_height + 1) if mode == "count" else 0),
               "load_before": load_before, "load_after": load_after, "under_load": not accepted}
        self.results["sync"].append(row)
        self.log("SYNC " + json.dumps(row, sort_keys=True))

    def restart_once(self, mode, repetition):
        state = self.current
        for attempt in range(1, 4):
            load_before = load_average()
            trace = self.workdir / f"restart-{mode}-r{repetition}-a{attempt}.trace"
            started = time.perf_counter()
            restarted = self.start(state["profile"], mode, state["count"], reuse=True, trace=trace)
            startup = time.perf_counter() - started
            self.hold_loopback_peer()
            trace_offset = trace.stat().st_size if trace.exists() else 0
            first_started = time.perf_counter()
            self.template()
            first_template = time.perf_counter() - first_started
            reads = trace_counts(trace, trace_offset)
            expected = WINDOW - 1 if mode == "count" else 0
            self.check(f"restart {mode} reconstructs at most Y-1 ancestors",
                       reads["block_opens"] == expected and reads["undo_opens"] == expected,
                       f"expected={expected} reads={reads}")
            load_after = load_average()
            self.stop()
            accepted = max(load_before, load_after) <= 2
            if accepted:
                break
        row = {"mode": mode, "profile": restarted["profile"], "run": repetition,
               "attempts": attempt, "startup_wall_s": startup,
               "first_template_wall_s": first_template, "reads": reads,
               "history_bound_blocks": WINDOW, "lazy_ancestors": expected,
               "load_before": load_before, "load_after": load_after, "under_load": not accepted}
        self.results["restart"].append(row)
        self.log("RESTART " + json.dumps(row, sort_keys=True))

    def run_sync(self, mode, profile="mldsa65"):
        name = f"sync-source-{profile}-{mode}"
        self.saved_tip = self.full_chain(profile, mode, 4, 300, name)
        self.check("sync source starts with loopback peers only",
                   all(peer["addr"].startswith("127.0.0.1:") for peer in self.rpc("getpeerinfo")))
        for repetition in range(1, 4):
            self.sync_once(mode, repetition)
        self.check("sync source ends with loopback peers only",
                   all(peer["addr"].startswith("127.0.0.1:") for peer in self.rpc("getpeerinfo")))
        self.stop()
        for repetition in range(1, 4):
            self.restart_once(mode, repetition)

    def finish(self):
        path = self.workdir / "cap-measurements.json"
        path.write_text(json.dumps(self.results, indent=2, sort_keys=True) + "\n")
        self.log(f"RESULTS {path.name}")
        self.log(f"SUMMARY {sum(self.checks)}/{len(self.checks)} checks passed; exit=0")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--p-daemon", default=os.environ.get("PQ_P_DAEMON"))
    parser.add_argument("--oqs-harness", default=os.environ.get("PQ_OQS_HARNESS"))
    parser.add_argument("--verify-bench", default=os.environ.get("PQ_VERIFY_BENCH"))
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--phase", choices=("all", "mutation-smoke") + PHASES, default="all")
    parser.add_argument("--sync-profile", choices=tuple(PROFILES), default="mldsa65")
    args = parser.parse_args()
    if not args.p_daemon or not args.oqs_harness or not args.verify_bench:
        parser.error("--p-daemon, --oqs-harness and --verify-bench are required (or PQ_* environment variables)")
    workdir = Path(args.workdir).resolve()
    if workdir.exists():
        parser.error("workdir must be fresh")
    workdir.mkdir(mode=0o700, parents=True)
    measurement = CapMeasurement(workdir, Path(args.p_daemon).resolve(), Path(args.oqs_harness).resolve(),
                                 Path(args.verify_bench).resolve())
    status = 1
    try:
        measurement.check("network namespace contains loopback only", interfaces() == ["lo"], repr(interfaces()))
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        measurement.check("loopback is up", "<LOOPBACK,UP" in subprocess.check_output(
            ["ip", "-o", "link", "show", "lo"], text=True))
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        measurement.check("initial daemon count is measurable", left.isdigit(), left)
        baseline_daemons = int(left)
        measurement.log(f"ISOLATION initial_pgrep={baseline_daemons}; only processes owned by this run are managed")
        for variable in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            os.environ.pop(variable, None)
        phases = PHASES if args.phase == "all" else (args.phase,)
        for phase in phases:
            measurement.log(f"== PHASE {phase} ==")
            if phase == "capacity":
                measurement.run_capacity()
            elif phase == "mutation-smoke":
                measurement.mutation_smoke()
            elif phase == "reorg":
                measurement.run_reorg()
            elif phase == "sync-weight":
                measurement.run_sync("weight", args.sync_profile)
            else:
                measurement.run_sync("count", args.sync_profile)
        measurement.check("network namespace still contains loopback only", interfaces() == ["lo"])
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        owned_left = [proc.pid for proc in measurement.owned_processes if proc.poll() is None]
        measurement.check("every daemon owned by this measurement stopped", owned_left == [], repr(owned_left))
        measurement.log(f"ISOLATION final_pgrep={left}; owned_processes={len(measurement.owned_processes)}; owned_running=0")
        measurement.finish()
        status = 0
    except Exception:
        measurement.log(traceback.format_exc())
        try:
            measurement.stop_aux()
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
