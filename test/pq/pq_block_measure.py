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
  size-matrix    Native/wrapped PQ and P2WPKH/P2PKH 1/2/4/8-input, two-output
                 size, weight and vsize matrix for both profiles.
  relay          Three full-cap PQ transaction/block relay series from P to a
                 second P and to U, with per-message and getnettotals deltas.
  release        Fresh R and U sync of the <=110 PoW chain, then P-to-R
                 classical relay at DEFINED. R never receives a PoS/PQ-active row.
  mempool        Default -maxmempool=300 with >1.5x PQ-lane pressure, classical
                 ballast, PQ eviction, rolling fees and one-block classical QoS.
  mempool-full   Fill the default 300,000,000-byte outer pool with large standard
                 classical transactions after >1.5x PQ-lane pressure. Record the
                 PQ-first global trim, classical eviction/minfee, peak RSS, fill
                 time, one-block minfee probes and full-pool template latency.
  fees           Default minimum fees for typical one-input/two-output spends.
  sensitivity-sweep  Run the direct cap/assembler probe for both PQ profiles.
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
from decimal import Decimal
from pathlib import Path

from pq_measure import (
    BASE_FLAGS, COIN, DOMAIN, PROFILES, SIGNAL, CScript, CTransaction, CTxIn, CTxInWitness, OP_CHECKSIG, OP_DUP,
    OP_EQUALVERIFY, OP_HASH160, SIGHASH_ALL, LegacySignatureHash, SegwitV0SignatureHash, ToHex, hash256,
    interfaces, ser_string, ser_uint256,
)
from pq_cap_measure import (
    FEE, VALUE, WEIGHT_FORMULAS, WEIGHT_LIMIT, WINDOW, WINDOW_MAX, CapMeasurement, cpu_seconds, du_bytes,
    load_average, rss_bytes, standalone_rpc, tx_weight, wait_for_timed_run,
)
from test_framework.messages import COutPoint, CTxOut, ser_compact_size  # noqa: E402

PHASES = ("verify-bench", "library-bench", "chain-pq", "chain-classical", "cap-probe",
          "size-matrix", "relay", "release", "mempool", "mempool-full", "fees", "sensitivity-sweep")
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
    def __init__(self, workdir, daemon, harness, verify_bench, u_daemon=None, r_daemon=None,
                 allow_loaded=False):
        super().__init__(workdir, daemon, harness, verify_bench)
        # Stay below the Linux ephemeral range (32768+) used by outbound sockets.
        self.port_cursor = 22100
        self.u_daemon = u_daemon
        self.r_daemon = r_daemon
        self.allow_loaded = allow_loaded
        self.fresh = []
        self.results = {"host": host_info(), "verify_bench": [], "library_bench": [],
                        "chains": [], "sync": [], "cap_probe": [], "size_matrix": [],
                        "relay": [], "mempool": [], "mempool_full": [], "fees": [], "receipts": []}
        self.wpkh = None
        self.p2pkh_code = None
        self.wrapped_script = None
        self.record_receipts()

    def record_receipts(self):
        rows = []
        for role, binary in (("P", self.daemon), ("U", self.u_daemon), ("R", self.r_daemon)):
            if binary is None:
                continue
            row = {"role": role, "binary_sha256": sha256_file(binary)}
            if role == "P":
                row["source_commit"] = os.environ.get(
                    "PQ_P_SOURCE_COMMIT", "2dd8a5a0b1f2058419bffe4935d3cf12993e900f")
            elif role == "U":
                row.update(source_commit="72f66387b9282aa4ef6c2e86eeeadcd1b2776445",
                           provenance="release plus regtest cutoff only; WP1")
            else:
                release = Path(os.environ["PQ_OLD_RELEASE_ROOT"]).resolve()
                daemon_hash = sha256_file(release / "scootercoind.exe")
                self.check("R release executable matches the pinned v0.20.1 asset",
                           daemon_hash == "7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc")
                row.update(binary_sha256=daemon_hash,
                           asset="scootercoin-0.20.1-win64.zip",
                           asset_sha256=os.environ.get("PQ_OLD_ASSET_SHA256"),
                           daemon_exe_sha256=daemon_hash,
                           cli_exe_sha256=sha256_file(release / "scootercoin-cli.exe"),
                           source_commit="82ff8754c25d549ad866a3bcbe9116f93919ea76")
            rows.append(row)
        self.results["receipts"] = rows
        for row in rows:
            self.log("RECEIPT " + json.dumps(row, sort_keys=True))

    def conditions(self, label):
        count = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True)
        row = {"label": label, "uptime": subprocess.check_output(["uptime"], text=True).strip(),
               "loadavg": Path("/proc/loadavg").read_text().split()[:3],
               "scootercoind": int(count.stdout.strip() or 0) if count.returncode in (0, 1) else -1}
        self.log("CONDITIONS " + json.dumps(row, sort_keys=True))
        return row

    def begin_series(self, label):
        conditions = self.conditions(label)
        load = load_average() if self.allow_loaded else wait_for_timed_run()
        return {**conditions, "timed_load_before": load}

    def receipt_map(self):
        return {row["role"]: row for row in self.results["receipts"]}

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

    def fund_outputs(self, tip, coins, scripts, height, coin_value=VALUE):
        """Create one output per entry of scripts, then pad the funding history.

        Extra mature PoW coins are taken from the front of the stake list only
        when the first coin is exhausted. ``coin_value`` is explicit so the
        300 MiB mempool fixture can create non-dust large classical transactions.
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
            take = min(len(scripts) - cursor, FUNDING_BATCH, (source[2] - 2000) // coin_value - 1)
            if take <= 0:
                continue
            change = source[2] - take * coin_value - 2000
            tx = self.transaction([source], [(coin_value, script) for script in scripts[cursor:cursor + take]]
                                  + [(change, self.p2pk)])
            self.sign_p2pk(tx, 0)
            tx.rehash()
            txs.append(tx)
            funded.extend((tx.hash, n, coin_value) for n in range(take))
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

    def two_output_values(self, coins, fee=FEE):
        total = sum(coin[2] for coin in coins) - fee
        self.check("synthetic two-output spend has a positive value", total > 2)
        return [(total // 2, self.wpkh), (total - total // 2, self.wpkh)]

    def pq_multi_spend(self, coins, wrapped=False, fee=FEE):
        tx = self.transaction(coins, self.two_output_values(coins, fee))
        if wrapped:
            for vin in tx.vin:
                vin.scriptSig = CScript([bytes(self.pq["script"])])
        for index, coin in enumerate(coins):
            self.sign_pq(tx, index, coin[2])
        tx.rehash()
        return tx

    def classical_multi_spend(self, coins, kind, fee=FEE):
        tx = self.transaction(coins, self.two_output_values(coins, fee))
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for index, coin in enumerate(coins):
            if kind == "p2wpkh":
                digest = SegwitV0SignatureHash(self.p2pkh_code, tx, index, SIGHASH_ALL, coin[2])
                tx.wit.vtxinwit[index].scriptWitness.stack = [
                    self.key.sign_ecdsa(digest) + bytes([SIGHASH_ALL]), self.pubkey]
            else:
                digest, error = LegacySignatureHash(self.p2pkh_code, tx, index, SIGHASH_ALL)
                self.check("legacy synthetic sighash succeeds", error is None)
                tx.vin[index].scriptSig = CScript([
                    self.key.sign_ecdsa(digest) + bytes([SIGHASH_ALL]), self.pubkey])
        tx.rehash()
        return tx

    def record_size(self, profile, form, inputs, tx):
        raw = tx.serialize_with_witness()
        decoded = self.rpc("decoderawtransaction", raw.hex(), True)
        size, base, weight = self.independent_weight(raw)
        expected = (size, weight, (weight + 3) // 4)
        actual = (decoded["size"], decoded["weight"], decoded["vsize"])
        self.check(f"{profile} {form} k={inputs} RPC and independent sizes agree",
                   actual == expected, f"rpc={actual} independent={expected}")
        self.check(f"{profile} {form} k={inputs} has the declared input/output counts",
                   len(decoded["vin"]) == inputs and len(decoded["vout"]) == 2)
        if form in ("pq-native", "pq-wrapped"):
            base_weight = WEIGHT_FORMULAS[profile][0] + 72
            extra = WEIGHT_FORMULAS[profile][1]
            wrapping = 140 * inputs if form == "pq-wrapped" else 0
            expected_weight = base_weight + wrapping + (inputs - 1) * extra
            self.check(f"{profile} {form} k={inputs} matches the two-output serialization formula",
                       weight == expected_weight, f"measured={weight} expected={expected_weight}")
        row = {"profile": profile, "form": form, "inputs": inputs, "outputs": 2,
               "size_bytes": size, "base_bytes": base, "weight_wu": weight,
               "vsize_vb": (weight + 3) // 4, "txid": tx.hash,
               "receipts": {"source": self.receipt_map()["P"]}}
        self.results["size_matrix"].append(row)
        self.log("SIZE " + json.dumps(row, sort_keys=True))
        return row

    def run_size_matrix(self):
        for profile in PROFILES:
            self.begin_series(f"size-matrix-{profile}")
            tip, coins = self.prepare_node(profile, "weight", 4, f"size-{profile}")
            self.classical_scripts()
            self.wrapped_script = CScript(bytes.fromhex(subprocess.check_output(
                [str(self.verify_bench), "--p2sh", bytes(self.pq["script"]).hex()],
                text=True, timeout=20).strip()))
            cases, scripts = [], []
            for form in ("pq-native", "pq-wrapped", "p2wpkh", "p2pkh"):
                script = {"pq-native": self.pq["script"], "pq-wrapped": self.wrapped_script,
                          "p2wpkh": self.wpkh, "p2pkh": self.p2pkh_code}[form]
                for count in (1, 2, 4, 8):
                    start = len(scripts)
                    scripts.extend([script] * count)
                    cases.append((form, count, list(range(start, start + count))))
            tip, funded, height = self.fund_outputs(tip, coins, scripts, 120)
            for form, count, indexes in cases:
                selected = [funded[index] for index in indexes]
                if form.startswith("pq-"):
                    spend = self.pq_multi_spend(selected, wrapped=form == "pq-wrapped")
                else:
                    spend = self.classical_multi_spend(selected, form)
                accepted = self.rpc("testmempoolaccept", [ToHex(spend)])[0]
                self.check(f"{profile} {form} k={count} is a valid standard spend",
                           accepted["allowed"], repr(accepted))
                self.record_size(profile, form, count, spend)
                self.rpc("sendrawtransaction", ToHex(spend))
                tip, block = self.mine_block(tip, height, [spend])
                self.check(f"{profile} {form} k={count} confirms in the measurement block",
                           spend.hash in {entry["txid"] for entry in block["tx"]})
                height += 1
            self.stop()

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
        daemon = {"P": self.daemon, "U": self.u_daemon, "R": self.r_daemon}[kind]
        self.check(f"{name} has an explicit node binary", daemon is not None)
        args = [
            str(daemon), f"-datadir={datadir}", "-regtest", "-server=1",
            "-dnsseed=0", "-discover=0", "-upnp=0", "-listenonion=0", "-onlynet=ipv4",
            "-listen=1", f"-bind=127.0.0.1:{p2p_port}", f"-port={p2p_port}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={rpc_port}",
            "-par=1", "-persistmempool=0", "-printtoconsole=0", f"-mocktime={self.now}",
            "-debug=bench", "-debug=mempoolrej", f"-connect=127.0.0.1:{connect}",
        ]
        if kind == "P":
            args += [f"-pqprofile={profile}", "-vbparams=pqmldsa:1:9223372036854775807", "-pqcap=weight"]
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.owned_processes.append(proc)
        state = {"proc": proc, "datadir": datadir, "rpc": rpc_port, "p2p": p2p_port,
                 "password": password, "kind": kind, "name": name}
        self.fresh.append(state)
        return state

    def shutdown_wine(self):
        if self.r_daemon is None:
            return 0
        env = os.environ.copy()
        env["WINEPREFIX"] = str(Path(os.environ["PQ_OLD_WINEPREFIX"]).resolve())
        env["WINEDEBUG"] = "-all"
        env["WINEDLLOVERRIDES"] = "mscoree,mshtml=;winemenubuilder.exe=d"
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        server = Path(os.environ["PQ_OLD_WINE_ROOT"]).resolve() / "usr/lib/wine/wineserver64"
        subprocess.run([str(server), "-k"], env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
        result = None
        for _ in range(100):
            result = subprocess.run(["pgrep", "-a", "wine"], capture_output=True, text=True, check=False)
            if result.returncode == 1:
                return 0
            time.sleep(0.1)
        count = len(result.stdout.splitlines()) if result is not None and result.returncode == 0 else 0
        if count:
            processes = subprocess.check_output(["ps", "-eo", "pid,ppid,stat,comm"], text=True)
            wine_lines = [line.strip() for line in processes.splitlines() if "wine" in line.lower()]
            live = [line for line in wine_lines if not line.split(None, 3)[2].startswith("Z")]
            self.log(f"WINE-CLEANUP live={len(live)} defunct={len(wine_lines) - len(live)}")
            if live:
                self.log("WINE-LIVE " + "; ".join(live))
            return len(live)
        return 0

    def stop_fresh(self, state):
        try:
            standalone_rpc(state, "stop", quiet=True)
        except (OSError, RuntimeError):
            pass
        code = state["proc"].wait(timeout=120)
        self.fresh.remove(state)
        if state["kind"] == "R":
            self.check("R Wine prefix has no remaining Wine processes", self.shutdown_wine() == 0)
        self.check(f"fresh {state['kind']} node stopped over RPC", code == 0, str(code))

    @staticmethod
    def state_peak_rss(state):
        if state["kind"] != "R":
            return peak_rss_bytes(state["proc"].pid)
        peaks = []
        for status in Path("/proc").glob("[0-9]*/status"):
            try:
                text = status.read_text()
                name = re.search(r"^Name:\s+(.*)$", text, re.M).group(1)
                if "scootercoin" in name.lower():
                    match = re.search(r"^VmHWM:\s+(\d+) kB", text, re.M)
                    if match:
                        peaks.append(int(match.group(1)) * 1024)
            except (OSError, AttributeError):
                continue
        return max(peaks) if peaks else peak_rss_bytes(state["proc"].pid)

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
        series = self.begin_series(name)
        load_before = series["timed_load_before"]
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
        peak = self.state_peak_rss(state)
        self.stop_fresh(state)
        debug = (state["datadir"] / "regtest" / "debug.log").read_text(errors="replace")
        if chain["kind"] == "pow-release":
            pairs = []
            inputs = 0
            per_input = {"n": 0}
        else:
            pairs = [pair for pair in self.block_bench(debug) if pair["txins"] == chain["txins_per_block"]]
            self.check(f"{name} has one cold ConnectBlock sample per measured block",
                       len(pairs) == chain["blocks"], f"samples={len(pairs)} blocks={chain['blocks']}")
            inputs = chain["inputs_per_block"]
            per_input = stats([1000 * pair["verify_ms"] / inputs for pair in pairs])
        row = {
            "chain": chain["name"], "node": kind, "run": run, "profile": chain["profile"],
            "kind": chain["kind"], "chain_height": chain["height"], "measured_blocks": chain["blocks"],
            "wall_s": wall, "rpc_ready_s": ready, "blocks_per_s": chain["height"] / wall,
            "sync_after_rpc_ready_s": wall - ready,
            "cpu_s": cpu, "peak_rss_bytes": peak, "datadir_bytes": du_bytes(state["datadir"]),
            "connect_ms": stats([pair["connect_ms"] for pair in pairs]),
            "verify_ms": stats([pair["verify_ms"] for pair in pairs]),
            "verify_us_per_measured_input": per_input,
            "load_before": load_before, "load_after": load_after,
            "under_load": max(load_before, load_after) > 2,
            "conditions": series, "receipts": {role: self.receipt_map()[role] for role in ("P", kind)},
            "note": "Wine adds userspace emulation overhead" if kind == "R" else "native Linux binary",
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
        weights, rpc_weights, rpc_sizes, tx_counts = [], [], [], []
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
                rpc_sizes.append(block["size"])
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
                rpc_sizes.append(block["size"])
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
                 "block_weight": stats(rpc_weights), "block_size_bytes": stats(rpc_sizes)}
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

    # ---- relay and released-node measurements -------------------------------

    @staticmethod
    def network_snapshot(rpc):
        totals = rpc("getnettotals")
        sent, received = {}, {}
        peers = rpc("getpeerinfo")
        for peer in peers:
            for command, value in peer.get("bytessent_per_msg", {}).items():
                sent[command] = sent.get(command, 0) + value
            for command, value in peer.get("bytesrecv_per_msg", {}).items():
                received[command] = received.get(command, 0) + value
        return {"totalbytessent": totals["totalbytessent"],
                "totalbytesrecv": totals["totalbytesrecv"],
                "bytessent_per_msg": sent, "bytesrecv_per_msg": received,
                "peer_addresses": [peer["addr"] for peer in peers]}

    @staticmethod
    def network_delta(before, after):
        result = {key: after[key] - before[key] for key in ("totalbytessent", "totalbytesrecv")}
        for key in ("bytessent_per_msg", "bytesrecv_per_msg"):
            commands = set(before[key]) | set(after[key])
            result[key] = {command: after[key].get(command, 0) - before[key].get(command, 0)
                           for command in sorted(commands)
                           if after[key].get(command, 0) != before[key].get(command, 0)}
        return result

    def wait_tip(self, state, tip, laps=600):
        for _ in range(laps):
            try:
                if standalone_rpc(state, "getbestblockhash", quiet=True) == tip:
                    return
            except (OSError, RuntimeError):
                pass
            if state["proc"].poll() is not None:
                raise RuntimeError(f"{state['name']} exited while waiting for tip")
            time.sleep(0.1)
        raise RuntimeError(f"{state['name']} did not reach the relayed tip")

    def wait_relay(self, state, expected, expect_all):
        for _ in range(200):
            pool = set(standalone_rpc(state, "getrawmempool", quiet=True))
            if expect_all and expected <= pool:
                return pool
            if not expect_all and not (expected & pool):
                debug_path = state["datadir"] / "regtest" / "debug.log"
                text = debug_path.read_text(errors="replace") if debug_path.exists() else ""
                if ("Witness version reserved" in text
                        and all(txid in text for txid in expected)
                        and text.count("Witness version reserved") >= len(expected)):
                    return pool
            self.now += 1
            self.rpc("setmocktime", self.now, quiet=True)
            standalone_rpc(state, "setmocktime", self.now, quiet=True)
            time.sleep(0.1)
        raise RuntimeError(f"relay did not reach the expected {'acceptance' if expect_all else 'refusal'} state")

    def run_relay(self, profile, runs, receiver_kind):
        self.begin_series(f"relay-P-{receiver_kind}-{profile}")
        tip, coins = self.prepare_node(profile, "weight", 4, f"relay-{profile}-{receiver_kind}")
        per_block = WEIGHT_LIMIT // WEIGHT_FORMULAS[profile][0]
        count = per_block + 1
        tip, funded, height = self.fund_outputs(tip, coins, [self.pq["script"]] * (runs * count), 120)
        for run in range(1, runs + 1):
            if run > 1:
                self.stop()
                self.start(profile, "weight", 4, reuse=True)
                self.hold_loopback_peer()
            receiver = self.start_fresh(receiver_kind, f"relay-{profile}-{receiver_kind}-r{run}", profile,
                                        self.current["p2p"])
            self.wait_tip(receiver, tip)
            self.check("relay receiver starts with loopback peers only",
                       all(peer["addr"].startswith("127.0.0.1:") for peer in
                           standalone_rpc(receiver, "getpeerinfo")))
            offered = [self.make_spend([coin]) for coin in funded[(run - 1) * count:run * count]]
            source_rpc = self.rpc
            receiver_rpc = lambda method, *params, quiet=False: standalone_rpc(
                receiver, method, *params, quiet=quiet)
            before_tx_source = self.network_snapshot(source_rpc)
            before_tx_receiver = self.network_snapshot(receiver_rpc)
            for tx in offered:
                self.rpc("sendrawtransaction", ToHex(tx))
            expected = {tx.hash for tx in offered}
            receiver_pool = self.wait_relay(receiver, expected, expect_all=receiver_kind == "P")
            after_tx_source = self.network_snapshot(source_rpc)
            after_tx_receiver = self.network_snapshot(receiver_rpc)
            outcome = standalone_rpc(receiver, "testmempoolaccept", [ToHex(offered[0])])[0] if receiver_kind == "U" else None
            if receiver_kind == "U":
                self.check("U refuses every valid PQ spend under legacy relay policy",
                           not receiver_pool and not outcome["allowed"], repr(outcome))
            else:
                self.check("second P accepts every valid PQ spend by relay", expected <= receiver_pool)
            before_block_source = self.network_snapshot(source_rpc)
            before_block_receiver = self.network_snapshot(receiver_rpc)
            # The source may search future 16-second kernel slots and relays the
            # new header immediately. Advance the receiver before that relay.
            standalone_rpc(receiver, "setmocktime", self.now + 4096, quiet=True)
            tip, selected, block = self.assemble(tip, height, offered)
            pq_weight = self.audit(selected, block, "weight", 4)
            standalone_rpc(receiver, "setmocktime", block["time"], quiet=True)
            self.check("relayed PQ block is full and one offered spend remains",
                       len(selected) == per_block and pq_weight + WEIGHT_FORMULAS[profile][0] > WEIGHT_LIMIT)
            self.wait_tip(receiver, tip)
            after_block_source = self.network_snapshot(source_rpc)
            after_block_receiver = self.network_snapshot(receiver_rpc)
            self.check(f"P and {receiver_kind} have the same tip after full-cap block relay",
                       self.rpc("getbestblockhash") == standalone_rpc(receiver, "getbestblockhash") == tip)
            row = {"profile": profile, "run": run, "source": "P", "receiver": receiver_kind,
                   "offered_tx": count, "receiver_accepted_tx": len(receiver_pool),
                   "receiver_refusal": outcome, "block_tx": len(selected),
                   "block_pq_inputs": sum(len(tx.vin) for tx in selected),
                   "block_pq_weight_wu": pq_weight, "block_weight_wu": block["weight"],
                   "block_size_bytes": block["size"],
                   "tx_source_delta": self.network_delta(before_tx_source, after_tx_source),
                   "tx_receiver_delta": self.network_delta(before_tx_receiver, after_tx_receiver),
                   "block_source_delta": self.network_delta(before_block_source, after_block_source),
                   "block_receiver_delta": self.network_delta(before_block_receiver, after_block_receiver),
                   "conditions": self.conditions(f"relay-{profile}-r{run}"),
                   "receipts": {role: self.receipt_map()[role] for role in ("P", receiver_kind)}}
            self.results["relay"].append(row)
            self.log("RELAY " + json.dumps(row, sort_keys=True))
            self.stop_fresh(receiver)
            height += 1
        self.stop()

    def release_pow_chain(self, profile, relay_runs):
        self.start(profile, "weight", 4, name="release-pow")
        self.classical_scripts()
        descriptor = self.rpc("getdescriptorinfo", f"pk({self.pubkey.hex()})")["descriptor"]
        hashes = self.rpc("generatetodescriptor", 101, descriptor)
        coins = []
        for height, block_hash in enumerate(hashes, 1):
            coinbase = self.rpc("getblock", block_hash, 2)["tx"][0]
            for output in coinbase["vout"]:
                if output["scriptPubKey"]["hex"] == self.p2pk.hex():
                    coin = (coinbase["txid"], output["n"], round(output["value"] * COIN))
                    self.stake_heights[coin[:2]] = (height, block_hash)
                    coins.append(coin)
        count = 8 * relay_runs
        funding = self.transaction([coins[0]], [(VALUE, self.wpkh) for _ in range(count)]
                                   + [(coins[0][2] - count * VALUE - 2000, self.p2pk)])
        self.sign_p2pk(funding, 0)
        funding.rehash()
        self.rpc("sendrawtransaction", ToHex(funding))
        hashes = self.rpc("generatetodescriptor", 9, descriptor)
        self.check("released-node chain ends at the common PoW cutoff",
                   self.rpc("getblockcount") == 110)
        funded = [(funding.hash, index, VALUE) for index in range(count)]
        self.check("classical relay funding confirmed before height 110",
                   self.rpc("gettxout", funded[-1][0], funded[-1][1]) is not None)
        self.now = max(self.now, self.rpc("getblockheader", hashes[-1])["time"])
        self.set_time(self.now)
        return {"name": "release-pow-110", "kind": "pow-release", "profile": profile,
                "blocks": 0, "height": 110, "tip": hashes[-1], "txins_per_block": 0,
                "inputs_per_block": 0}, funded

    def run_release(self, profile, runs):
        if self.r_daemon is None:
            raise RuntimeError("release measurements require --r-daemon and the WP1 Wine environment")
        self.begin_series("release-sync-and-relay")
        chain, funded = self.release_pow_chain(profile, runs)
        for run in range(1, runs + 1):
            for kind in ("R", "U"):
                self.sync_fresh(chain, kind, run)
        for run in range(1, runs + 1):
            self.stop()
            self.start(profile, "weight", 4, reuse=True)
            receiver = self.start_fresh("R", f"relay-release-R-r{run}", profile, self.current["p2p"])
            self.wait_tip(receiver, chain["tip"])
            offered = [self.classical_multi_spend([coin], "p2wpkh")
                       for coin in funded[(run - 1) * 8:run * 8]]
            source_rpc = self.rpc
            receiver_rpc = lambda method, *params, quiet=False: standalone_rpc(
                receiver, method, *params, quiet=quiet)
            before_source = self.network_snapshot(source_rpc)
            before_receiver = self.network_snapshot(receiver_rpc)
            for tx in offered:
                self.rpc("sendrawtransaction", ToHex(tx))
            expected = {tx.hash for tx in offered}
            pool = self.wait_relay(receiver, expected, expect_all=True)
            after_source = self.network_snapshot(source_rpc)
            after_receiver = self.network_snapshot(receiver_rpc)
            self.check("released R accepts all classical pre-ACTIVE relay transactions",
                       expected <= pool)
            row = {"profile": profile, "run": run, "source": "P", "receiver": "R",
                   "height": 110, "deployment": "DEFINED", "offered_tx": len(offered),
                   "receiver_accepted_tx": len(pool & expected),
                   "tx_source_delta": self.network_delta(before_source, after_source),
                   "tx_receiver_delta": self.network_delta(before_receiver, after_receiver),
                   "scope_note": "R is limited to this <=110 PoW chain; active PQ and PoS rows use U.",
                   "conditions": self.conditions(f"release-relay-r{run}"),
                   "receipts": {role: self.receipt_map()[role] for role in ("P", "R")}}
            self.results["relay"].append(row)
            self.log("RELAY-RELEASE " + json.dumps(row, sort_keys=True))
            self.stop_fresh(receiver)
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

    # ---- default-size mempool and fee consequences ---------------------------

    def restart_source_with_options(self, profile, extra_args):
        state = self.current
        self.stop()
        self.rpc_port, self.p2p_port = state["rpc"], state["p2p"]
        args = [
            str(self.daemon), f"-datadir={state['datadir']}", "-regtest", "-server=1",
            "-dnsseed=0", "-discover=0", "-upnp=0", "-listenonion=0", "-onlynet=ipv4",
            "-listen=1", f"-bind=127.0.0.1:{state['p2p']}", f"-port={state['p2p']}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={state['rpc']}",
            "-par=1", "-persistmempool=0", "-printtoconsole=0", f"-mocktime={self.now}",
            "-debug=validation", "-debug=bench", "-debug=mempool", f"-pqprofile={profile}",
            "-vbparams=pqmldsa:1:9223372036854775807", "-pqcap=weight",
            "-pqcapcount=4", f"-pqcapwindow={WINDOW}", f"-pqcapwindowmax={WINDOW_MAX}",
        ] + list(extra_args)
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.owned_processes.append(proc)
        state["proc"] = proc
        self.current = state
        self.node = proc
        for _ in range(600):
            try:
                self.rpc("getblockcount", quiet=True)
                break
            except (OSError, RuntimeError):
                if proc.poll() is not None:
                    raise RuntimeError("measurement daemon exited during configured restart")
                time.sleep(0.1)
        else:
            raise RuntimeError("configured measurement daemon did not become ready")
        self.hold_loopback_peer()
        return state

    @staticmethod
    def fee_sats(rate, vsize):
        return math.ceil(Decimal(str(rate)) * Decimal(COIN) * Decimal(vsize) / Decimal(1000))

    def mempool_pq_spend(self, coin, fee):
        tx = self.transaction([coin], [(coin[2] - fee, self.p2pk)])
        self.sign_pq(tx, 0, coin[2])
        tx.rehash()
        return tx

    def large_classical(self, coin, outputs=900, fee=50000):
        value = (coin[2] - fee) // outputs
        if value <= 300:
            raise RuntimeError("large classical synthetic outputs would be dust")
        tx = self.transaction([coin], [(value, self.p2pk) for _ in range(outputs)])
        self.sign_p2pk(tx, 0)
        tx.rehash()
        return tx

    def run_mempool(self, profile):
        self.begin_series(f"mempool-300-{profile}")
        tip, coins = self.prepare_node(profile, "weight", 4, f"mempool-{profile}")
        self.classical_scripts()
        coin_value = 1_000_000
        scripts = [self.pq["script"]] * 4000 + [self.p2pk] * 220
        tip, funded, height = self.fund_outputs(tip, coins, scripts, 120, coin_value=coin_value)
        pq_coins = funded[:4000]
        classical_coins = funded[4000:]
        self.restart_source_with_options(profile, ("-maxmempool=300",))
        info = self.rpc("getmempoolinfo")
        self.check("outer mempool uses the unscaled -maxmempool=300 default",
                   info["maxmempool"] == 300_000_000, repr(info))
        self.check("PQ lane retains its production 8,000,000-byte limit",
                   info["pq"]["maxpqmempool"] == 8_000_000, repr(info["pq"]))

        ballast = []
        for coin in classical_coins[:160]:
            tx = self.large_classical(coin)
            self.rpc("sendrawtransaction", ToHex(tx))
            ballast.append(tx.hash)
            if self.rpc("getmempoolinfo")["usage"] >= 4_000_000:
                break
        info = self.rpc("getmempoolinfo")
        self.check("classical traffic provides at least four MB of shared-pool ballast",
                   info["usage"] >= 4_000_000 and set(ballast) <= set(self.rpc("getrawmempool")))

        cursor = 0
        sample = self.mempool_pq_spend(pq_coins[cursor], fee=20000)
        cursor += 1
        before = self.rpc("getmempoolinfo")["pq"]["usage"]
        self.rpc("sendrawtransaction", ToHex(sample))
        per_entry = self.rpc("getmempoolinfo")["pq"]["usage"] - before
        self.check("PQ allocation probe has a positive per-entry size", per_entry > 0)
        transactions = [sample]
        submitted = {sample.hash}
        while len(transactions) * per_entry < 12_000_000 and cursor < len(pq_coins):
            tx = self.mempool_pq_spend(pq_coins[cursor], fee=40000 + cursor * 100)
            cursor += 1
            self.rpc("sendrawtransaction", ToHex(tx))
            transactions.append(tx)
            submitted.add(tx.hash)
        self.check("synthetic funding covers at least 1.5 times the PQ lane",
                   len(transactions) * per_entry >= 12_000_000,
                   f"offered={len(transactions) * per_entry}")
        info = self.rpc("getmempoolinfo")
        verbose = self.rpc("getrawmempool", True)
        pool = set(verbose)
        evicted = submitted - pool
        static = Decimal("0.00001")
        self.check("300 MB outer pool remains within its configured bound",
                   info["usage"] <= 300_000_000)
        self.check("PQ spam is bounded by the dedicated lane and evicts PQ entries",
                   info["pq"]["usage"] <= 8_000_000 and len(evicted) > 0,
                   f"usage={info['pq']['usage']} evicted={len(evicted)}")
        self.check("PQ eviction raises only the PQ rolling fee",
                   Decimal(str(info["pq"]["pqmempoolminfee"])) > static
                   and Decimal(str(info["mempoolminfee"])) == static, repr(info))
        self.check("no classical ballast transaction is evicted by PQ spam",
                   set(ballast) <= pool, f"missing={len(set(ballast) - pool)}")

        probes = []
        for coin in classical_coins[160:164]:
            tx = self.transaction([coin], self.two_output_values([coin], fee=1000))
            self.sign_p2pk(tx, 0)
            tx.rehash()
            self.rpc("sendrawtransaction", ToHex(tx))
            probes.append(tx)
        template = self.template()
        by_id = {tx.hash: tx for tx in transactions + probes}
        selected = [by_id[txid] for txid in (entry["txid"] for entry in template["transactions"])
                    if txid in by_id]
        self.check("real assembler selects every ordinary classical probe in one block",
                   {tx.hash for tx in probes} <= {tx.hash for tx in selected})
        pq_weight = sum(tx_weight(tx) for tx in selected if tx.hash in submitted)
        self.check("mempool probe block respects the PQ cap", pq_weight <= WEIGHT_LIMIT,
                   f"pq_weight={pq_weight}")
        tip, block = self.mine_block(tip, height, selected)
        confirmed = {entry["txid"] for entry in block["tx"]}
        self.check("all ordinary classical transactions confirm within one block",
                   {tx.hash for tx in probes} <= confirmed)
        marginal_vsize = (WEIGHT_FORMULAS[profile][1] + 3) // 4
        row = {"profile": profile, "outer_limit_bytes": info["maxmempool"],
               "pq_lane_limit_bytes": info["pq"]["maxpqmempool"],
               "offered_pq_allocation_bytes": len(transactions) * per_entry,
               "offered_pq_tx": len(transactions), "retained_pq_tx": info["pq"]["size"],
               "evicted_pq_tx": len(evicted), "classical_ballast_tx": len(ballast),
               "classical_evicted": 0, "classical_probe_tx": len(probes),
               "classical_confirmation_delay_blocks": 1,
               "mempool_before_block": info, "process_rss_bytes": rss_bytes(self.node.pid),
               "process_peak_rss_bytes": peak_rss_bytes(self.node.pid),
               "probe_block_pq_weight_wu": pq_weight, "probe_block_weight_wu": block["weight"],
               "rolling_pq_minfee_sco_per_kvb": info["pq"]["pqmempoolminfee"],
               "classical_minfee_sco_per_kvb": info["mempoolminfee"],
               "marginal_pq_input_vsize_vb": marginal_vsize,
               "rolling_min_fee_per_additional_pq_input_sats": self.fee_sats(
                   info["pq"]["pqmempoolminfee"], marginal_vsize),
               "conditions": self.conditions(f"mempool-{profile}-complete"),
               "receipts": {"P": self.receipt_map()["P"]},
               "scope_note": "The dedicated 8 MB lane binds; the 300 MB outer pool is not filled and no global-full extrapolation is claimed."}
        self.results["mempool"].append(row)
        self.log("MEMPOOL " + json.dumps(row, sort_keys=True))
        self.stop()

    def run_mempool_full(self, profile, deadline_seconds):
        """Fill the production-size outer pool, retaining partial results at the deadline."""
        self.begin_series(f"mempool-full-300-{profile}")
        tip, coins = self.prepare_node(profile, "weight", 4, f"mempool-full-{profile}")
        self.classical_scripts()
        coin_value = 1_000_000
        scripts = [self.pq["script"]] * 4000 + [self.p2pk] * 5000
        tip, funded, height = self.fund_outputs(tip, coins, scripts, 120, coin_value=coin_value)
        pq_coins = funded[:4000]
        classical_coins = funded[4000:]
        probe_coins = classical_coins[-4:]
        fill_coins = classical_coins[:-4]
        self.restart_source_with_options(profile, ("-maxmempool=300",))
        outer_limit, pq_limit = 300_000_000, 8_000_000
        static = Decimal("0.00001")
        info = self.rpc("getmempoolinfo")
        self.check("full phase retains the default 300,000,000-byte outer limit",
                   info["maxmempool"] == outer_limit, repr(info))
        self.check("full phase retains the production 8,000,000-byte PQ lane",
                   info["pq"]["maxpqmempool"] == pq_limit, repr(info["pq"]))
        target_usage = info["maxmempool"] - 1_000_000
        max_outer = max_pq = 0
        samples = []

        def observe(label, retain=False):
            nonlocal max_outer, max_pq
            current = self.rpc("getmempoolinfo")
            max_outer = max(max_outer, current["usage"])
            max_pq = max(max_pq, current["pq"]["usage"])
            if retain:
                sample = {"label": label, "elapsed_s": time.perf_counter() - fill_started,
                          "mempool": current}
                samples.append(sample)
                self.log("MEMPOOL-FULL-PROGRESS " + json.dumps(sample, sort_keys=True))
            return current

        fill_started = time.perf_counter()
        classical_txs, classical_fees = [], {}
        classical_index = {}
        latest_info = info

        def submit_classical(coin):
            nonlocal latest_info
            index = len(classical_txs) + 1
            fee = 50000 + index * 10
            tx = self.large_classical(coin, fee=fee)
            vsize = (tx_weight(tx) + 3) // 4
            required = self.fee_sats(latest_info["mempoolminfee"], vsize) + 1000
            if required > fee:
                fee = required
                tx = self.large_classical(coin, fee=fee)
            if self.rpc("sendrawtransaction", ToHex(tx)) != tx.hash:
                raise RuntimeError("large standard classical transaction was not accepted")
            classical_txs.append(tx)
            classical_fees[tx.hash] = fee
            classical_index[tx.hash] = index
            latest_info = observe("classical-fill", index % 250 == 0)
            return latest_info

        # Reuse WP4's large standard transaction shape for the initial ballast.
        cursor = 0
        while info["usage"] < 4_000_000:
            info = submit_classical(fill_coins[cursor])
            cursor += 1
        initial_classical_count = len(classical_txs)
        self.check("full phase starts with at least four MB of classical ballast",
                   info["usage"] >= 4_000_000 and
                   {tx.hash for tx in classical_txs} <= set(self.rpc("getrawmempool")))

        # First bind the dedicated lane just as in WP4. Every observed snapshot
        # feeds the independent max-usage audits, including these submissions.
        pq_cursor = 0
        sample = self.mempool_pq_spend(pq_coins[pq_cursor], fee=20000)
        pq_cursor += 1
        before = self.rpc("getmempoolinfo")["pq"]["usage"]
        self.rpc("sendrawtransaction", ToHex(sample))
        per_entry = self.rpc("getmempoolinfo")["pq"]["usage"] - before
        if per_entry <= 0:
            raise RuntimeError("PQ allocation probe has a non-positive per-entry size")
        pq_txs = [sample]
        pq_submitted = {sample.hash}
        while len(pq_txs) * per_entry < 12_000_000 and pq_cursor < len(pq_coins):
            tx = self.mempool_pq_spend(pq_coins[pq_cursor], fee=40000 + pq_cursor * 100)
            pq_cursor += 1
            self.rpc("sendrawtransaction", ToHex(tx))
            pq_txs.append(tx)
            pq_submitted.add(tx.hash)
            info = observe("pq-lane-fill")
        self.check("full phase offers at least 1.5 times the PQ lane",
                   len(pq_txs) * per_entry >= 12_000_000,
                   f"offered={len(pq_txs) * per_entry}")
        lane_info = observe("pq-lane-bound", True)
        lane_pool = set(self.rpc("getrawmempool"))
        pq_before_outer = pq_submitted & lane_pool
        pq_lane_evicted = pq_submitted - lane_pool
        self.check("full phase PQ-lane pressure evicts PQ before outer pressure",
                   len(pq_lane_evicted) > 0 and lane_info["pq"]["usage"] <= pq_limit,
                   f"usage={lane_info['pq']['usage']} evicted={len(pq_lane_evicted)}")
        self.check("full phase PQ-lane pressure leaves classical ballast and minfee intact",
                   {tx.hash for tx in classical_txs} <= lane_pool and
                   Decimal(str(lane_info["mempoolminfee"])) == static, repr(lane_info))
        pq_lane_fill_s = time.perf_counter() - fill_started

        # The implementation deliberately trims PQ first at the shared limit.
        # Continue adding independent, increasingly funded classical transactions
        # until classical trimming starts, then overflow 24 more times to measure
        # a sustained full-pool state rather than a single boundary crossing.
        first_pq_global = None
        first_classical_eviction = None
        classical_evicted = set()
        overflow_remaining = None
        deadline_reached = False
        previous_info = lane_info
        while True:
            if cursor >= len(fill_coins):
                raise RuntimeError("synthetic classical funding exhausted before outer fullness")
            if time.perf_counter() - fill_started >= deadline_seconds:
                deadline_reached = True
                break
            previous_info = submit_classical(fill_coins[cursor])
            cursor += 1
            if first_pq_global is None and previous_info["pq"]["size"] < lane_info["pq"]["size"]:
                first_pq_global = {"classical_submitted": len(classical_txs),
                                   "mempool": previous_info}
            if (Decimal(str(previous_info["mempoolminfee"])) > static
                    or overflow_remaining is not None):
                current_pool = set(self.rpc("getrawmempool"))
                offered_classical = {tx.hash for tx in classical_txs}
                newly_evicted = offered_classical - current_pool - classical_evicted
                classical_evicted.update(newly_evicted)
                if newly_evicted and first_classical_eviction is None:
                    first_classical_eviction = {
                        "classical_submitted": len(classical_txs),
                        "newly_evicted": len(newly_evicted),
                        "evicted_submission_indexes": sorted(classical_index[txid] for txid in newly_evicted),
                        "mempool": previous_info,
                    }
                    if previous_info["usage"] >= target_usage:
                        overflow_remaining = 24
                elif overflow_remaining is not None:
                    overflow_remaining -= 1
                    if overflow_remaining == 0:
                        break
        full_info = observe("outer-full" if classical_evicted else "deadline-partial", True)
        final_pool = set(self.rpc("getrawmempool"))
        offered_classical = {tx.hash for tx in classical_txs}
        classical_evicted = offered_classical - final_pool
        pq_global_evicted = pq_before_outer - final_pool
        reached_outer = bool(classical_evicted) and max_outer >= target_usage
        fill_seconds = time.perf_counter() - fill_started
        self.check("full phase reaches classical trimming or explicitly reports its deadline",
                   reached_outer or deadline_reached,
                   f"reached={reached_outer} deadline={deadline_reached} max_usage={max_outer}")
        if reached_outer:
            self.check("global fullness raises the classical rolling minimum",
                       Decimal(str(full_info["mempoolminfee"])) > static, repr(full_info))
            self.check("shared-limit pressure trims PQ before classical entries",
                       bool(pq_global_evicted) and first_pq_global is not None
                       and first_classical_eviction is not None,
                       f"pq_global={len(pq_global_evicted)} classical={len(classical_evicted)}")
        self.check("full phase outer usage never exceeds 300,000,000 bytes",
                   max_outer <= outer_limit, f"max_observed={max_outer}")
        self.check("full phase PQ-lane usage never exceeds 8,000,000 bytes",
                   max_pq <= pq_limit, f"max_observed={max_pq}")

        template_started = time.perf_counter()
        full_template = self.template()
        full_template_ms = (time.perf_counter() - template_started) * 1000
        rss_before_template = rss_bytes(self.node.pid)

        # Size each probe independently, then pay the rolling classical minimum
        # plus a margin that also orders the probes ahead of the large ballast.
        probe_rate = Decimal(str(full_info["mempoolminfee"]))
        probes, probe_fees, probe_minimum_fees, probe_vsizes = [], [], [], []
        for coin in probe_coins:
            tx = self.transaction([coin], self.two_output_values([coin], fee=1000))
            self.sign_p2pk(tx, 0)
            tx.rehash()
            vsize = (tx_weight(tx) + 3) // 4
            minimum_fee = self.fee_sats(probe_rate, vsize)
            fee = max(20000, minimum_fee + 10000)
            tx = self.transaction([coin], self.two_output_values([coin], fee=fee))
            self.sign_p2pk(tx, 0)
            tx.rehash()
            self.rpc("sendrawtransaction", ToHex(tx))
            observe("minfee-probe")
            probes.append(tx)
            probe_fees.append(fee)
            probe_minimum_fees.append(minimum_fee)
            probe_vsizes.append((tx_weight(tx) + 3) // 4)
        self.check("four classical probes pay at least the post-fill rolling minimum",
                   len(probes) == 4 and all(fee >= minimum
                                            for fee, minimum in zip(probe_fees, probe_minimum_fees)))
        self.check("all post-fill classical probes enter the full outer pool",
                   {tx.hash for tx in probes} <= set(self.rpc("getrawmempool")))
        # getblocktemplate caches for five seconds according to the node clock.
        # Advance mocktime so this second call assembles the post-probe mempool.
        self.now += 6
        self.set_time(self.now)
        template_started = time.perf_counter()
        probe_template = self.template()
        probe_template_ms = (time.perf_counter() - template_started) * 1000
        by_id = {tx.hash: tx for tx in classical_txs + pq_txs + probes}
        selected = [by_id[txid] for txid in (entry["txid"] for entry in probe_template["transactions"])
                    if txid in by_id]
        self.log("FULL-PROBE-TEMPLATE " + json.dumps({
            "template_tx": len(probe_template["transactions"]),
            "selected_known_tx": len(selected),
            "probe_ids": [tx.hash for tx in probes],
            "selected_probe_ids": [tx.hash for tx in selected if tx.hash in {p.hash for p in probes}],
            "missing_probe_ids": sorted({tx.hash for tx in probes} - {tx.hash for tx in selected}),
            "probe_fees": probe_fees, "probe_vsizes": probe_vsizes,
            "template_weight": sum(entry.get("weight", 0) for entry in probe_template["transactions"]),
        }, sort_keys=True))
        self.check("full-pool assembler selects every classical minfee probe",
                   {tx.hash for tx in probes} <= {tx.hash for tx in selected},
                   f"selected={len(selected)} template={len(probe_template['transactions'])}")
        pq_weight = sum(tx_weight(tx) for tx in selected if tx.hash in pq_submitted)
        self.check("full-pool probe block respects the PQ cap", pq_weight <= WEIGHT_LIMIT,
                   f"pq_weight={pq_weight}")
        tip, block = self.mine_block(tip, height, selected)
        confirmed = {entry["txid"] for entry in block["tx"]}
        self.check("all classical minfee probes confirm within one block",
                   {tx.hash for tx in probes} <= confirmed)
        self.check("full phase source has the expected common chain tip",
                   self.rpc("getbestblockhash") == tip and self.rpc("getblockcount") == height)

        evicted_indexes = sorted(classical_index[txid] for txid in classical_evicted)
        retained_indexes = sorted(classical_index[txid] for txid in offered_classical & final_pool)
        row = {
            "profile": profile, "outer_limit_bytes": outer_limit,
            "pq_lane_limit_bytes": pq_limit, "target_usage_bytes": target_usage,
            "reached_outer_limit": reached_outer, "deadline_reached": deadline_reached,
            "fill_deadline_seconds": deadline_seconds, "max_outer_usage_bytes": max_outer,
            "max_pq_lane_usage_bytes": max_pq,
            "outer_limit_headroom_bytes": outer_limit - max_outer,
            "time_to_fill_s": fill_seconds, "pq_lane_fill_s": pq_lane_fill_s,
            "classical_fill_s": fill_seconds - pq_lane_fill_s,
            "offered_pq_allocation_bytes": len(pq_txs) * per_entry,
            "offered_pq_tx": len(pq_txs),
            "pq_lane_evicted_before_outer_tx": len(pq_lane_evicted),
            "pq_retained_before_outer_tx": len(pq_before_outer),
            "pq_global_evicted_tx": len(pq_global_evicted),
            "pq_retained_final_tx": len(pq_before_outer & final_pool),
            "initial_classical_ballast_tx": initial_classical_count,
            "offered_classical_tx": len(classical_txs),
            "retained_classical_tx": len(offered_classical & final_pool),
            "classical_evicted_tx": len(classical_evicted),
            "classical_evicted_submission_indexes": evicted_indexes,
            "classical_evicted_fee_sats": stats([classical_fees[txid] for txid in classical_evicted]),
            "classical_retained_fee_sats": stats([
                classical_fees[txid] for txid in offered_classical & final_pool]),
            "classical_evicted_sample": [
                {"submission_index": classical_index[txid], "txid": txid,
                 "fee_sats": classical_fees[txid]}
                for txid in sorted(classical_evicted, key=lambda item: classical_index[item])[:8]],
            "classical_retained_submission_index_range": [retained_indexes[0], retained_indexes[-1]]
            if retained_indexes else [],
            "mempool_before_outer_fill": lane_info, "mempool_before_block": full_info,
            "first_pq_global_eviction": first_pq_global,
            "first_classical_eviction": first_classical_eviction,
            "outer_usage_samples": samples,
            "classical_minfee_before_outer_sco_per_kvb": lane_info["mempoolminfee"],
            "classical_minfee_after_fill_sco_per_kvb": full_info["mempoolminfee"],
            "rolling_pq_minfee_before_outer_sco_per_kvb": lane_info["pq"]["pqmempoolminfee"],
            "classical_probe_tx": len(probes), "classical_confirmation_delay_blocks": 1,
            "classical_probe_minfee_sco_per_kvb": full_info["mempoolminfee"],
            "classical_probe_vsize_vb": probe_vsizes,
            "classical_probe_minimum_fee_sats": probe_minimum_fees,
            "classical_probe_actual_fee_sats": probe_fees,
            "full_pool_template_ms": full_template_ms,
            "full_pool_template_tx": len(full_template["transactions"]),
            "probe_template_ms": probe_template_ms,
            "probe_template_tx": len(probe_template["transactions"]),
            "probe_block_pq_weight_wu": pq_weight, "probe_block_weight_wu": block["weight"],
            "source_tip": tip,
            "process_rss_before_template_bytes": rss_before_template,
            "process_rss_bytes": rss_bytes(self.node.pid),
            "process_peak_rss_bytes": peak_rss_bytes(self.node.pid),
            "conditions": self.conditions(f"mempool-full-{profile}-complete"),
            "receipts": {"P": self.receipt_map()["P"]},
            "scope_note": ("Measured at the default 300,000,000-byte outer limit; no extrapolation."
                           if reached_outer else
                           "PARTIAL: the fill deadline expired before classical outer-limit trimming; no full-pool extrapolation."),
        }
        self.results["mempool_full"].append(row)
        self.log("MEMPOOL-FULL " + json.dumps(row, sort_keys=True))
        peers = self.rpc("getpeerinfo")
        self.check("full phase ends with loopback measurement peers only",
                   bool(peers) and all(peer["addr"].startswith("127.0.0.1:")
                                       and peer.get("addrbind", "").startswith("127.0.0.1:")
                                       for peer in peers), repr(peers))
        self.stop()

    def run_fees(self, profile):
        self.begin_series(f"fees-{profile}")
        tip, coins = self.prepare_node(profile, "weight", 4, f"fees-{profile}")
        self.classical_scripts()
        tip, funded, height = self.fund_outputs(
            tip, coins, [self.pq["script"], self.wpkh, self.p2pkh_code], 120)
        transactions = [self.pq_multi_spend(funded[:1]),
                        self.classical_multi_spend(funded[1:2], "p2wpkh"),
                        self.classical_multi_spend(funded[2:3], "p2pkh")]
        info = self.rpc("getmempoolinfo")
        rates = {"pq-native": info["pq"]["pqminrelaytxfee"],
                 "p2wpkh": info["minrelaytxfee"], "p2pkh": info["minrelaytxfee"]}
        for form, tx in zip(("pq-native", "p2wpkh", "p2pkh"), transactions):
            raw = tx.serialize_with_witness()
            size, base, weight = self.independent_weight(raw)
            decoded = self.rpc("decoderawtransaction", raw.hex(), True)
            self.check(f"fee fixture {profile} {form} has consistent serialization",
                       (decoded["size"], decoded["weight"], decoded["vsize"])
                       == (size, weight, (weight + 3) // 4))
            rate = rates[form]
            row = {"profile": profile, "form": form, "inputs": 1, "outputs": 2,
                   "size_bytes": size, "weight_wu": weight, "vsize_vb": decoded["vsize"],
                   "default_minfee_sco_per_kvb": rate,
                   "default_minimum_fee_sats": self.fee_sats(rate, decoded["vsize"]),
                   "actual_synthetic_fee_sats": FEE,
                   "receipts": {"P": self.receipt_map()["P"]}}
            self.results["fees"].append(row)
            self.log("FEE " + json.dumps(row, sort_keys=True))
            self.rpc("sendrawtransaction", raw.hex())
        tip, block = self.mine_block(tip, height, transactions)
        self.check("all typical one-input two-output fee fixtures confirm",
                   {tx.hash for tx in transactions} <= {entry["txid"] for entry in block["tx"]})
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
                    series = self.begin_series(f"{label}-{case}-r{run}")
                    load_before = series["timed_load_before"]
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
        summary["size_matrix"] = [{key: row[key] for key in
                                   ("profile", "form", "inputs", "outputs", "size_bytes", "weight_wu", "vsize_vb")}
                                  for row in self.results["size_matrix"]]
        summary["relay"] = [{key: row[key] for key in
                             ("profile", "run", "source", "receiver", "offered_tx", "receiver_accepted_tx")}
                            | {"tx_source_delta": row["tx_source_delta"],
                               "tx_receiver_delta": row["tx_receiver_delta"],
                               "block_source_delta": row.get("block_source_delta"),
                               "block_receiver_delta": row.get("block_receiver_delta")}
                            for row in self.results["relay"]]
        summary["mempool"] = self.results["mempool"]
        summary["mempool_full"] = self.results["mempool_full"]
        summary["fees"] = self.results["fees"]
        summary["receipts"] = self.results["receipts"]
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
    parser.add_argument("--r-daemon", default=os.environ.get("PQ_OLD_DAEMON"))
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
    parser.add_argument("--relay-runs", type=int, default=3)
    parser.add_argument("--mempool-full-seconds", type=int, default=1500,
                        help="per-profile fill budget; partial usage is reported explicitly at expiry")
    parser.add_argument("--allow-loaded", action="store_true",
                        help="measure under recorded concurrent load instead of waiting for load <= 1.5")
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
                                   Path(args.u_daemon).resolve() if args.u_daemon else None,
                                   Path(args.r_daemon).resolve() if args.r_daemon else None,
                                   args.allow_loaded)
    status = 1
    try:
        measurement.check("network namespace contains loopback only", interfaces() == ["lo"], repr(interfaces()))
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        measurement.check("loopback is up", "<LOOPBACK,UP" in subprocess.check_output(
            ["ip", "-o", "link", "show", "lo"], text=True))
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        measurement.check("no scootercoind exists at measurement start", left == "0", left)
        initial_wine = subprocess.run(["pgrep", "-a", "wine"], capture_output=True, text=True, check=False)
        initial_wine_count = len(initial_wine.stdout.splitlines()) if initial_wine.returncode == 0 else 0
        measurement.check("no Wine process exists at measurement start", initial_wine_count == 0,
                          initial_wine.stdout.strip())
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
        elif args.phase == "size-matrix":
            measurement.run_size_matrix()
        elif args.phase == "relay":
            if not args.u_daemon:
                parser.error("relay needs --u-daemon")
            for receiver in ("P", "U"):
                measurement.run_relay(args.profile, args.relay_runs, receiver)
        elif args.phase == "release":
            measurement.run_release(args.profile, args.sync_runs)
        elif args.phase == "mempool":
            measurement.run_mempool(args.profile)
        elif args.phase == "mempool-full":
            measurement.run_mempool_full(args.profile, args.mempool_full_seconds)
        elif args.phase == "fees":
            measurement.run_fees(args.profile)
        elif args.phase == "sensitivity-sweep":
            for profile in PROFILES:
                measurement.run_cap_probe(profile)
        else:
            measurement.run_cap_probe(args.profile)
        measurement.check("network namespace still contains loopback only", interfaces() == ["lo"])
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        owned_left = [proc.pid for proc in measurement.owned_processes if proc.poll() is None]
        measurement.check("every daemon owned by this measurement stopped", owned_left == [], repr(owned_left))
        measurement.check("no scootercoind remains at measurement end", left == "0", left)
        final_wine = measurement.shutdown_wine()
        measurement.check("no Wine process remains at measurement end", final_wine == 0, str(final_wine))
        measurement.log(f"ISOLATION final_pgrep={left}; final_wine={final_wine}; "
                        f"owned_processes={len(measurement.owned_processes)}; owned_running=0")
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
