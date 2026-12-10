#!/usr/bin/env python3
# Measure isolated-regtest PQ transaction weight; example: unshare -Urn python3 pq_measure.py --p-daemon P/scootercoind --oqs-harness oqs-harness.so --workdir FRESH
"""Measure native/wrapped PQ spends without importing the consensus harness."""

import argparse
import base64
import ctypes
import hashlib
import http.client
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
FRAMEWORK = Path(os.environ.get("PQ_FUNCTIONAL_FRAMEWORK", HERE.parents[1] / "test" / "functional")).resolve()
sys.path.insert(0, str(FRAMEWORK))

from test_framework.key import ECKey  # noqa: E402
from test_framework.messages import (  # noqa: E402
    COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ToHex, hash256,
    ser_string, ser_uint256, uint256_from_str,
)
from test_framework.script import (  # noqa: E402
    CScript, LegacySignatureHash, OP_1, OP_CHECKSIG, OP_DUP, OP_EQUAL,
    OP_EQUALVERIFY, OP_HASH160, SIGHASH_ALL, SegwitV0SignatureHash,
)

COIN = 100_000_000
LAST_POW_BLOCK = 110
POS_BITS = 0x207FFFFF
SIGNAL = 1 << 3
DOMAIN = b"ScooterCoin/PQWitness/v1"
BASE_FLAGS = (1 << 0) | (1 << 4) | (1 << 11) | (1 << 17)
PROFILES = {
    "mldsa44": {"id": 1, "pubkey": 1312, "secret": 2560, "signature": 2420,
                "function": "OQS_SIG_ml_dsa_44", "flag": 1 << 18,
                "old_base": 4121, "old_extra": 3903},
    "mldsa65": {"id": 2, "pubkey": 1952, "secret": 4032, "signature": 3309,
                "function": "OQS_SIG_ml_dsa_65", "flag": 1 << 19,
                "old_base": 5650, "old_extra": 5432},
}


class Measurement:
    def __init__(self, workdir, daemon, harness, verify_bench):
        self.workdir = workdir
        self.daemon = daemon
        self.harness = harness
        self.verify_bench = verify_bench
        self.node = None
        self.password = secrets.token_hex(24)
        self.rpc_port = 29212
        self.p2p_port = 29202
        self.now = int(time.time()) // 16 * 16
        self.logfile = (workdir / "harness.log").open("x")
        self.checks = []
        self.stakes = []
        self.stake_heights = {}
        self.measurements = []
        self.bench_inputs = {}
        self.key = ECKey()
        self.key.set(secrets.token_bytes(32), True)
        self.pubkey = self.key.get_pubkey().get_bytes()
        self.p2pk = CScript([self.pubkey, OP_CHECKSIG])

    def log(self, message=""):
        print(message, flush=True)
        self.logfile.write(str(message) + "\n")
        self.logfile.flush()

    def check(self, label, condition, detail=""):
        ok = bool(condition)
        self.checks.append(ok)
        self.log(f"CHECK {'PASS' if ok else 'FAIL'}: {label}" + (f" ({detail})" if detail else ""))
        if not ok:
            raise RuntimeError(label)

    def rpc(self, method, *params, quiet=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=120)
        auth = base64.b64encode(f"measure:{self.password}".encode()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
        connection.request("POST", "/", body, {"Authorization": "Basic " + auth,
                                               "Content-Type": "application/json"})
        response = json.loads(connection.getresponse().read().decode())
        connection.close()
        if response.get("error"):
            if not quiet:
                self.log(f"RPC {method} error: {response['error']}")
            raise RuntimeError(f"RPC {method}: {response['error'].get('message')}")
        return response["result"]

    def start(self, profile):
        datadir = self.workdir / profile / "node"
        datadir.mkdir(mode=0o700, parents=True)
        config = datadir / "scootercoin.conf"
        config.write_text(f"regtest=1\n[regtest]\nrpcuser=measure\nrpcpassword={self.password}\n")
        config.chmod(0o600)
        args = [
            str(self.daemon), f"-datadir={datadir}", "-regtest", "-server=1",
            "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4",
            "-listen=1", f"-bind=127.0.0.1:{self.p2p_port}", f"-port={self.p2p_port}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}",
            "-par=1", "-persistmempool=0", "-printtoconsole=0", f"-mocktime={self.now}",
            "-debug=validation", "-debug=mempool", f"-pqprofile={profile}",
            "-vbparams=pqmldsa:1:9223372036854775807",
        ]
        self.node = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.rpc("getblockcount", quiet=True)
                break
            except (OSError, RuntimeError):
                if self.node.poll() is not None:
                    raise RuntimeError("measurement daemon exited during startup")
                time.sleep(0.2)
        else:
            raise RuntimeError("measurement daemon did not become ready")
        info = self.rpc("getblockchaininfo")
        reported_profiles = [entry["name"] for entry in info["softforks"]["pqmldsa"]["pq_profiles"]]
        self.check(f"{profile} selected in RPC", reported_profiles == [profile], repr(reported_profiles))
        self.check(f"{profile} starts with no peers", self.rpc("getpeerinfo") == [])

    def stop(self):
        if self.node is not None and self.node.poll() is None:
            try:
                self.rpc("stop", quiet=True)
            except (OSError, RuntimeError):
                pass
        if self.node is not None:
            code = self.node.wait(timeout=120)
            self.check("daemon stopped over RPC with exit 0", code == 0, str(code))
            self.node = None

    def set_time(self, value):
        self.now = value
        self.rpc("setmocktime", value, quiet=True)

    def sign_p2pk(self, tx, index):
        sighash, error = LegacySignatureHash(self.p2pk, tx, index, SIGHASH_ALL)
        assert error is None
        tx.vin[index].scriptSig = CScript([self.key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])])

    def transaction(self, coins, outputs):
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n), b"", 0xFFFFFFFF) for txid, n, _ in coins]
        tx.vout = [CTxOut(value, script) for value, script in outputs]
        tx.rehash()
        return tx

    @staticmethod
    def merkle(hashes):
        level = [ser_uint256(value) for value in hashes]
        while len(level) > 1:
            if len(level) % 2:
                level.append(level[-1])
            level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        return uint256_from_str(level[0]) if level else 0

    def kernel_ok(self, previous, ntime, stake):
        txid, n, value = stake
        coin_header = self.rpc("getblockheader", self.stake_heights[(txid, n)][1], quiet=True)
        message = (ser_uint256(int(previous["modifier"], 16)) + struct.pack("<I", coin_header["time"])
                   + ser_uint256(int(txid, 16)) + struct.pack("<II", n, ntime))
        proof = uint256_from_str(hash256(message))
        target = ((0x7FFFFF << (8 * (0x20 - 3))) * value) % (1 << 256)
        return proof <= target

    def make_pos_block(self, previous_hash, height, txs=(), signal=False):
        previous = self.rpc("getblockheader", previous_hash)
        previous_block = self.rpc("getblock", previous_hash)
        initial_time = (max(self.now, previous["time"], previous["mediantime"]) // 16 + 1) * 16
        for _ in range(8):
            stake = self.stakes.pop(0)
            ntime = initial_time
            for _ in range(96):
                if self.kernel_ok(previous_block, ntime, stake):
                    break
                ntime += 16
            else:
                continue
            break
        else:
            raise RuntimeError("no synthetic PoS kernel found in eight stake candidates")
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
                  + struct.pack("<III", ntime, POS_BITS, 0))
        stake_data = ser_uint256(int(stake[0], 16)) + struct.pack("<I", stake[1])
        signature = self.key.sign_ecdsa(hash256(header + stake_data))
        self.check("small synthetic block transaction count", len(block_txs) < 253)
        raw = (header + stake_data + ser_string(signature) + bytes([len(block_txs)])
               + b"".join(tx.serialize_with_witness() for tx in block_txs))
        return hash256(header)[::-1].hex(), raw

    @staticmethod
    def p2p_address(port):
        return (struct.pack("<Q", 9) + bytes(10) + b"\xff\xff" + bytes([127, 0, 0, 1])
                + struct.pack(">H", port))

    def frame(self, command, payload):
        magic = bytes.fromhex("f1ed86c2")
        return magic + command.encode().ljust(12, b"\x00") + struct.pack("<I", len(payload)) + hash256(payload)[:4] + payload

    def deliver(self, raw):
        peer = socket.create_connection(("127.0.0.1", self.p2p_port), timeout=30)
        peer.settimeout(30)
        buffer = b""

        def send(command, payload):
            peer.sendall(self.frame(command, payload))

        def receive():
            nonlocal buffer
            while len(buffer) < 24:
                buffer += peer.recv(65536)
            length = struct.unpack("<I", buffer[16:20])[0]
            while len(buffer) < 24 + length:
                buffer += peer.recv(65536)
            command = buffer[4:16].rstrip(b"\x00").decode()
            payload = buffer[24:24 + length]
            buffer = buffer[24 + length:]
            return command, payload

        try:
            version = (struct.pack("<iQq", 70015, 9, self.now) + self.p2p_address(self.p2p_port)
                       + self.p2p_address(0) + struct.pack("<Q", secrets.randbits(64))
                       + ser_string(b"/pq-measurement/") + struct.pack("<i", 0) + b"\x00")
            send("version", version)
            got_version = got_verack = False
            while not (got_version and got_verack):
                command, _ = receive()
                if command == "version":
                    got_version = True
                    send("verack", b"")
                elif command == "verack":
                    got_verack = True
            send("block", raw)
            nonce = struct.pack("<Q", secrets.randbits(64))
            send("ping", nonce)
            while True:
                command, payload = receive()
                if command == "ping":
                    send("pong", payload)
                elif command == "pong" and payload == nonce:
                    break
        finally:
            peer.close()

    def mine(self, previous_hash, height, txs=(), signal=False):
        block_hash, raw = self.make_pos_block(previous_hash, height, txs, signal)
        self.deliver(raw)
        self.check(f"block {height} active", self.rpc("getbestblockhash") == block_hash, block_hash)
        block_txids = {tx["txid"] for tx in self.rpc("getblock", block_hash, 2)["tx"]}
        for tx in txs:
            self.check(f"block {height} contains {tx.hash}", tx.hash in block_txids)
        return block_hash

    def pow_prefix(self):
        descriptor = self.rpc("getdescriptorinfo", f"pk({self.pubkey.hex()})")["descriptor"]
        hashes = self.rpc("generatetodescriptor", LAST_POW_BLOCK, descriptor)
        self.check("generated 110 PoW blocks", len(hashes) == LAST_POW_BLOCK)
        coins = []
        for height, block_hash in enumerate(hashes, 1):
            coinbase = self.rpc("getblock", block_hash, 2)["tx"][0]
            for output in coinbase["vout"]:
                if output["scriptPubKey"]["hex"] == self.p2pk.hex():
                    coin = (coinbase["txid"], output["n"], round(output["value"] * COIN))
                    self.stake_heights[coin[:2]] = (height, block_hash)
                    coins.append(coin)
        self.check("synthetic PoW coins available", len(coins) >= 30)
        self.stakes = coins[1:]
        self.now = max(self.now, self.rpc("getblockheader", hashes[-1])["time"])
        self.set_time(self.now)
        return hashes[-1], coins

    def activate(self, tip):
        for height in range(111, 120):
            tip = self.mine(tip, height, signal=height in (112, 113, 114))
        deployment = self.rpc("getblockchaininfo")["softforks"]["pqmldsa"]
        self.check("PQ deployment ACTIVE at height 119", deployment["bip9"]["status"] == "active", repr(deployment))
        return tip

    @staticmethod
    def compact_size(data, offset):
        first = data[offset]
        if first < 253:
            return first, offset + 1
        width = {253: 2, 254: 4, 255: 8}[first]
        return int.from_bytes(data[offset + 1:offset + 1 + width], "little"), offset + 1 + width

    @classmethod
    def skip_script(cls, data, offset):
        size, offset = cls.compact_size(data, offset)
        return offset + size

    def independent_weight(self, raw):
        """Parse raw bytes and reconstruct the no-witness serialization directly."""
        check_offset = 4
        input_count, offset = self.compact_size(raw, check_offset)
        marker_offset = None
        if input_count == 0:
            marker_offset = check_offset
            self.check("witness marker and flag", raw[offset] == 1)
            input_count, offset = self.compact_size(raw, offset + 1)
        vin_start = marker_offset + 2 if marker_offset is not None else check_offset
        for _ in range(input_count):
            offset = self.skip_script(raw, offset + 36)
            offset += 4
        output_count, offset = self.compact_size(raw, offset)
        for _ in range(output_count):
            offset = self.skip_script(raw, offset + 8)
        witness_start = offset
        if marker_offset is not None:
            for _ in range(input_count):
                items, offset = self.compact_size(raw, offset)
                for _ in range(items):
                    offset = self.skip_script(raw, offset)
        self.check("raw parser consumed exactly one transaction", offset + 4 == len(raw))
        stripped = raw[:4] + raw[vin_start:witness_start] + raw[offset:]
        return len(raw), len(stripped), 3 * len(stripped) + len(raw)

    def record(self, profile, name, tx, spent_script, amount, inputs, output_kind, old_formula=True):
        raw = tx.serialize_with_witness()
        rpc_data = self.rpc("decoderawtransaction", raw.hex(), True)
        size, base, weight = self.independent_weight(raw)
        expected = (size, weight, (weight + 3) // 4)
        actual = (rpc_data["size"], rpc_data["weight"], rpc_data["vsize"])
        self.check(f"{profile} {name} RPC/independent size-weight-vsize agree", actual == expected,
                   f"rpc={actual} independent={expected}")
        row = {"profile": profile, "name": name, "inputs": inputs, "output": output_kind,
               "size": size, "base_size": base, "weight": weight, "vsize": (weight + 3) // 4}
        if old_formula:
            parameters = PROFILES[profile]
            row["old_formula_weight"] = (parameters["old_base"] + (inputs - 1) * parameters["old_extra"]
                                          - (52 if output_kind == "p2wpkh" else 0))
            row["expected_new_weight"] = row["old_formula_weight"] + 2 * inputs
            self.check(f"{profile} {name} has +2 WU profile-item cost per input",
                       weight == row["expected_new_weight"],
                       f"measured={weight} expected={row['expected_new_weight']}")
        self.measurements.append(row)
        self.log("MEASURE " + json.dumps(row, sort_keys=True))
        return row

    def save_bench(self, profile, name, tx, spent_script, amount):
        flags = BASE_FLAGS | PROFILES[profile]["flag"] if profile in PROFILES else BASE_FLAGS
        self.bench_inputs[f"{profile}-{name}"] = {"tx": ToHex(tx), "script": bytes(spent_script).hex(),
                                                   "amount": amount, "flags": flags, "input": 0}

    def run_profile(self, profile, harness_path, tip, coins):
        parameters = PROFILES[profile]
        api = ctypes.CDLL(str(harness_path))
        pointer = ctypes.c_void_p
        keypair = getattr(api, parameters["function"] + "_keypair")
        sign = getattr(api, parameters["function"] + "_sign")
        keypair.argtypes = [pointer, pointer]
        sign.argtypes = [pointer, ctypes.POINTER(ctypes.c_size_t), pointer, ctypes.c_size_t, pointer]
        public = ctypes.create_string_buffer(parameters["pubkey"])
        secret = ctypes.create_string_buffer(parameters["secret"])
        self.check(f"{profile} keypair succeeds", keypair(public, secret) == 0)
        profile_byte = bytes([parameters["id"]])
        program = hashlib.sha256(profile_byte + public.raw).digest()
        pq_script = CScript([OP_1, program])
        wrapped_redeem = bytes(pq_script)
        wrapped_script = CScript(bytes.fromhex(subprocess.check_output(
            [str(self.verify_bench), "--p2sh", wrapped_redeem.hex()], text=True, timeout=20).strip()))
        wpkh_descriptor = self.rpc("getdescriptorinfo", f"wpkh({self.pubkey.hex()})")["descriptor"]
        address = self.rpc("deriveaddresses", wpkh_descriptor)[0]
        wpkh = CScript(bytes.fromhex(self.rpc("validateaddress", address)["scriptPubKey"]))
        p2pkh = CScript([OP_DUP, OP_HASH160, bytes(wpkh)[2:], OP_EQUALVERIFY, OP_CHECKSIG])

        def sign_pq(tx, index, amount, spent_script=pq_script):
            digest = hash256(DOMAIN + profile_byte + SegwitV0SignatureHash(spent_script, tx, index, SIGHASH_ALL, amount))
            signature = ctypes.create_string_buffer(parameters["signature"])
            signature_size = ctypes.c_size_t()
            self.check(f"{profile} signature succeeds", sign(signature, ctypes.byref(signature_size),
                                                             digest, len(digest), secret) == 0)
            self.check(f"{profile} signature length", signature_size.value == parameters["signature"])
            return [profile_byte, public.raw, signature.raw]

        def set_witness(tx, index, stack):
            if not tx.wit.vtxinwit:
                tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
            tx.wit.vtxinwit[index].scriptWitness.stack = stack
            tx.rehash()

        maximum = (400000 - (parameters["old_base"] + 2) - 1) // (parameters["old_extra"] + 2) + 1
        groups = [("native-p2pk-k1", 1, "p2pk"), ("native-p2pk-k2", 2, "p2pk"),
                  ("native-p2pk-k4", 4, "p2pk"), ("native-p2pk-k8", 8, "p2pk"),
                  ("native-p2wpkh-k1", 1, "p2wpkh"), ("wrapped-p2pk-k1", 1, "wrapped"),
                  (f"native-p2pk-max-k{maximum}", maximum, "p2pk"),
                  (f"native-p2pk-over-k{maximum + 1}", maximum + 1, "p2pk")]
        value = COIN // 4
        outputs = []
        ranges = {}
        cursor = 0
        for name, count, kind in groups:
            script = wrapped_script if kind == "wrapped" else pq_script
            ranges[name] = list(range(cursor, cursor + count))
            outputs.extend([(value, script)] * count)
            cursor += count
        classical_index = cursor
        outputs.append((value, wpkh))
        funding_coin = coins[0]
        outputs.append((funding_coin[2] - (cursor + 1) * value - 200000, self.p2pk))
        funding = self.transaction([funding_coin], outputs)
        self.sign_p2pk(funding, 0)
        funding.rehash()
        accepted = self.rpc("testmempoolaccept", [ToHex(funding)])[0]
        self.check(f"{profile} funding accepted", accepted["allowed"], repr(accepted))
        self.rpc("sendrawtransaction", ToHex(funding))
        tip = self.mine(tip, 120, [funding])
        self.check(f"{profile} funding confirmed", self.rpc("gettxout", funding.hash, 0) is not None)
        height = 120
        for name, count, kind in groups:
            selected = [(funding.hash, n, value) for n in ranges[name]]
            output_script = wpkh if kind == "p2wpkh" else self.p2pk
            spend = self.transaction(selected, [(count * value - 200000, output_script)])
            for index, coin in enumerate(selected):
                spent_script = pq_script
                if kind == "wrapped":
                    spend.vin[index].scriptSig = CScript([wrapped_redeem])
                    spent_script = pq_script
                set_witness(spend, index, sign_pq(spend, index, coin[2], spent_script))
            allowed = self.rpc("testmempoolaccept", [ToHex(spend)])[0]
            over_limit = name.startswith("native-p2pk-over")
            self.check(f"{profile} {name} mempool allowed={not over_limit}", allowed["allowed"] == (not over_limit),
                       repr(allowed))
            self.record(profile, name, spend, pq_script, selected[0][2], count,
                        "p2wpkh" if kind == "p2wpkh" else "p2pk", old_formula=kind != "wrapped")
            if over_limit:
                continue
            self.check(f"{profile} {name} sendrawtransaction", self.rpc("sendrawtransaction", ToHex(spend)) == spend.hash)
            height += 1
            tip = self.mine(tip, height, [spend])
            if name == "native-p2pk-k1":
                self.save_bench(profile, "native-k1", spend, pq_script, selected[0][2])

        classical_coin = (funding.hash, classical_index, value)
        classical = self.transaction([classical_coin], [(value - 200000, self.p2pk)])
        # DER length can vary by one byte. Grind the synthetic output value so
        # the classical reference does not make repeat-run JSON comparisons noisy.
        for _ in range(256):
            sighash = SegwitV0SignatureHash(p2pkh, classical, 0, SIGHASH_ALL, value)
            signature = self.key.sign_ecdsa(sighash)
            if len(signature) == 71:
                break
            classical.vout[0].nValue -= 1
        else:
            raise RuntimeError("could not stabilize synthetic ECDSA signature length")
        set_witness(classical, 0, [signature + bytes([SIGHASH_ALL]), self.pubkey])
        accepted = self.rpc("testmempoolaccept", [ToHex(classical)])[0]
        self.check(f"{profile} classical P2WPKH accepted", accepted["allowed"], repr(accepted))
        self.rpc("sendrawtransaction", ToHex(classical))
        height += 1
        tip = self.mine(tip, height, [classical])
        self.record(profile, "classical-p2wpkh-k1", classical, wpkh, value, 1, "p2pk", old_formula=False)
        self.save_bench(profile, "classical-p2wpkh-k1", classical, wpkh, value)
        self.check(f"{profile} ends with no peers", self.rpc("getpeerinfo") == [])
        return tip

    def formulas(self):
        for profile in PROFILES:
            rows = {row["inputs"]: row for row in self.measurements
                    if row["profile"] == profile and row["name"].startswith("native-p2pk-k")}
            base = rows[1]["weight"]
            extra = rows[2]["weight"] - rows[1]["weight"]
            for k, row in rows.items():
                self.check(f"{profile} fitted formula reproduces k={k}", row["weight"] == base + (k - 1) * extra)
            for row in self.measurements:
                if row["profile"] == profile and row["name"].startswith("native-p2pk-max"):
                    self.check(f"{profile} fitted formula reproduces maximum", row["weight"] == base + (row["inputs"] - 1) * extra)
            self.log(f"FORMULA {profile} native P2PK: W(k) = {base} + (k - 1) * {extra}")
            one = rows[1]
            variant = next(row for row in self.measurements if row["profile"] == profile and row["name"] == "native-p2wpkh-k1")
            wrapped = next(row for row in self.measurements if row["profile"] == profile and row["name"] == "wrapped-p2pk-k1")
            self.check(f"{profile} P2WPKH output delta", one["weight"] - variant["weight"] == 52)
            self.check(f"{profile} wrapped input delta", wrapped["weight"] - one["weight"] == 140)
            self.log(f"FORMULA {profile} native P2WPKH output: W(k) = {base - 52} + (k - 1) * {extra}")
            self.log(f"FORMULA {profile} wrapped P2PK output: W(k) = {base + 140} + (k - 1) * {extra}")

    def finish(self):
        self.formulas()
        (self.workdir / "measurements.json").write_text(json.dumps(self.measurements, indent=2, sort_keys=True) + "\n")
        (self.workdir / "bench-inputs.json").write_text(json.dumps(self.bench_inputs, indent=2, sort_keys=True) + "\n")
        self.log(f"SUMMARY {sum(self.checks)}/{len(self.checks)} checks passed; exit=0")


def interfaces():
    output = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    return [line.split(": ")[1].split("@", 1)[0] for line in output.splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--p-daemon", default=os.environ.get("PQ_P_DAEMON"), required=False)
    parser.add_argument("--oqs-harness", default=os.environ.get("PQ_OQS_HARNESS"), required=False)
    parser.add_argument("--verify-bench", default=os.environ.get("PQ_VERIFY_BENCH"), required=False)
    parser.add_argument("--workdir", required=True)
    args = parser.parse_args()
    if not args.p_daemon or not args.oqs_harness or not args.verify_bench:
        parser.error("--p-daemon, --oqs-harness and --verify-bench are required (or PQ_* environment variables)")
    workdir = Path(args.workdir).resolve()
    if workdir.exists():
        parser.error("workdir must be fresh")
    workdir.mkdir(mode=0o700, parents=True)
    measurement = Measurement(workdir, Path(args.p_daemon).resolve(), Path(args.oqs_harness).resolve(),
                              Path(args.verify_bench).resolve())
    status = 1
    try:
        measurement.check("network namespace contains loopback only", interfaces() == ["lo"], repr(interfaces()))
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        measurement.check("loopback is up", "<LOOPBACK,UP" in subprocess.check_output(["ip", "-o", "link", "show", "lo"], text=True))
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        measurement.check("no daemon before measurement", left == "0", left)
        for variable in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            os.environ.pop(variable, None)
        for profile in PROFILES:
            measurement.log(f"== PROFILE {profile}: expected new-format delta is +2 WU per input ==")
            measurement.start(profile)
            tip, coins = measurement.pow_prefix()
            tip = measurement.activate(tip)
            measurement.run_profile(profile, measurement.harness, tip, coins)
            measurement.stop()
        measurement.check("network namespace still contains loopback only", interfaces() == ["lo"])
        left = subprocess.run(["pgrep", "-xc", "scootercoind"], capture_output=True, text=True).stdout.strip() or "0"
        measurement.check("no daemon after measurement", left == "0", left)
        measurement.finish()
        status = 0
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
