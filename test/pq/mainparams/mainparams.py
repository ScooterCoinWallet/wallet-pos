#!/usr/bin/env python3
"""Mine and measure a private main-parameter chain with released v0.20.1 R.

All nodes require the caller's loopback-only user/network/PID namespace. R is
checksum-verified on every start and receipt. Only synthetic wallet material is
used; its seed stays in the private workdir and is never written to evidence.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
PQ_DIR = HERE.parent
sys.path.insert(0, str(PQ_DIR))
from releasenet.releasenet_common import (  # noqa: E402
    ChainRejected,
    IsolationError,
    RELEASE_CLI_SHA256,
    RELEASE_DAEMON_SHA256,
    RELEASE_SOURCE_COMMIT,
    RELEASE_ZIP_SHA256,
    command,
    isolation_snapshot,
    sha256,
    verify_release,
)

R_SRC_SHA256 = "3646224cec90d3358cc864dd5e2da6daa262542a805d0cf4986a9e4b0719d935"
GENESIS_HASH = "d9bf94a4fa2d53855b3eb082446cda22c6f69f85895491b95dff7140ad3e621f"
GENESIS_MERKLE = "4db42f7b571df82cc049231f8ac54100e0ba40b7dc9815e4870f52020975ba30"
GENESIS_TIME = 1477265354
GENESIS_BITS = 0x1E0FFFF0
GENESIS_NONCE = 595800
POW_LIMIT = int("000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
POW_LIMIT_BITS = 0x1F0FFFFF
DIFFICULTY_MODES = ("retarget", "powlimit")
POWLIMIT_DEVIATION = (
    "nBits fixed at powLimit 1f0fffff instead of GetNextWorkRequired; "
    "R does not enforce retarget equality "
    "(82ff8754 src/validation.cpp:3865-3866 and 4012-4013)"
)
COIN = 100_000_000
SUBSIDY = 150 * COIN
PREMINE = 4_000_150 * COIN
INTERVAL = 2016
SPACING = 150
LAST_POW = 385021
R_P2P = 39010
R_SRC_P2P = 39011
R_RPC = 39020
R_SRC_RPC = 39021
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_P = 2**256 - 2**32 - 977
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def jsonl(path, row):
    with Path(path).open("a") as stream:
        stream.write(json.dumps(row, sort_keys=True) + "\n")


def directory_size(path):
    total = 0
    for item in Path(path).rglob("*"):
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except FileNotFoundError:
            pass
    return total


def machine_load():
    fields = Path("/proc/loadavg").read_text().split()
    return {
        "logical_cpus": os.cpu_count(),
        "loadavg_1m": float(fields[0]),
        "loadavg_5m": float(fields[1]),
        "loadavg_15m": float(fields[2]),
        "running_tasks": fields[3],
    }


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def child_nice():
    os.nice(10)


def ser_varint(value):
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def script_number(value):
    if value == 0:
        return b"\x00"
    raw = bytearray()
    while value:
        raw.append(value & 0xFF)
        value >>= 8
    if raw[-1] & 0x80:
        raw.append(0)
    return bytes([len(raw)]) + bytes(raw)


def compact_target(bits):
    size = bits >> 24
    word = bits & 0x007FFFFF
    if (bits & 0x00800000 and word) or not word:
        raise ValueError("negative or zero compact target")
    value = word << (8 * (size - 3)) if size > 3 else word >> (8 * (3 - size))
    if value <= 0 or value >= 1 << 256:
        raise ValueError("compact target overflow")
    return value


def compact_bits(value):
    size = (value.bit_length() + 7) // 8
    compact = value << (8 * (3 - size)) if size <= 3 else value >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | (size << 24)


def cxx_div(value, divisor):
    """C++ integer division truncates toward zero, unlike Python's //."""
    return abs(value) // divisor * (-1 if value < 0 else 1)


def mul_exp(value, exponent, quotient):
    negative = exponent < 0
    absolute = abs(exponent)
    result = value
    n = 0
    while value > 0:
        n += 1
        value = (value * absolute) % (1 << 256)
        value = cxx_div(cxx_div(value, quotient), n)
        result = result - value if negative and n % 2 else result + value
        result %= 1 << 256
    return result


def calculate_next_bits(previous_bits, previous_time, first_time, previous_height):
    actual = previous_time - first_time
    actual = SPACING if actual < 0 else min(actual, SPACING * 20)
    exponent = cxx_div(2 * (actual - SPACING), 16)
    quotient = cxx_div((INTERVAL + 1) * SPACING, 16)
    value = mul_exp(compact_target(previous_bits), exponent, quotient)
    if value <= 0 or value > POW_LIMIT:
        value = POW_LIMIT
    return compact_bits(value)


def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % SECP_P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1) * pow(2 * y1, -1, SECP_P) % SECP_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, SECP_P) % SECP_P
    x3 = (slope * slope - x1 - x2) % SECP_P
    return x3, (slope * (x1 - x3) - y1) % SECP_P


def synthetic_pubkey(seed):
    secret = int.from_bytes(hashlib.sha256(b"mainparams-coinbase-key\0" + seed).digest(), "big")
    secret = secret % (SECP_N - 1) + 1
    point = None
    addend = SECP_G
    while secret:
        if secret & 1:
            point = point_add(point, addend)
        addend = point_add(addend, addend)
        secret >>= 1
    x, y = point
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def base58check(payload):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    raw = payload + hash256(payload)[:4]
    value = int.from_bytes(raw, "big")
    text = ""
    while value:
        value, digit = divmod(value, 58)
        text = alphabet[digit] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text


def wif_for_seed(seed):
    secret = int.from_bytes(hashlib.sha256(b"mainparams-coinbase-key\0" + seed).digest(), "big")
    secret = secret % (SECP_N - 1) + 1
    return base58check(b"\xb0" + secret.to_bytes(32, "big") + b"\x01")


class RPCError(RuntimeError):
    def __init__(self, error):
        super().__init__(error.get("message"))
        self.code = error.get("code")
        self.message = error.get("message")


RPC_MAX_ATTEMPTS = 5
RPC_RETRY_BACKOFF = (0.25, 0.5, 1.0, 2.0)
# A JSON-RPC error is a definitive response, not a transient transport failure.
# Keep this filter limited to errors where no HTTP response was available.
TRANSIENT_RPC_ERRORS = (
    http.client.RemoteDisconnected,
    ConnectionResetError,
    ConnectionRefusedError,
    socket.timeout,
    BrokenPipeError,
)


class Node:
    def __init__(self, rig, name, kind, p2p, rpc_port, checkpoints, minimum_work, mocktime, connect):
        self.rig = rig
        self.name = name
        self.kind = kind
        self.p2p = p2p
        self.rpc_port = rpc_port
        self.checkpoints = checkpoints
        self.minimum_work = minimum_work
        self.mocktime = mocktime
        self.connect = connect
        self.datadir = rig.workdir / "nodes" / name
        self.password = secrets.token_hex(24)
        self.process = None
        self.ready_error = None
        self.argv = []
        self.max_rss_kib = 0
        self.nice_level = None
        self.rpc_timeout = 3600
        self.rpc_retry_backoff = RPC_RETRY_BACKOFF
        self.rpc_retries = []
        self.rpc_retry_sequence = 0

    def write_config(self):
        self.datadir.mkdir(mode=0o700, parents=True, exist_ok=True)
        config = self.datadir / "scootercoin.conf"
        config.write_text(f"rpcuser=mainparams\nrpcpassword={self.password}\n")
        config.chmod(0o600)

    def arguments(self):
        args = [
            f"-datadir={self.datadir}", f"-conf={self.datadir / 'scootercoin.conf'}",
            "-server=1", "-listen=1", "-dnsseed=0", "-discover=0", "-upnp=0",
            "-listenonion=0", "-onlynet=ipv4", "-keypool=16",
            f"-bind=127.0.0.1:{self.p2p}", f"-port={self.p2p}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}",
            "-par=1", "-txindex=1", "-persistmempool=0", "-printtoconsole=0",
            f"-mocktime={self.mocktime}", "-staking=0", "-wallet=", "-fallbackfee=0.0001",
            "-assumevalid=0", "-debug=net", "-debug=validation", "-debug=bench",
            "-debug=mempoolrej", "-debug=coinstake",
            f"-connect={self.connect}",
        ]
        if not self.checkpoints:
            args.append("-checkpoints=0")
        if not self.minimum_work:
            args.append("-minimumchainwork=0")
        return args

    def option_reasons(self):
        reasons = {
            "-datadir": "fresh private datadir outside /mnt",
            "-conf": "private synthetic RPC credentials",
            "-server": "allow RPC block submission and measurement",
            "-listen": "allow only the explicit loopback peer",
            "-dnsseed": "disable public peer discovery",
            "-discover": "disable external address discovery",
            "-upnp": "disable router changes and external mapping",
            "-listenonion": "disable onion listening",
            "-onlynet": "IPv4 loopback only",
            "-keypool": "bounded synthetic wallet",
            "-bind": "fixed non-default loopback P2P port",
            "-port": "fixed non-default loopback P2P port",
            "-rpcbind": "RPC on loopback only",
            "-rpcallowip": "RPC from loopback only",
            "-rpcport": "fixed non-default loopback RPC port",
            "-par": "one validation worker on the shared machine",
            "-txindex": "support chain measurements",
            "-persistmempool": "do not retain synthetic mempool state",
            "-printtoconsole": "write node diagnostics to the private debug log",
            "-mocktime": "deterministic startup node time with a recent persisted tip; checkpoint-only PoW may later run ahead after IBD latches false",
            "-staking": "WP1 measures PoW only",
            "-wallet": "fresh default synthetic wallet",
            "-fallbackfee": "synthetic-wallet operation only",
            "-assumevalid": "validate every script; never use the historical assume-valid hash",
            "-debug": "retain validation, network and timing evidence",
            "-connect": "no peer, or only the other intended private node",
            "-checkpoints": "private chain has a different block at hardened checkpoint height 2",
            "-minimumchainwork": "private chain cannot reach historical work; required to leave IBD when tip is recent",
        }
        result = {arg.split("=", 1)[0]: reason for arg, reason in
                  ((arg, reasons[arg.split("=", 1)[0]]) for arg in self.argv if arg.startswith("-"))}
        if "-checkpoints=0" in self.argv:
            result["-checkpoints"] = "private chain has a different block at hardened checkpoint height 2"
        if "-minimumchainwork=0" in self.argv:
            result["-minimumchainwork"] = "private chain cannot reach historical work; required to leave IBD when tip is recent"
        return result

    def start(self):
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError(f"{self.name} is already running")
        self.rig.check_isolation(f"before-start-{self.name.lower()}")
        if self.kind == "R":
            verify_release(self.rig.release_root, self.rig.release_zip)
        elif sha256(self.rig.r_src) != R_SRC_SHA256:
            raise RuntimeError("R-src binary identity mismatch")
        self.write_config()
        args = self.arguments()
        if self.kind == "R":
            env = self.rig.wine_release.environment()
            argv = [str(self.rig.wine), self.rig.release_exe_windows] + \
                self.rig.wine_release.translated(args, env)
        else:
            env = os.environ.copy()
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                env.pop(key, None)
            argv = [str(self.rig.r_src)] + args
        self.argv = argv
        self.rig.log(f"START {self.name} kind={self.kind} mocktime={self.mocktime}")
        with (self.datadir / "console.log").open("ab") as output:
            self.process = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
                                            stdout=output, stderr=output, preexec_fn=child_nice)
        # Allow early socket setup to finish before the first RPC probe;
        # immediate probes were unreliable for both Wine and native nodes.
        time.sleep(5)
        try:
            self.rig.wait_for(f"{self.name} RPC", self.ready, laps=960, pause=0.25)
        except RuntimeError as error:
            sockets = command(["ss", "-ltnp"])
            raise RuntimeError(f"{error}; last RPC error={self.ready_error}; sockets={sockets.stdout}; "
                               f"debug={self.rig.debug_excerpt(self)}") from error
        self.sample_resources()
        self.rig.check_isolation(f"after-start-{self.name.lower()}")

    def ready(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"{self.name} exited before RPC readiness: {self.rig.debug_excerpt(self)}")
        try:
            self.call("getblockchaininfo", quiet=True)
            return True
        except (OSError, RPCError, http.client.HTTPException, json.JSONDecodeError) as error:
            self.ready_error = repr(error)
            return False

    def _rpc_request(self, method, params, quiet):
        """Make exactly one attempt on a fresh HTTP connection."""
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=self.rpc_timeout)
        auth = base64.b64encode(f"mainparams:{self.password}".encode()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
        try:
            connection.request("POST", "/", body, {"Authorization": "Basic " + auth,
                                                   "Content-Type": "application/json"})
            raw = connection.getresponse().read()
        finally:
            connection.close()
        # JSON decoding and JSON-RPC errors are deliberately outside the
        # transport retry path: an HTTP response is a definitive server reply.
        response = json.loads(raw.decode())
        if response.get("error"):
            if not quiet:
                self.rig.log(f"RPC {self.name} {method} error={response['error']}")
            raise RPCError(response["error"])
        return response["result"]

    def _can_retry_rpc(self, attempt):
        if attempt >= RPC_MAX_ATTEMPTS:
            return False
        return self.process is None or self.process.poll() is None

    def _record_rpc_retry(self, method, attempt, error):
        self.rpc_retry_sequence += 1
        event = {
            "unix_time": int(time.time()), "node": self.name, "method": method,
            "retry_sequence": self.rpc_retry_sequence,
            "failed_attempt": attempt, "next_attempt": attempt + 1,
            "maximum_attempts": RPC_MAX_ATTEMPTS, "error_type": type(error).__name__,
            "error": str(error), "backoff_seconds": self.rpc_retry_backoff[attempt - 1],
        }
        self.rpc_retries.append(event)
        self.rig.jsonl("rpc-retries.jsonl", event)
        # Per-node sequence and attempt numbers make every retry line unique,
        # including in the ordinary WP1 logger with no long-run prefix.
        self.rig.log("RPC-RETRY " + json.dumps(event, sort_keys=True))

    def drain_rpc_retries(self):
        events = self.rpc_retries
        self.rpc_retries = []
        return events

    def call(self, method, *params, quiet=False):
        for attempt in range(1, RPC_MAX_ATTEMPTS + 1):
            try:
                return self._rpc_request(method, params, quiet)
            except TRANSIENT_RPC_ERRORS as error:
                if not self._can_retry_rpc(attempt):
                    raise
                self._record_rpc_retry(method, attempt, error)
                time.sleep(self.rpc_retry_backoff[attempt - 1])
        raise AssertionError("unreachable RPC retry state")

    def submit_block(self, block_hex, block_hash, height):
        """Retry transport failures without accepting a block rejection.

        A disconnected submit may already have activated the block. Check the
        exact tip before every resubmission. A duplicate result is success only
        after that same independent tip check; all other results are returned
        unchanged for the miner's fail-closed rejection handling.
        """
        for attempt in range(1, RPC_MAX_ATTEMPTS + 1):
            try:
                rejected = self._rpc_request("submitblock", (block_hex,), False)
            except TRANSIENT_RPC_ERRORS as error:
                if not self._can_retry_rpc(attempt):
                    raise
                self._record_rpc_retry("submitblock", attempt, error)
                if self.call("getbestblockhash", quiet=True) == block_hash:
                    self.rig.log(f"RPC-RECOVERED {self.name} submitblock height={height} "
                                 f"hash={block_hash} already-active")
                    return None
                time.sleep(self.rpc_retry_backoff[attempt - 1])
                continue
            if rejected == "duplicate" and self.call("getbestblockhash", quiet=True) == block_hash:
                self.rig.log(f"RPC-DUPLICATE-ACTIVE {self.name} height={height} hash={block_hash}")
                return None
            return rejected
        raise AssertionError("unreachable submitblock retry state")

    def debug_offset(self):
        path = self.datadir / "debug.log"
        return path.stat().st_size if path.exists() else 0

    def validation_seconds_since(self, offset):
        path = self.datadir / "debug.log"
        if not path.exists():
            raise RuntimeError(f"{self.name} has no debug log for validation timing")
        with path.open("rb") as stream:
            stream.seek(offset)
            text = stream.read().decode(errors="replace")
        matches = re.findall(r"(?m)^[^\n]*- Connect block: ([0-9.]+)ms", text)
        if len(matches) != 1:
            raise RuntimeError(f"expected one R Connect block timing, found {len(matches)}")
        return float(matches[0]) / 1000.0

    def sample_resources(self):
        if self.process is None or self.process.poll() is not None:
            return 0
        result = command(["ps", "-eo", "pid=,ppid=,rss="])
        if result.returncode:
            raise RuntimeError("cannot inspect private process resources")
        nice = command(["ps", "-o", "ni=", "-p", str(self.process.pid)])
        if nice.returncode or not nice.stdout.strip():
            raise RuntimeError("cannot inspect node nice level")
        self.nice_level = int(nice.stdout.strip())
        if self.nice_level != 10:
            raise RuntimeError(f"node nice level is {self.nice_level}, not 10")
        rows = []
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) == 3:
                rows.append(tuple(map(int, fields)))
        descendants = {self.process.pid}
        changed = True
        while changed:
            changed = False
            for pid, ppid, _ in rows:
                if ppid in descendants and pid not in descendants:
                    descendants.add(pid)
                    changed = True
        rss = sum(rss for pid, _, rss in rows if pid in descendants)
        self.max_rss_kib = max(self.max_rss_kib, rss)
        return rss

    def state(self):
        if self.process is None or self.process.poll() is not None:
            return None
        info = self.call("getblockchaininfo", quiet=True)
        return {
            "height": info["blocks"], "bestblockhash": info["bestblockhash"],
            "chainwork": info["chainwork"], "initialblockdownload": info["initialblockdownload"],
            "verificationprogress": info["verificationprogress"],
            "pq_mldsa": info.get("softforks", {}).get("pqmldsa", "not-reported-by-release"),
        }

    def stop(self):
        if self.process is None:
            return
        responsive = True
        if self.process.poll() is None:
            try:
                self.call("stop", quiet=True)
            except (OSError, RPCError, http.client.HTTPException):
                responsive = False
        try:
            code = self.process.wait(timeout=120 if responsive else 10)
            self.rig.log(f"STOP {self.name} exit={code}")
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
            raise RuntimeError(f"{self.name} required termination after RPC stop")


class MainParamsRig:
    def __init__(self, args):
        self.args = args
        self.workdir = Path(args.workdir).resolve()
        resume_workdir = getattr(args, "resume_workdir", False)
        if self.workdir.exists() and any(self.workdir.iterdir()) and not resume_workdir:
            raise RuntimeError("workdir must be new or empty unless --resume-workdir is explicit")
        if resume_workdir and not (self.workdir / "nodes" / "R").is_dir():
            raise RuntimeError("--resume-workdir requires an existing private R datadir")
        self.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.evidence = self.workdir / "evidence"
        self.evidence.mkdir(mode=0o700, exist_ok=True)
        self._log = (self.evidence / "harness.log").open("a")
        self.release_root = Path(args.release_root).resolve()
        self.release_zip = Path(args.release_zip).resolve()
        self.wine_root = Path(args.wine_root).resolve()
        self.wine_prefix = self.workdir / "wine-prefix"
        self.wine = self.wine_root / "usr/lib/wine/wine64"
        self.r_src = Path(args.r_src).resolve() if args.r_src else None
        self.release_exe_windows = None
        self.wine_version = None
        self.nodes = {}
        self.step = 0
        self.started = False
        self.miner_binary = self.workdir / "bin" / "scrypt_miner"
        self.redactions = {
            str(Path.home()): "<HOME>", str(self.workdir): "<WORK>",
            str(self.release_root): "<RELEASE>", str(self.wine_root): "<WINE>",
        }
        for original, replacement in list(self.redactions.items()):
            self.redactions["Z:" + original.replace("/", "\\")] = replacement
            self.redactions["Z:" + original] = replacement

    def close(self):
        self._log.close()

    def redact(self, value):
        text = str(value)
        for original, replacement in sorted(self.redactions.items(), key=lambda item: -len(item[0])):
            text = text.replace(original, replacement)
        return text

    def log(self, message=""):
        text = self.redact(message)
        print(text, flush=True)
        self._log.write(text + "\n")
        self._log.flush()

    def sanitize(self, value):
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, list):
            return [self.sanitize(item) for item in value]
        if isinstance(value, tuple):
            return [self.sanitize(item) for item in value]
        if isinstance(value, dict):
            return {key: self.sanitize(item) for key, item in value.items()}
        return value

    def jsonl(self, name, row):
        jsonl(self.evidence / name, self.sanitize(row))

    def wait_for(self, description, predicate, laps=240, pause=0.25):
        for _ in range(laps):
            if predicate():
                return
        raise RuntimeError(f"timeout waiting for {description}")

    def check_isolation(self, moment):
        row = isolation_snapshot()
        self.jsonl("isolation.jsonl", {"moment": moment, **row})
        self.log(f"ISOLATION {moment}: loopback-only, no routes, external connect refused")

    def setup_assets(self, need_wine=True):
        verify_release(self.release_root, self.release_zip)
        os.environ["PQ_OLD_WINE_ROOT"] = str(self.wine_root)
        os.environ["PQ_OLD_RELEASE_ROOT"] = str(self.release_root)
        os.environ["PQ_OLD_WINEPREFIX"] = str(self.wine_prefix)
        import importlib
        self.wine_release = importlib.import_module("oldbinary.wine_release")
        if need_wine and not self.wine_prefix.exists():
            template = Path(self.args.wine_prefix_template).resolve()
            shutil.copytree(template, self.wine_prefix, symlinks=True)
        env = self.wine_release.environment()
        self.release_exe_windows = self.wine_release.winepath(self.release_root / "scootercoind.exe", env)
        version = command([str(self.wine), "--version"])
        if version.returncode:
            raise RuntimeError("user-space Wine is not runnable")
        self.wine_version = version.stdout.strip()
        if self.r_src and sha256(self.r_src) != R_SRC_SHA256:
            raise RuntimeError("R-src binary identity mismatch")
        self.log("ASSETS released R ZIP/daemon/CLI and R-src identities verified")

    def build_miner(self, source=None, output=None):
        source = Path(source or HERE / "scrypt_miner.c").resolve()
        output = Path(output or self.miner_binary).resolve()
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        argv = ["gcc", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
                str(source), "-o", str(output), "-lcrypto"]
        completed = command(argv, timeout=120)
        if completed.returncode:
            raise RuntimeError("miner build failed: " + completed.stderr)
        output.chmod(0o700)
        self.jsonl("builds.jsonl", {"source_sha256": sha256(source), "binary_sha256": sha256(output),
                                    "argv": argv, "exit": 0})
        self.miner_binary = output
        return output

    def add_r(self, checkpoints, minimum_work, mocktime, connect="0"):
        node = Node(self, "R", "R", R_P2P, R_RPC, checkpoints, minimum_work, mocktime, connect)
        self.nodes["R"] = node
        return node

    def add_r_src(self, mocktime, connect=f"127.0.0.1:{R_P2P}"):
        node = Node(self, "R-src", "R-src", R_SRC_P2P, R_SRC_RPC,
                    False, False, mocktime, connect)
        self.nodes["R-src"] = node
        return node

    def identity(self, node):
        if node.kind == "R":
            current = verify_release(self.release_root, self.release_zip)
            return {
                "role": "R", "asset": "scootercoin-0.20.1-win64.zip",
                "zip_sha256": current["zip"], "binary_sha256": current["daemon"],
                "cli_sha256": current["cli"], "source_commit": RELEASE_SOURCE_COMMIT,
                "wine_version": self.wine_version, "wp2_mainparams_option": "not-applicable",
            }
        current = sha256(self.r_src)
        if current != R_SRC_SHA256:
            raise RuntimeError("R-src changed during the run")
        return {"role": "R-src", "binary_sha256": current, "source_commit": RELEASE_SOURCE_COMMIT,
                "wp2_mainparams_option": "not-applicable"}

    def receipt(self, moment, extra=None):
        self.step += 1
        row = {
            "step": self.step, "moment": moment, "chain": "main-private",
            "difficulty_mode": self.args.difficulty_mode,
            "deviation": POWLIMIT_DEVIATION if self.args.difficulty_mode == "powlimit" else "none",
            "rpc_retries": {name: node.drain_rpc_retries() for name, node in self.nodes.items()},
            "nodes": {},
        }
        private = dict(row)
        private["nodes"] = {}
        for name, node in self.nodes.items():
            item = self.identity(node)
            item["argv"] = [self.redact(arg) for arg in node.argv]
            item["option_reasons"] = node.option_reasons()
            item["state"] = node.state()
            item["rss_kib"] = node.sample_resources()
            item["nice_level"] = node.nice_level
            item["max_rss_kib"] = node.max_rss_kib
            item["datadir_bytes"] = directory_size(node.datadir)
            row["nodes"][name] = item
            exact = dict(item)
            exact["argv"] = list(node.argv)
            private["nodes"][name] = exact
        if extra:
            row.update(extra)
            private.update(extra)
        self.jsonl("receipts.jsonl", row)
        with (self.workdir / "private-receipts.jsonl").open("a") as stream:
            stream.write(json.dumps(private, sort_keys=True) + "\n")
        summary = {name: None if item["state"] is None else {
            "height": item["state"]["height"], "tip": item["state"]["bestblockhash"],
            "ibd": item["state"]["initialblockdownload"],
        } for name, item in row["nodes"].items()}
        self.log(f"RECEIPT {moment} {json.dumps(summary, sort_keys=True)}")
        return row

    def debug_excerpt(self, node, maximum=8000):
        path = node.datadir / "debug.log"
        if not path.exists():
            return "debug.log not present"
        return self.redact(path.read_bytes()[-maximum:].decode(errors="replace"))

    def check_peers(self, moment):
        rows = {}
        for name, node in self.nodes.items():
            peers = node.call("getpeerinfo")
            if node.connect == "0":
                if peers:
                    raise IsolationError(f"peerless {name} has peers: {[peer['addr'] for peer in peers]}")
            else:
                others = [other for other in self.nodes.values() if other != node]
                expected_outbound = {f"127.0.0.1:{other.p2p}" for other in others}
                outbound = {peer["addr"] for peer in peers if not peer["inbound"]}
                if outbound != expected_outbound:
                    raise IsolationError(f"{name} outbound peers {sorted(outbound)} != {sorted(expected_outbound)}")
                for peer in peers:
                    if not peer["addr"].startswith("127.0.0.1:"):
                        raise IsolationError(f"{name} has a non-loopback peer: {peer['addr']}")
                    if peer["inbound"] and peer.get("addrbind") != f"127.0.0.1:{node.p2p}":
                        raise IsolationError(f"{name} has an unrelated inbound peer: {peer}")
                if len(peers) > 2 * len(others):
                    raise IsolationError(f"{name} has too many private connections: {len(peers)}")
            rows[name] = [{"addr": peer["addr"], "addrbind": peer.get("addrbind"),
                           "inbound": peer["inbound"], "subver": peer.get("subver", "")} for peer in peers]
        self.jsonl("peers.jsonl", {"moment": moment, "peers": rows})
        self.log(f"PEERS {moment} {json.dumps(rows, sort_keys=True)}")

    def stop_all(self):
        for node in self.nodes.values():
            node.stop()
        if self.wine_prefix.exists():
            env = self.wine_release.environment()
            server = self.wine_root / "usr/lib/wine/wineserver64"
            subprocess.run([str(server), "-k"], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
        daemons = command(["pgrep", "-a", "-x", "scootercoind"])
        windows_daemons = command(["pgrep", "-a", "-f", "scootercoind.exe"])
        wines = command(["pgrep", "-a", "wine"])
        tracked = [name for name, node in self.nodes.items()
                   if node.process is not None and node.process.poll() is None]
        daemon_lines = (daemons.stdout.splitlines() if daemons.returncode == 0 else []) + \
                       (windows_daemons.stdout.splitlines() if windows_daemons.returncode == 0 else [])
        needles = []
        for node in self.nodes.values():
            needles.append(str(node.datadir))
            needles.append("Z:" + str(node.datadir).replace("/", "\\"))
        own_leftovers = [line for line in daemon_lines if any(needle in line for needle in needles)]
        self.jsonl("cleanup.json", {"scootercoind": daemons.stdout.splitlines(),
                                    "windows_daemons": windows_daemons.stdout.splitlines(),
                                    "wine_helpers": wines.stdout.splitlines(),
                                    "tracked_running": tracked,
                                    "own_leftovers": own_leftovers})
        self.started = False
        self.check_isolation("post-cleanup")
        if own_leftovers or tracked:
            raise RuntimeError(f"leftover node processes: {own_leftovers}; tracked={tracked}")

    def load_snapshot(self, source):
        source = Path(source).resolve()
        metadata = json.loads((source / "snapshot.json").read_text())
        if metadata.get("format") != 1 or metadata.get("chain") != "main-private":
            raise RuntimeError("unsupported main-parameter snapshot")
        snapshot_mode = metadata.get("difficulty_mode", "retarget")
        if snapshot_mode != self.args.difficulty_mode:
            raise RuntimeError("snapshot difficulty mode differs from the requested mode")
        target = self.workdir / "nodes" / "R"
        if target.exists():
            raise RuntimeError("refusing to overlay an existing R datadir")
        shutil.copytree(source / "R", target, symlinks=True)
        seed_target = self.workdir / "private-seed"
        shutil.copyfile(source / "private-seed", seed_target)
        seed_target.chmod(0o600)
        self.jsonl("loaded-snapshot.json", metadata)
        return metadata

    def save_snapshot(self, destination, node, miner):
        if self.started:
            raise RuntimeError("snapshot requires clean RPC shutdown")
        destination = Path(destination).resolve()
        if destination.exists():
            raise RuntimeError("snapshot destination must not exist")
        destination.mkdir(mode=0o700, parents=True)
        shutil.copytree(node.datadir, destination / "R", symlinks=True)
        shutil.copyfile(self.workdir / "private-seed", destination / "private-seed")
        (destination / "private-seed").chmod(0o600)
        # The process is stopped, so use the final pre-shutdown receipt state.
        final_rows = [json.loads(line) for line in (self.evidence / "receipts.jsonl").read_text().splitlines()]
        state = next(row["nodes"]["R"]["state"] for row in reversed(final_rows)
                     if row["nodes"]["R"]["state"] is not None)
        metadata = {
            "format": 1, "chain": "main-private", "mocktime": node.mocktime,
            "difficulty_mode": self.args.difficulty_mode,
            "deviation": POWLIMIT_DEVIATION if self.args.difficulty_mode == "powlimit" else "none",
            "state": state, "seed_sha256": sha256(self.workdir / "private-seed"),
            "time_rule": "nTime = 1477265354 + height * 150",
            "options": ["-assumevalid=0", "-checkpoints=0", "-minimumchainwork=0"],
            "release_zip_sha256": RELEASE_ZIP_SHA256,
            "release_daemon_sha256": RELEASE_DAEMON_SHA256,
            "release_cli_sha256": RELEASE_CLI_SHA256,
            "source_commit": RELEASE_SOURCE_COMMIT,
            "miner_source_sha256": sha256(HERE / "scrypt_miner.c"),
            "miner_binary_sha256": sha256(miner),
        }
        (destination / "snapshot.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        self.log(f"SNAPSHOT height={state['height']} tip={state['bestblockhash']}")
        return metadata


class ExternalMiner:
    def __init__(self, rig, node, workers, seed=None, proof_cache=None):
        self.rig = rig
        self.node = node
        self.workers = workers
        seed_path = rig.workdir / "private-seed"
        if seed_path.exists():
            if seed is not None and seed_path.read_bytes() != seed:
                raise RuntimeError("resume seed does not match the snapshot seed")
            self.seed = seed_path.read_bytes()
        else:
            self.seed = seed if seed is not None else secrets.token_bytes(32)
            if len(self.seed) != 32:
                raise RuntimeError("seed must be exactly 32 bytes")
            seed_path.write_bytes(self.seed)
            seed_path.chmod(0o600)
        self.pubkey = synthetic_pubkey(self.seed)
        self.script_pubkey = bytes([len(self.pubkey)]) + self.pubkey + b"\xac"
        self.difficulty_mode = rig.args.difficulty_mode
        self.allow_future_pow = False
        self.rows = []
        if getattr(rig.args, "resume_workdir", False):
            blocks_path = rig.evidence / "blocks.jsonl"
            if blocks_path.exists():
                self.rows = [json.loads(line) for line in blocks_path.read_text().splitlines()]
        self.proof_cache = {}
        if proof_cache:
            for line in Path(proof_cache).read_text().splitlines():
                cached = json.loads(line)
                self.proof_cache[cached["height"]] = cached

    def ensure_wallet_key(self):
        label = "mainparams synthetic"
        try:
            # The WIF is sent only over loopback RPC and is never logged or persisted in evidence.
            self.node.call("importprivkey", wif_for_seed(self.seed), label, False)
        except RPCError as error:
            if "already have" not in error.message.lower():
                raise
        # On a genuine resume the key is normally already present. If an earlier
        # clean-stop attempt ended before its first block row was committed, an
        # idempotent import is also safe: the seed and datadir are private and
        # the same deterministic key controls every coinbase in this chain.

    def next_bits(self, previous, block_time):
        height = previous["height"] + 1
        bits = int(previous["bits"], 16)
        if self.difficulty_mode == "powlimit":
            return POW_LIMIT_BITS
        if self.difficulty_mode != "retarget":
            raise RuntimeError(f"unknown difficulty mode: {self.difficulty_mode}")
        if height % INTERVAL:
            return bits
        blocks_back = INTERVAL - 1 if height == INTERVAL else INTERVAL
        first_height = previous["height"] - blocks_back
        first_hash = self.node.call("getblockhash", first_height)
        first = self.node.call("getblockheader", first_hash)
        return calculate_next_bits(bits, previous["time"], first["time"], previous["height"])

    def assemble(self):
        previous_hash = self.node.call("getbestblockhash")
        previous = self.node.call("getblockheader", previous_hash)
        height = previous["height"] + 1
        block_time = GENESIS_TIME + height * SPACING
        if block_time <= previous.get("mediantime", 0):
            raise RuntimeError("deterministic block time violates the median-time window")
        if not self.allow_future_pow and block_time > self.node.mocktime + 15:
            raise RuntimeError("deterministic block time exceeds this mode's startup-mocktime window")
        bits = self.next_bits(previous, block_time)
        extra = hashlib.sha256(b"mainparams-coinbase-extra\0" + self.seed).digest()[:8]
        script_sig = script_number(height) + b"\x00" + bytes([len(extra)]) + extra
        value = PREMINE if height == 2 else SUBSIDY >> (height // 840000)
        tx = (struct.pack("<i", 2) + b"\x01" + b"\0" * 32 + b"\xff" * 4 +
              ser_varint(len(script_sig)) + script_sig + b"\xff" * 4 + b"\x01" +
              struct.pack("<q", value) + ser_varint(len(self.script_pubkey)) + self.script_pubkey +
              struct.pack("<I", 0))
        merkle = hash256(tx)
        self.pending_coinbase_txid = merkle[::-1].hex()
        header = (struct.pack("<i", 0x20000000) + bytes.fromhex(previous_hash)[::-1] + merkle +
                  struct.pack("<III", block_time, bits, 0))
        # submitblock decodes CBlockPoW: an 80-byte header followed directly by
        # the transaction vector (not the PoS prevout/signature fields).
        block_prefix = header + b"\x01"
        return height, block_time, bits, header, block_prefix + tx

    def solve(self, header, bits, cached=None):
        started = time.perf_counter()
        if cached is None:
            completed = command(["/usr/bin/nice", "-n", "10", str(self.rig.miner_binary),
                                 "--header", header.hex(), "--bits", f"{bits:08x}",
                                 "--workers", str(self.workers), "--chunk", "256"], timeout=900)
            wall = time.perf_counter() - started
            if completed.returncode:
                raise RuntimeError(f"miner failed: {completed.stderr}")
            result = json.loads(completed.stdout)
        else:
            result = {"nonce": cached["nonce"], "pow_hash": cached["pow_hash"],
                      "elapsed_seconds": 0.0, "workers": self.workers,
                      "hashes": [0] * self.workers, "total_hashes": 0}
            wall = time.perf_counter() - started
        nonce = result["nonce"]
        proved = header[:76] + struct.pack("<I", nonce)
        digest = hashlib.scrypt(proved, salt=proved, n=1024, r=1, p=1, dklen=32,
                                maxmem=16 * 1024 * 1024)
        if int.from_bytes(digest, "little") > compact_target(bits):
            raise RuntimeError("independent Python PoW verification rejected miner output")
        if digest[::-1].hex() != result["pow_hash"]:
            raise RuntimeError("miner reported a different PoW digest")
        result["wall_seconds"] = wall
        result["header"] = proved
        result["reused_proof"] = cached is not None
        return result

    def mine_one(self):
        height, block_time, bits, header, block = self.assemble()
        cached = self.proof_cache.get(height)
        proof = self.solve(header, bits, cached)
        block = proof["header"] + block[80:]
        block_hash = hash256(proof["header"])[::-1].hex()
        if cached is not None and (cached["hash"] != block_hash or cached["bits"] != f"{bits:08x}"
                                   or cached["time"] != block_time):
            raise RuntimeError("cached proof does not reproduce the cached block")
        debug_offset = self.node.debug_offset()
        submit_started = time.perf_counter()
        rejected = self.node.submit_block(block.hex(), block_hash, height)
        submit_seconds = time.perf_counter() - submit_started
        if rejected is not None:
            detail = {"producer": "external-miner", "observer": self.node.name, "height": height,
                      "hash": block_hash, "reason": rejected,
                      "observer_tips": self.node.call("getchaintips", quiet=True),
                      "observer_debug": self.rig.debug_excerpt(self.node)}
            self.rig.jsonl("rejections.jsonl", detail)
            raise ChainRejected(json.dumps(detail, sort_keys=True))
        if self.node.call("getbestblockhash") != block_hash or self.node.call("getblockcount") != height:
            raise ChainRejected(f"R did not activate submitted block {height} {block_hash}")
        accepted = self.node.call("getblockheader", block_hash)
        if accepted["time"] != block_time or accepted["bits"] != f"{bits:08x}":
            raise RuntimeError("accepted header differs from deterministic schedule")
        if height == 1:
            self.node.call("gettransaction", self.pending_coinbase_txid)
        validation_seconds = self.node.validation_seconds_since(debug_offset)
        proof_hash_rate = proof["total_hashes"] / proof["elapsed_seconds"] if proof["elapsed_seconds"] > 0 else 0.0
        row = {
            "height": height, "hash": block_hash, "time": block_time, "bits": f"{bits:08x}",
            "nonce": proof["nonce"], "pow_hash": proof["pow_hash"], "workers": self.workers,
            "hashes": proof["total_hashes"], "hashes_per_worker": proof["hashes"],
            "miner_elapsed_seconds": proof["elapsed_seconds"], "miner_wall_seconds": proof["wall_seconds"],
            "miner_hashes_per_second": proof_hash_rate,
            "miner_hashes_per_second_per_core": proof_hash_rate / self.workers,
            "submitblock_seconds": submit_seconds,
            "r_validation_seconds": validation_seconds,
            "validation_timing_source": "R debug=bench '- Connect block' interval; included in submitblock_seconds",
            "total_seconds": proof["wall_seconds"] + submit_seconds,
            "difficulty_mode": self.difficulty_mode,
            "deviation": POWLIMIT_DEVIATION if self.difficulty_mode == "powlimit" else "none",
            "proof_reused": proof["reused_proof"],
            "role": "R", "binary_sha256": RELEASE_DAEMON_SHA256,
            "release_zip_sha256": RELEASE_ZIP_SHA256, "source_commit": RELEASE_SOURCE_COMMIT,
        }
        if height % 100 == 0 or height == INTERVAL or height == LAST_POW:
            row["chainwork"] = self.node.call("getblockchaininfo")["chainwork"]
            row["difficulty"] = self.node.call("getdifficulty")
            row["r_rss_kib"] = self.node.sample_resources()
            row["r_max_rss_kib"] = self.node.max_rss_kib
            row["datadir_bytes"] = directory_size(self.node.datadir)
        self.rig.jsonl("blocks.jsonl", row)
        self.rows.append(row)
        return row

    def mine_to(self, target, expected_rejections=None):
        expected_rejections = expected_rejections or {}
        start = self.node.call("getblockcount")
        if start > target:
            raise RuntimeError(f"start height {start} exceeds target {target}")
        if start == target:
            if not self.rig.args.snapshot_out:
                raise RuntimeError("an already-complete target requires --snapshot-out")
            self.rig.receipt("snapshot-only-start", {"start_height": start, "target_height": target,
                                                     "machine_load": machine_load()})
            return None
        self.rig.receipt("mining-start", {"start_height": start, "target_height": target,
                                          "workers": self.workers, "time_control": "startup -mocktime",
                                          "machine_load": machine_load()})
        midpoint = (start + target) // 2
        last_rejection = None
        for height in range(start + 1, target + 1):
            try:
                row = self.mine_one()
            except ChainRejected as error:
                if height not in expected_rejections:
                    raise
                detail = json.loads((self.rig.evidence / "rejections.jsonl").read_text().splitlines()[-1])
                expected = expected_rejections[height]
                if expected not in detail["reason"]:
                    raise RuntimeError(f"unexpected rejection at {height}: {detail['reason']}") from error
                last_rejection = detail
                self.rig.receipt(f"expected-rejection-{height}", {"rejection": detail})
                break
            if height % 100 == 0 or height == 2 or height == INTERVAL or height == target:
                self.rig.log(f"BLOCK height={height} hashes={row['hashes']} "
                             f"mine={row['miner_elapsed_seconds']:.4f}s submit={row['submitblock_seconds']:.4f}s")
            if height % 250 == 0 or height == 2 or height == INTERVAL or height == target or height == midpoint:
                extra = {"retarget_schedule_boundary": height % INTERVAL == 0}
                if height == midpoint:
                    extra["machine_load"] = machine_load()
                self.rig.receipt(f"height-{height}", extra)
        return last_rejection

    def summary(self):
        if not self.rows:
            return {"blocks": 0}
        mining = sum(row["miner_wall_seconds"] for row in self.rows)
        submitting = sum(row["submitblock_seconds"] for row in self.rows)
        validating = sum(row.get("r_validation_seconds", 0.0) for row in self.rows)
        hashes = sum(row["hashes"] for row in self.rows)
        hash_rate = hashes / mining if mining > 0 else 0.0
        return {
            "blocks": len(self.rows), "from_height": self.rows[0]["height"],
            "to_height": self.rows[-1]["height"], "hashes": hashes, "workers": self.workers,
            "difficulty_mode": self.difficulty_mode,
            "deviation": POWLIMIT_DEVIATION if self.difficulty_mode == "powlimit" else "none",
            "mining_wall_seconds": mining, "submitblock_seconds": submitting,
            "r_validation_seconds": validating,
            "combined_seconds": mining + submitting,
            "seconds_per_block_mining": mining / len(self.rows),
            "seconds_per_block_submitblock": submitting / len(self.rows),
            "seconds_per_block_r_validation": validating / len(self.rows),
            "seconds_per_block_combined": (mining + submitting) / len(self.rows),
            "validation_timing_note": "Connect block is a subset of submitblock RPC time and is not added again",
            "hashes_per_second_total": hash_rate,
            "hashes_per_second_per_core": hash_rate / self.workers,
            "proof_reused_blocks": sum(row["proof_reused"] for row in self.rows),
            "submitblock_seconds_median": statistics.median(row["submitblock_seconds"] for row in self.rows),
            "submitblock_seconds_max": max(row["submitblock_seconds"] for row in self.rows),
            "final": self.rows[-1],
            "r_max_rss_kib": max([self.node.max_rss_kib] +
                                 [row.get("r_max_rss_kib", 0) for row in self.rows]),
            "datadir_bytes": directory_size(self.node.datadir),
        }


def genesis_header():
    return (struct.pack("<i", 1) + b"\0" * 32 + bytes.fromhex(GENESIS_MERKLE)[::-1] +
            struct.pack("<III", GENESIS_TIME, GENESIS_BITS, GENESIS_NONCE))


def self_test(args):
    if args.self_test == "scrypt":
        rig = MainParamsRig(args)
        try:
            rig.check_isolation("scrypt-self-test")
            rig.build_miner()
            miner = ExternalMiner(rig, None, args.workers, bytes(range(32)))
            header = genesis_header()[:76] + b"\0" * 4
            proof = miner.solve(header, GENESIS_BITS)
            print("GREEN scrypt search and independent verification: " + json.dumps({
                "nonce": proof["nonce"], "pow_hash": proof["pow_hash"],
                "hashes": proof["total_hashes"], "workers": args.workers}, sort_keys=True))
            return 0
        finally:
            rig.close()
    if args.self_test == "release":
        hashes = verify_release(args.release_root, args.release_zip)
        print("GREEN release control: " + json.dumps(hashes, sort_keys=True))
        return 0
    if args.self_test == "release-hash":
        try:
            verify_release(args.release_root, args.release_zip)
        except Exception as error:
            print(f"EXPECTED_RED release identity check: {error}")
            return 0
        print("MUTATION_ESCAPED substituted release assets were accepted")
        return 1
    if args.self_test == "isolation":
        print("GREEN isolation control: " + json.dumps(isolation_snapshot(), sort_keys=True))
        for argv in (["ip", "link", "add", "mpmut0", "type", "dummy"],
                     ["ip", "link", "set", "mpmut0", "up"],
                     ["ip", "addr", "add", "192.0.2.1/32", "dev", "mpmut0"],
                     ["ip", "route", "add", "default", "dev", "mpmut0"]):
            completed = command(argv)
            if completed.returncode:
                print(f"ISOLATION_MUTATION_SETUP_FAILED {completed.stderr.strip()}")
                return 2
        try:
            isolation_snapshot(connect_attempt=False)
        except IsolationError as error:
            print(f"EXPECTED_RED isolation check: {error}")
            return 0
        print("MUTATION_ESCAPED namespace route was accepted")
        return 1
    if args.self_test == "unit":
        header = genesis_header()
        if hash256(header)[::-1].hex() != GENESIS_HASH:
            raise RuntimeError("main genesis header serialization mismatch")
        digest = hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32,
                                maxmem=16 * 1024 * 1024)
        expected_pow = "00000f10571660b8dd69ced351ff2b5c4533ee93e27e1ef9790b7795e87ca19e"
        if digest[::-1].hex() != expected_pow or int.from_bytes(digest, "little") > compact_target(GENESIS_BITS):
            raise RuntimeError("main genesis Scrypt mismatch")
        first_retarget = calculate_next_bits(GENESIS_BITS, GENESIS_TIME + 2015 * SPACING,
                                             GENESIS_TIME, 2015)
        if first_retarget != 0x1E104DC8:
            raise RuntimeError(f"first retarget mismatch: {first_retarget:08x}")
        second_retarget = calculate_next_bits(first_retarget, GENESIS_TIME + 4031 * SPACING,
                                              GENESIS_TIME + 2015 * SPACING, 4031)
        if second_retarget != 0x1E109D1A:
            raise RuntimeError(f"second retarget mismatch: {second_retarget:08x}")
        seed = bytes(range(32))
        pubkey = synthetic_pubkey(seed)
        if len(pubkey) != 33:
            raise RuntimeError("synthetic key derivation failed")
        if script_number(1) != bytes.fromhex("0101") or script_number(100000) != bytes.fromhex("03a08601"):
            raise RuntimeError("BIP34 script-number encoding mismatch")
        if compact_bits(POW_LIMIT) != POW_LIMIT_BITS:
            raise RuntimeError("PoW limit compact encoding mismatch")
        mode_miner = ExternalMiner.__new__(ExternalMiner)
        previous = {"height": 2015, "bits": f"{GENESIS_BITS:08x}",
                    "time": GENESIS_TIME + 2015 * SPACING}
        mode_miner.difficulty_mode = "powlimit"
        if mode_miner.next_bits(previous, GENESIS_TIME + 2016 * SPACING) != POW_LIMIT_BITS:
            raise RuntimeError("powlimit mode did not emit 1f0fffff at a retarget boundary")
        class RetargetNode:
            def call(self, method, *params):
                if method == "getblockhash":
                    return "genesis"
                if method == "getblockheader" and params == ("genesis",):
                    return {"time": GENESIS_TIME}
                raise AssertionError((method, params))
        mode_miner.difficulty_mode = "retarget"
        mode_miner.node = RetargetNode()
        if mode_miner.next_bits(previous, GENESIS_TIME + 2016 * SPACING) != first_retarget:
            raise RuntimeError("retarget mode changed at a retarget boundary")
        initial_expected = 2**256 / compact_target(GENESIS_BITS)
        if abs(initial_expected - 1048592.0002441406) > 0.000001:
            raise RuntimeError("genesis target work estimate mismatch")
        projection_summary = {"to_height": 3, "workers": 4, "hashes_per_second_total": 1.0,
                              "seconds_per_block_submitblock": 0.0,
                              "final": {"bits": "1e0ffff0"}, "datadir_bytes": 0}
        projected = projection(projection_summary, LAST_POW)
        if projected["projected_final_bits"] != "1f023bef" or not projected["seven_day_limit_exceeded"]:
            raise RuntimeError("full-chain projection mismatch")
        if abs(projected["expected_total_hashes_remaining"] - 110234029341.89308) > 0.01:
            raise RuntimeError("full-chain expected-hash sum mismatch")
        comparison_summary = {
            "to_height": 2500, "blocks": 2500, "datadir_bytes": 25000000,
            "initial_datadir_bytes": 0, "hashes_per_second_total": 4096.0,
            "seconds_per_block_submitblock": 0.0,
        }
        comparisons = both_projections(comparison_summary)
        if comparisons["powlimit"]["projected_mining_seconds"] != LAST_POW:
            raise RuntimeError("powlimit full-chain projection formula mismatch")
        if comparisons["decision"] != "DECISION: CONTINUE (cheapest projection 4.456262 days < 7)":
            raise RuntimeError("projection decision mismatch")
        print(json.dumps({"genesis_hash": GENESIS_HASH, "genesis_pow": expected_pow,
                          "first_retarget_bits": f"{first_retarget:08x}",
                          "second_retarget_bits": f"{second_retarget:08x}",
                          "result": "GREEN"}, sort_keys=True))
        return 0
    raise AssertionError(args.self_test)


def seed_argument(args):
    if args.seed_file:
        if args.seed is not None:
            raise RuntimeError("use only one of --seed and --seed-file")
        value = Path(args.seed_file).read_bytes()
        if len(value) != 32:
            raise RuntimeError("seed file must contain exactly 32 bytes")
        return value
    return args.seed


def run_options(args):
    rig = MainParamsRig(args)
    status = 1
    try:
        rig.check_isolation("start")
        rig.setup_assets()
        rig.build_miner()
        case = args.option_case
        checkpoints_disabled = case in ("checkpoints", "both")
        minimum_work_disabled = case in ("minimum", "both")
        target = 3 if checkpoints_disabled else 2
        mocktime = GENESIS_TIME + target * SPACING + 16
        node = rig.add_r(not checkpoints_disabled, not minimum_work_disabled, mocktime)
        rig.started = True
        node.start()
        rig.check_peers("peerless-start")
        rig.receipt("options-start", {"case": case})
        miner = ExternalMiner(rig, node, args.workers, seed_argument(args), args.proof_cache)
        miner.ensure_wallet_key()
        rejection = miner.mine_to(target, {} if checkpoints_disabled else {2: "bad-fork-hardened-checkpoint"})
        state = node.state()
        if checkpoints_disabled and rejection is not None:
            raise RuntimeError("checkpoint-disabled control unexpectedly rejected a block")
        if not checkpoints_disabled and rejection is None:
            raise RuntimeError("default/minimum-only control did not reject height 2")
        if case == "checkpoints" and state["initialblockdownload"] is not True:
            raise RuntimeError("default minimum work did not keep the short private chain in IBD")
        if case == "both" and state["initialblockdownload"] is not False:
            raise RuntimeError("zero minimum work and a recent tip did not leave IBD")
        summary = miner.summary()
        result = {"case": case, "expected_rejection": rejection, "state": state, "summary": summary,
                  "minimal_acceptance_option": "-checkpoints=0" if checkpoints_disabled else None,
                  "working_node_option": "-minimumchainwork=0" if case == "both" else None}
        (rig.evidence / "option-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        rig.receipt("options-final", result)
        rig.check_peers("peerless-end")
        rig.stop_all()
        verify_release(rig.release_root, rig.release_zip)
        if args.snapshot_out:
            rig.save_snapshot(args.snapshot_out, node, rig.miner_binary)
        status = 0
    except Exception:
        rig.log(traceback.format_exc())
    finally:
        if rig.started:
            try:
                rig.stop_all()
            except Exception:
                rig.log(traceback.format_exc())
                status = 1
        rig.log(f"SUMMARY mode=options case={args.option_case} exit={status}")
        rig.close()
    return status


def run_mine(args):
    rig = MainParamsRig(args)
    status = 1
    try:
        rig.check_isolation("start")
        rig.setup_assets()
        rig.build_miner()
        if args.resume_from:
            if args.resume_workdir:
                raise RuntimeError("use only one of --resume-from and --resume-workdir")
            rig.load_snapshot(args.resume_from)
        mocktime = GENESIS_TIME + args.target_height * SPACING + 16
        node = rig.add_r(False, False, mocktime)
        rig.started = True
        node.start()
        rig.check_peers("peerless-start")
        if node.call("getblockcount") > args.target_height:
            raise RuntimeError("resume height exceeds target")
        if node.call("getblockcount") == args.target_height and not args.snapshot_out:
            raise RuntimeError("resume height equals target; use --snapshot-out for a clean snapshot")
        miner = ExternalMiner(rig, node, args.workers, seed_argument(args), args.proof_cache)
        miner.ensure_wallet_key()
        initial_datadir_bytes = directory_size(node.datadir)
        machine_load_start = machine_load()
        previous_summary_path = rig.evidence / "mining-summary.json"
        if args.resume_workdir and previous_summary_path.exists():
            previous_summary = json.loads(previous_summary_path.read_text())
            initial_datadir_bytes = previous_summary["initial_datadir_bytes"]
            machine_load_start = previous_summary["machine_load_start"]
        miner.mine_to(args.target_height)
        final = node.state()
        if final["height"] != args.target_height or final["initialblockdownload"] is not False:
            raise ChainRejected(f"R is not a working synced node at target: {final}")
        rig.check_peers("peerless-end")
        summary = miner.summary()
        summary["final_state"] = final
        summary["initial_datadir_bytes"] = initial_datadir_bytes
        summary["machine_load_start"] = machine_load_start
        # The midpoint sample is in the height-<midpoint> receipt; this end sample
        # is taken before shutdown so all three samples describe the mining run.
        summary["machine_load_end"] = machine_load()
        load_samples = []
        for line in (rig.evidence / "receipts.jsonl").read_text().splitlines():
            receipt = json.loads(line)
            state = receipt.get("nodes", {}).get("R", {}).get("state")
            if state and "machine_load" in receipt:
                load_samples.append((abs(state["height"] - args.target_height / 2),
                                     state["height"], receipt["machine_load"]))
        if load_samples:
            _, middle_height, middle_load = min(load_samples, key=lambda item: (item[0], item[1]))
            summary["machine_load_middle"] = {"height": middle_height, **middle_load}
        summary["projections"] = both_projections(summary)
        summary["decision"] = summary["projections"]["decision"]
        (rig.evidence / "mining-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        rig.receipt("mining-final", {"summary": summary, "machine_load": summary["machine_load_end"]})
        (rig.evidence / "r-debug-tail.log").write_text(rig.debug_excerpt(node, 32768) + "\n")
        rig.stop_all()
        verify_release(rig.release_root, rig.release_zip)
        if args.snapshot_out:
            rig.save_snapshot(args.snapshot_out, node, rig.miner_binary)
        rig.log(summary["decision"])
        if summary["projections"]["powlimit"]["seven_day_limit_exceeded"]:
            status = 4
        else:
            status = 0
    except ChainRejected:
        rig.log("STOP / RELEASED BINARY REJECTS")
        rig.log(traceback.format_exc())
        status = 3
    except Exception:
        rig.log(traceback.format_exc())
    finally:
        if rig.started:
            try:
                rig.stop_all()
            except Exception:
                rig.log(traceback.format_exc())
                status = 1
        rig.log(f"SUMMARY mode=mine exit={status}")
        rig.close()
    return status


def projection(summary, target):
    measured_height = summary["to_height"]
    remaining = target - measured_height
    mining_rate = summary["hashes_per_second_total"]
    if mining_rate <= 0:
        raise RuntimeError("projection requires freshly measured, non-cached mining throughput")
    bits = int(summary["final"]["bits"], 16)
    expected_hashes = 0.0
    final_bits = bits
    for height in range(measured_height + 1, target + 1):
        if height % INTERVAL == 0:
            first_height = height - INTERVAL if height == INTERVAL else height - INTERVAL - 1
            final_bits = calculate_next_bits(bits, GENESIS_TIME + (height - 1) * SPACING,
                                             GENESIS_TIME + first_height * SPACING, height - 1)
            bits = final_bits
        expected_hashes += 2**256 / compact_target(bits)
    projected_mining = expected_hashes / mining_rate
    projected_validation = remaining * summary["seconds_per_block_submitblock"]
    projected_disk = summary["datadir_bytes"] * target / measured_height
    return {
        "target_height": target, "remaining_blocks": remaining, "workers": summary["workers"],
        "expected_hashes_per_block_at_pow_limit": 2**256 / POW_LIMIT,
        "expected_total_hashes_remaining": expected_hashes,
        "projected_final_bits": f"{final_bits:08x}",
        "projected_final_expected_hashes_per_block": 2**256 / compact_target(final_bits),
        "measured_hashes_per_second_total": mining_rate,
        "formula": "sum(2^256 / target(nBits_h), h=measured+1..385021) / measured_total_H/s + remaining * measured_submitblock_s",
        "projected_mining_seconds": projected_mining,
        "projected_r_validation_seconds": projected_validation,
        "projected_total_seconds": projected_mining + projected_validation,
        "projected_total_days": (projected_mining + projected_validation) / 86400,
        "naive_projected_datadir_bytes": projected_disk,
        "naive_projected_datadir_gib": projected_disk / 2**30,
        "disk_formula": f"apparent_datadir_bytes * {target} / measured_height",
        "disk_warning": "short-run apparent size includes fixed preallocations; this is not a reliable long-chain disk estimate",
        "seven_day_limit_exceeded": projected_mining + projected_validation > 7 * 86400,
    }


def projected_disk(summary, target):
    measured = summary["to_height"]
    current = summary["datadir_bytes"]
    initial = summary.get("initial_datadir_bytes", 0)
    blocks = summary["blocks"]
    marginal = (current - initial) / blocks if blocks else 0.0
    projected = current + (target - measured) * marginal
    return {
        "initial_datadir_bytes": initial,
        "measured_datadir_bytes": current,
        "measured_marginal_bytes_per_block": marginal,
        "projected_datadir_bytes": projected,
        "projected_datadir_gib": projected / 2**30,
        "formula": "final_datadir_bytes + (385021 - measured_height) * measured_marginal_bytes_per_block",
    }


def retarget_schedule_projection(summary, target=LAST_POW):
    """Price the untouched WP1 schedule from genesis with the new measured rate."""
    bits = GENESIS_BITS
    expected_hashes = 0.0
    for height in range(1, target + 1):
        if height % INTERVAL == 0:
            first_height = height - INTERVAL if height == INTERVAL else height - INTERVAL - 1
            bits = calculate_next_bits(bits, GENESIS_TIME + (height - 1) * SPACING,
                                       GENESIS_TIME + first_height * SPACING, height - 1)
        expected_hashes += 2**256 / compact_target(bits)
    mining = expected_hashes / summary["hashes_per_second_total"]
    submission = target * summary["seconds_per_block_submitblock"]
    result = {
        "mode": "retarget", "target_height": target,
        "expected_total_hashes": expected_hashes,
        "measured_hashes_per_second_total": summary["hashes_per_second_total"],
        "mining_formula": "sum(2^256 / target(GetNextWorkRequired_h), h=1..385021) / measured_total_H/s",
        "submission_formula": "385021 * measured_submitblock_seconds_per_block (includes R validation)",
        "projected_mining_seconds": mining,
        "projected_submit_and_validation_seconds": submission,
        "projected_total_seconds": mining + submission,
        "projected_total_days": (mining + submission) / 86400,
        "projected_final_bits": f"{bits:08x}",
        "seven_day_limit_exceeded": mining + submission > 7 * 86400,
    }
    result.update(projected_disk(summary, target))
    return result


def powlimit_projection(summary, target=LAST_POW):
    expected_per_block = 2**256 / POW_LIMIT
    expected_hashes = target * expected_per_block
    mining = expected_hashes / summary["hashes_per_second_total"]
    submission = target * summary["seconds_per_block_submitblock"]
    result = {
        "mode": "powlimit", "target_height": target,
        "expected_hashes_per_block": expected_per_block,
        "expected_total_hashes": expected_hashes,
        "measured_hashes_per_second_total": summary["hashes_per_second_total"],
        "mining_formula": "385021 * (2^256 / powLimit) / measured_total_H/s",
        "submission_formula": "385021 * measured_submitblock_seconds_per_block (includes R validation)",
        "projected_mining_seconds": mining,
        "projected_submit_and_validation_seconds": submission,
        "projected_total_seconds": mining + submission,
        "projected_total_days": (mining + submission) / 86400,
        "seven_day_limit_exceeded": mining + submission > 7 * 86400,
        "deviation": POWLIMIT_DEVIATION,
    }
    result.update(projected_disk(summary, target))
    return result


def both_projections(summary):
    retarget = retarget_schedule_projection(summary)
    powlimit = powlimit_projection(summary)
    cheapest = min((retarget, powlimit), key=lambda row: row["projected_total_seconds"])
    return {
        "retarget": retarget, "powlimit": powlimit,
        "cheapest_mode": cheapest["mode"],
        "cheapest_days": cheapest["projected_total_days"],
        "decision": (f"DECISION: STOP / INFEASIBLE PROJECTION ({cheapest['projected_total_days']:.6f} days)"
                     if cheapest["seven_day_limit_exceeded"] else
                     f"DECISION: CONTINUE (cheapest projection {cheapest['projected_total_days']:.6f} days < 7)"),
    }


def run_sync(args):
    rig = MainParamsRig(args)
    status = 1
    try:
        rig.check_isolation("start")
        rig.setup_assets()
        metadata = rig.load_snapshot(args.snapshot_from)
        height = metadata["state"]["height"]
        mocktime = GENESIS_TIME + height * SPACING + 16
        r = rig.add_r(False, False, mocktime, f"127.0.0.1:{R_SRC_P2P}")
        native = rig.add_r_src(mocktime)
        rig.started = True
        r.start()
        sync_started = time.perf_counter()
        native.start()
        rig.wait_for("two intended loopback peers", lambda: len(r.call("getpeerinfo", quiet=True)) >= 1 and
                     len(native.call("getpeerinfo", quiet=True)) >= 1)
        rig.check_peers("connected")
        rig.receipt("sync-start", {"source_snapshot": metadata})
        rig.wait_for(f"fresh R-src sync to {height}",
                     lambda: native.call("getbestblockhash", quiet=True) == metadata["state"]["bestblockhash"],
                     laps=1920, pause=0.25)
        elapsed = time.perf_counter() - sync_started
        r_info = r.call("getblockchaininfo")
        native_info = native.call("getblockchaininfo")
        for key in ("blocks", "bestblockhash", "chainwork"):
            if r_info[key] != native_info[key]:
                raise ChainRejected(f"fresh R-src {key} differs: {r_info[key]} != {native_info[key]}")
        r_utxo = r.call("gettxoutsetinfo")
        native_utxo = native.call("gettxoutsetinfo")
        for key in ("total_amount", "transactions", "txouts"):
            if r_utxo[key] != native_utxo[key]:
                raise ChainRejected(f"fresh R-src UTXO {key} differs")
        r_utxo_hash = r_utxo.get("hash_serialized", r_utxo.get("hash_serialized_2"))
        native_utxo_hash = native_utxo.get("hash_serialized", native_utxo.get("hash_serialized_2"))
        if r_utxo_hash != native_utxo_hash:
            raise ChainRejected("fresh R-src serialized UTXO hash differs")
        result = {
            "height": height, "bestblockhash": r_info["bestblockhash"], "chainwork": r_info["chainwork"],
            "fresh_r_src_sync_seconds": elapsed, "fresh_r_src_seconds_per_block": elapsed / height,
            "r_src_binary_sha256": R_SRC_SHA256, "source_commit": RELEASE_SOURCE_COMMIT,
            "assumevalid": 0, "utxo_hash": r_utxo_hash, "utxo_amount": str(r_utxo["total_amount"]),
            "utxo_transactions": r_utxo["transactions"], "utxo_txouts": r_utxo["txouts"],
            "r_max_rss_kib": r.max_rss_kib, "r_src_max_rss_kib": native.max_rss_kib,
        }
        (rig.evidence / "sync-summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        rig.receipt("sync-final", result)
        rig.check_peers("end")
        rig.stop_all()
        verify_release(rig.release_root, rig.release_zip)
        if sha256(rig.r_src) != R_SRC_SHA256:
            raise RuntimeError("R-src changed during sync")
        status = 0
    except ChainRejected:
        rig.log("STOP / RELEASED BINARY REJECTS")
        rig.log(traceback.format_exc())
        status = 3
    except Exception:
        rig.log(traceback.format_exc())
    finally:
        if rig.started:
            try:
                rig.stop_all()
            except Exception:
                rig.log(traceback.format_exc())
                status = 1
        rig.log(f"SUMMARY mode=sync exit={status}")
        rig.close()
    return status


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    result.add_argument("--mode", choices=("options", "mine", "sync"), default="mine")
    result.add_argument("--option-case", choices=("default", "checkpoints", "minimum", "both"), default="default")
    result.add_argument("--release-root")
    result.add_argument("--release-zip")
    result.add_argument("--wine-root")
    result.add_argument("--wine-prefix-template")
    result.add_argument("--r-src")
    result.add_argument("--workdir")
    result.add_argument("--target-height", type=int, default=2500)
    result.add_argument("--difficulty-mode", choices=DIFFICULTY_MODES, default="retarget")
    result.add_argument("--workers", type=int, default=4)
    result.add_argument("--seed", type=lambda value: bytes.fromhex(value))
    result.add_argument("--seed-file")
    result.add_argument("--proof-cache")
    result.add_argument("--resume-from")
    result.add_argument("--resume-workdir", action="store_true",
                        help="cleanly restart R in the same private workdir and continue at its tip")
    result.add_argument("--snapshot-from")
    result.add_argument("--snapshot-out")
    result.add_argument("--self-test", choices=("release", "release-hash", "isolation", "unit", "scrypt"))
    return result


def require_arguments(args):
    if args.self_test in ("release", "release-hash"):
        if not args.release_root or not args.release_zip:
            raise RuntimeError("release self-test requires --release-root and --release-zip")
        return
    if args.self_test in ("unit", "isolation"):
        return
    missing = [name for name in ("release_root", "release_zip", "wine_root", "wine_prefix_template",
                                "r_src", "workdir") if not getattr(args, name)]
    if missing:
        raise RuntimeError("missing arguments: " + ", ".join(missing))
    if not 1 <= args.workers <= 4:
        raise RuntimeError("WP1 miner uses one to four cores")
    if args.mode == "mine" and not 1 <= args.target_height <= LAST_POW:
        raise RuntimeError("target must be in the main-chain PoW range")
    if args.resume_workdir and (args.mode != "mine" or args.resume_from):
        raise RuntimeError("--resume-workdir is valid only for mine without --resume-from")
    if args.mode == "sync" and not args.snapshot_from:
        raise RuntimeError("sync requires --snapshot-from")


def main():
    args = parser().parse_args()
    require_arguments(args)
    if args.self_test:
        return self_test(args)
    if args.mode == "options":
        return run_options(args)
    if args.mode == "sync":
        return run_sync(args)
    return run_mine(args)


if __name__ == "__main__":
    sys.exit(main())
