#!/usr/bin/env python3
"""Small, cross-platform harness for the synthetic 0.20.1/beta data tests.

Every node requires an explicit fresh datadir. Linux callers must enter a
loopback-only network namespace before starting a node. Windows callers use the
released daemon with listening, discovery and outbound connections disabled.
No function in this module selects or opens a default data directory.
"""

import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

COIN = 100_000_000
OLD_ASSET_SHA256 = "266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9"
CONFIRM = "enable-pq-wallet"
VB_ALWAYS = "pqmldsa:-1:-1"
VB_DEFINED = "pqmldsa:1:9223372036854775807"


class RPCError(Exception):
    def __init__(self, error):
        super().__init__(error.get("message", str(error)))
        self.code = error.get("code")
        self.message = error.get("message", str(error))


class Checks:
    def __init__(self, row, phase):
        self.row = row
        self.phase = phase
        self.items = []

    def check(self, name, ok, detail=None):
        item = {"name": name, "ok": bool(ok)}
        if detail is not None:
            item["detail"] = detail
        self.items.append(item)
        print(f"CHECK {'PASS' if ok else 'FAIL'} {name}" +
              (f" -- {json.dumps(detail, default=str)[:500]}" if detail is not None else ""), flush=True)
        return bool(ok)

    def require(self, name, ok, detail=None):
        if not self.check(name, ok, detail):
            raise RuntimeError(name)

    def receipt(self, directory, **extra):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        result = {
            "row": self.row,
            "phase": self.phase,
            "passed": sum(item["ok"] for item in self.items),
            "total": len(self.items),
            "exit": 0 if all(item["ok"] for item in self.items) else 1,
            "checks": self.items,
            **extra,
        }
        path = directory / f"{self.row}-{self.phase}.json"
        path.write_text(json.dumps(result, indent=2, sort_keys=True, default=str) + "\n")
        print(f"RECEIPT {path.name} exit={result['exit']} checks={result['passed']}/{result['total']}")
        return result


def amount(value):
    return Decimal(str(value))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(description, predicate, laps=240, pause=0.25):
    for _ in range(laps):
        if predicate():
            return True
        time.sleep(pause)
    print(f"WAIT TIMEOUT {description}", flush=True)
    return False


def project_like(current, old):
    """Keep exactly the shape reported by 0.20.1, retaining every old value."""
    if isinstance(old, dict) and isinstance(current, dict):
        return {key: project_like(current[key], value) for key, value in old.items() if key in current}
    if isinstance(old, list) and isinstance(current, list) and len(old) == len(current):
        return [project_like(new, previous) for new, previous in zip(current, old)]
    return current


def canonical(value):
    def normalize(item):
        if isinstance(item, dict):
            return {key: normalize(entry) for key, entry in item.items()}
        if isinstance(item, list):
            return [normalize(entry) for entry in item]
        if isinstance(item, Decimal):
            return format(item.normalize(), "f")
        if isinstance(item, float):
            return format(Decimal(str(item)).normalize(), "f")
        if isinstance(item, str) and ("." in item or "e" in item.lower()):
            try:
                return format(Decimal(item).normalize(), "f")
            except Exception:
                return item
        return item
    return json.dumps(normalize(value), sort_keys=True, separators=(",", ":"), default=str)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def copy_datadir(source, destination):
    destination = Path(destination)
    if destination.exists():
        raise FileExistsError(f"refusing to overwrite datadir: {destination}")
    shutil.copytree(source, destination)
    return destination


def wallet_path(datadir):
    return Path(datadir) / "regtest" / "wallets" / "wallet.dat"


def state(node):
    unspent = sorted(node.rpc("listunspent", 0, 9999999), key=lambda out: (out["txid"], out["vout"]))
    history = node.rpc("listtransactions", "*", 1000, 0, True)
    return {
        "balances": node.rpc("getbalances"),
        "wallet": node.rpc("getwalletinfo"),
        "listunspent": unspent,
        "listtransactions": history,
        "height": node.rpc("getblockcount"),
        "tip": node.rpc("getbestblockhash"),
    }


def comparable_state(snapshot, old_snapshot=None):
    result = {
        "balances": snapshot["balances"],
        "listunspent": snapshot["listunspent"],
        "listtransactions": snapshot["listtransactions"],
    }
    if old_snapshot is not None:
        result = project_like(result, {
            "balances": old_snapshot["balances"],
            "listunspent": old_snapshot["listunspent"],
            "listtransactions": old_snapshot["listtransactions"],
        })
    return result


class Node:
    def __init__(self, daemon, datadir, name="node", beta=False, p2p=None, rpc_port=None,
                 vbparams=VB_ALWAYS, extra=(), listen=False, mocktime=0):
        self.daemon = Path(daemon).resolve()
        self.datadir = Path(datadir).resolve()
        self.name = name
        self.beta = beta
        self.p2p = p2p or free_port()
        self.rpc_port = rpc_port or free_port()
        self.vbparams = vbparams
        self.extra = tuple(str(item) for item in extra)
        self.listen = listen
        self.mocktime = mocktime
        self.password = secrets.token_hex(24)
        self.process = None
        self.started = False
        if self.datadir.name in (".scootercoin", "Scootercoin"):
            raise ValueError("the default data directory is forbidden")
        if not self.daemon.is_file():
            raise FileNotFoundError(self.daemon)

    def config(self):
        self.datadir.mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.datadir / "regtest" / "wallets").mkdir(mode=0o700, parents=True, exist_ok=True)
        config = self.datadir / "scootercoin.conf"
        config.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={self.password}\n")
        try:
            config.chmod(0o600)
        except OSError:
            pass

    def arguments(self, staking=False):
        args = [
            str(self.daemon), f"-datadir={self.datadir}", "-regtest", "-server=1",
            f"-listen={1 if self.listen else 0}", "-connect=0", "-dnsseed=0", "-discover=0",
            "-upnp=0", "-listenonion=0", "-onlynet=ipv4",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}",
            f"-port={self.p2p}", "-par=1", "-persistmempool=0", "-printtoconsole=0",
            f"-staking={1 if staking else 0}", "-fallbackfee=0.0001", "-keypool=6", "-wallet=",
            f"-mocktime={self.mocktime}",
        ]
        if self.listen:
            args.append(f"-bind=127.0.0.1:{self.p2p}")
        if self.beta:
            args.extend((f"-vbparams={self.vbparams}", "-pqprofile=mldsa65"))
        args.extend(self.extra)
        return args

    def start(self, staking=False, expect_error=False):
        if self.process is not None:
            raise RuntimeError("node already started")
        self.config()
        args = self.arguments(staking)
        self.started = True
        print("START " + self.daemon.name + " " + " ".join(
            "-datadir=<explicit-synthetic-datadir>" if item.startswith("-datadir=") else item
            for item in args[1:]), flush=True)
        output = (self.datadir / "console.log").open("ab")
        creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        self.process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output,
                                        stderr=output, creationflags=creationflags)

        def ready():
            if self.process.poll() is not None:
                return False
            try:
                self.rpc("getwalletinfo")
                return True
            except (OSError, RPCError):
                return False

        completed = wait_for(f"{self.name} RPC", lambda: self.process.poll() is not None or ready())
        if self.process.poll() is not None:
            code = self.process.poll()
            tail = self.log_tail()
            if expect_error:
                return code, tail
            raise RuntimeError(f"{self.name} exited before RPC readiness; exit={code}; log={tail[-2000:]}")
        if not completed:
            code = self.process.poll()
            tail = self.log_tail()
            if expect_error:
                return code, tail
            raise RuntimeError(f"{self.name} did not start; exit={code}; log={tail[-2000:]}")
        return None

    def log_tail(self, lines=60):
        paths = [self.datadir / "console.log", self.datadir / "regtest" / "debug.log"]
        text = ""
        for path in paths:
            if path.exists():
                text += path.read_text(errors="replace")
        return "\n".join(text.splitlines()[-lines:])

    def rpc(self, method, *params, quiet=False, wallet=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=120)
        auth = base64.b64encode(f"poc:{self.password}".encode()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method,
                           "params": list(params)}, default=str)
        path = "/" if wallet is None else "/wallet/" + wallet
        connection.request("POST", path, body, {"Authorization": "Basic " + auth,
                                               "Content-Type": "application/json"})
        response = json.loads(connection.getresponse().read().decode(), parse_float=Decimal)
        connection.close()
        if response.get("error"):
            if not quiet:
                print(f"RPC {method} error {response['error']}", flush=True)
            raise RPCError(response["error"])
        return response["result"]

    def isolation(self, checks, when, empty_peers=True):
        peers = self.rpc("getpeerinfo")
        addresses = [peer["addr"] for peer in peers]
        checks.require(f"{when}: peers are loopback only" + (" and empty" if empty_peers else ""),
                       all(peer.startswith("127.0.0.1:") for peer in addresses) and
                       (not addresses if empty_peers else True), addresses)
        if os.name != "nt":
            interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
            names = [line.split(": ")[1] for line in interfaces.splitlines()]
            checks.require(f"{when}: namespace contains loopback only", names == ["lo"], names)
            checks.require(f"{when}: loopback is up", "<LOOPBACK,UP" in interfaces)

    def stop(self):
        if self.process is None:
            return 0
        stopped = False
        if self.process.poll() is None:
            try:
                self.rpc("stop", quiet=True)
                stopped = True
            except (OSError, RPCError):
                self.process.terminate()
        try:
            code = self.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            code = self.process.wait(timeout=5)
        self.process = None
        print(f"STOP {self.name} rpc={int(stopped)} exit={code}", flush=True)
        return code if stopped else code or 1

    def identity(self):
        return {"binary": self.daemon.name, "sha256": sha256(self.daemon),
                "version": self.rpc("getnetworkinfo").get("subversion"),
                "datadir": "<explicit-synthetic-datadir>"}


def mine(node, count, address=None):
    address = address or node.rpc("getnewaddress", "", "legacy")
    return node.rpc("generatetoaddress", count, address)


def find_stake_time(node, maximum=2048):
    """Find a real wallet kernel using the regtest target, without a source patch."""
    tip = node.rpc("getbestblockhash")
    previous = node.rpc("getblock", tip)
    candidates = []
    for out in node.rpc("listunspent", 100, 9999999):
        if not out.get("spendable"):
            continue
        tx = node.rpc("gettransaction", out["txid"])
        block_hash = tx.get("blockhash")
        if not block_hash:
            continue
        header = node.rpc("getblockheader", block_hash)
        candidates.append((out["txid"], out["vout"], int(amount(out["amount"]) * COIN), header["time"]))
    if not candidates:
        raise RuntimeError("no mature synthetic wallet stake candidate")
    start = max(previous["time"], previous["mediantime"], int(time.time())) // 16 * 16 + 16
    base_target = 0x7FFFFF << (8 * (0x20 - 3))
    for offset in range(maximum):
        timestamp = start + 16 * offset
        for txid, index, value, coin_time in candidates:
            payload = (bytes.fromhex(previous["modifier"])[::-1] + struct.pack("<I", coin_time) +
                       bytes.fromhex(txid)[::-1] + struct.pack("<II", index, timestamp))
            proof = int.from_bytes(hashlib.sha256(hashlib.sha256(payload).digest()).digest(), "little")
            target = (base_target * value) % (1 << 256)
            if proof <= target:
                return timestamp, {"txid": txid, "vout": index, "amount_satoshi": value}
    raise RuntimeError("no synthetic wallet kernel timestamp found")


def stake_once(node, checks):
    old_height = node.rpc("getblockcount")
    timestamp, kernel = find_stake_time(node)
    node.rpc("setmocktime", timestamp)
    checks.require("staking: mature synthetic kernel found", True, kernel)
    checks.require("staking: stop before staker restart", node.stop() == 0)
    node.mocktime = timestamp
    node.start(staking=True)
    ok = wait_for("native wallet PoS", lambda: node.rpc("getblockcount") > old_height,
                  laps=240, pause=0.25)
    checks.require("staking: real wallet staker produced a PoS block", ok,
                   {"before": old_height, "after": node.rpc("getblockcount")})
    if not ok:
        raise RuntimeError("staking failed")
    tip = node.rpc("getbestblockhash")
    block = node.rpc("getblock", tip, 2)
    checks.require("staking: new tip is proof-of-stake", block["flags"] == "proof-of-stake",
                   {"height": block["height"], "tip": tip})
    checks.require("staking: stop after PoS", node.stop() == 0)
    node.start(staking=False)
    return {"height": old_height + 1, "tip": tip, "mocktime": timestamp, "kernel": kernel}


def stop_all(nodes):
    status = 0
    for node in nodes:
        try:
            status |= node.stop() != 0
        except Exception as error:
            print(f"CLEANUP ERROR {error!r}", flush=True)
            status = 1
    return status
