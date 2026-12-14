#!/usr/bin/env python3
"""Private testnet-mode chain rig for released R and a current Linux P node.

Only synthetic wallets and loopback peers are used. The caller must enter a new
user/network namespace before constructing ReleaseNet; run.sh does this.
"""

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
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

RELEASE_ZIP_SHA256 = "266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9"
RELEASE_DAEMON_SHA256 = "7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc"
RELEASE_CLI_SHA256 = "e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344"
RELEASE_SOURCE_COMMIT = "82ff8754c25d549ad866a3bcbe9116f93919ea76"
TESTNET_GENESIS = "dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad"
COIN = 100_000_000


class RPCError(RuntimeError):
    def __init__(self, error):
        super().__init__(error.get("message"))
        self.code = error.get("code")
        self.message = error.get("message")


class IsolationError(RuntimeError):
    pass


class ReleaseHashError(RuntimeError):
    pass


class ChainRejected(RuntimeError):
    pass


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def command(args, timeout=30):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout, check=False)


def verify_release(release_root, release_zip):
    """Fail closed unless all three pinned v0.20.1 release hashes match."""
    release_root = Path(release_root).resolve()
    release_zip = Path(release_zip).resolve()
    actual = {
        "zip": sha256(release_zip),
        "daemon": sha256(release_root / "scootercoind.exe"),
        "cli": sha256(release_root / "scootercoin-cli.exe"),
    }
    expected = {
        "zip": RELEASE_ZIP_SHA256,
        "daemon": RELEASE_DAEMON_SHA256,
        "cli": RELEASE_CLI_SHA256,
    }
    if actual != expected:
        raise ReleaseHashError("released asset hash mismatch: " + json.dumps(actual, sort_keys=True))
    return actual


def isolation_snapshot(connect_attempt=True):
    links = command(["ip", "-o", "link", "show"])
    addresses = command(["ip", "-o", "addr", "show"])
    routes = command(["ip", "route", "show"])
    if any(item.returncode != 0 for item in (links, addresses, routes)):
        raise IsolationError("cannot inspect network namespace")
    names = [line.split(": ", 1)[1].split(":", 1)[0].split("@", 1)[0]
             for line in links.stdout.splitlines()]
    route_text = routes.stdout.strip()
    external = "not_attempted"
    if connect_attempt:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            sock.connect(("192.0.2.1", 9))
        except OSError as error:
            external = f"expected failure: {type(error).__name__}: {error}"
        else:
            raise IsolationError("external TEST-NET-1 TCP connection unexpectedly succeeded")
        finally:
            sock.close()
    row = {
        "interfaces": names,
        "addresses": addresses.stdout.splitlines(),
        "routes": route_text.splitlines() if route_text else [],
        "external_connect": external,
    }
    if names != ["lo"] or route_text or "<LOOPBACK,UP" not in links.stdout:
        raise IsolationError("namespace is not loopback-only, up and route-free: " + json.dumps(row))
    return row


def aligned(value):
    return int(value) // 16 * 16


class Node:
    def __init__(self, rig, name, kind, p2p, rpc):
        self.rig = rig
        self.name = name
        self.kind = kind
        self.p2p = p2p
        self.rpc_port = rpc
        self.datadir = rig.workdir / "nodes" / name
        self.password = secrets.token_hex(24)
        self.process = None
        self.argv = []
        self.staking = False
        self.mocktime = rig.mocktime

    @property
    def chain_dir(self):
        return self.datadir / "testnet3"

    def write_config(self):
        self.datadir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.chain_dir.mkdir(mode=0o700, exist_ok=True)
        config = self.datadir / "scootercoin.conf"
        # v0.20.1 calls the config section [test], not [testnet]. Global RPC
        # credentials are unambiguous because -testnet is mandatory on argv.
        config.write_text(f"rpcuser=releasenet\nrpcpassword={self.password}\n")
        config.chmod(0o600)

    def arguments(self, staking):
        other = self.rig.nodes["P" if self.name == "R" else "R"]
        args = [
            f"-datadir={self.datadir}", f"-conf={self.datadir / 'scootercoin.conf'}",
            "-testnet", "-server=1", "-listen=1", "-dnsseed=0", "-discover=0",
            "-upnp=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=16",
            f"-bind=127.0.0.1:{self.p2p}", f"-port={self.p2p}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}",
            "-par=1", "-txindex=1", "-persistmempool=0", "-printtoconsole=0",
            f"-mocktime={self.mocktime}", f"-staking={int(staking)}", "-wallet=",
            "-fallbackfee=0.0001", "-debug=net", "-debug=validation", "-debug=mempool",
            "-debug=mempoolrej", "-debug=coinstake", f"-connect=127.0.0.1:{other.p2p}",
        ]
        return args

    def start(self, staking=False):
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError(f"{self.name} is already running")
        self.write_config()
        self.staking = staking
        self.mocktime = self.rig.mocktime
        args = self.arguments(staking)
        console = self.datadir / "console.log"
        if self.kind == "R":
            env = self.rig.wine_environment()
            command_line = [str(self.rig.wine), self.rig.release_exe_windows] + \
                self.rig.wine_release.translated(args, env)
        else:
            env = os.environ.copy()
            for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                env.pop(name, None)
            command_line = [str(self.rig.p_daemon)] + args
        self.argv = command_line
        self.rig.log(f"START {self.name} kind={self.kind} staking={int(staking)} "
                     f"mocktime={self.mocktime} argv={self.rig.redact_argv(command_line)}")
        with console.open("ab") as output:
            self.process = subprocess.Popen(command_line, env=env, stdin=subprocess.DEVNULL,
                                            stdout=output, stderr=output)
        self.rig.wait_for(f"{self.name} RPC", self.ready, laps=240, pause=0.25)
        self.rig.receipt(f"start-{self.name.lower()}-{'stake' if staking else 'idle'}")

    def ready(self):
        if self.process.poll() is not None:
            excerpt = self.rig.debug_excerpt(self.name)
            if self.name == "R" and "Failed to read block" in excerpt and "ReadBlockFromDisk" in excerpt:
                detail = {
                    "producer": "R", "observer": "R", "height": 0, "hash": TESTNET_GENESIS,
                    "observer_tips": "unavailable: released R exited before RPC readiness",
                    "observer_debug": excerpt,
                }
                self.rig.jsonl("rejections.jsonl", detail)
                self.rig.receipt("r-startup-rejected", {"rejection": {
                    "height": 0, "hash": TESTNET_GENESIS, "reason": "ReadBlockFromDisk genesis PoW"
                }})
                raise ChainRejected(json.dumps(detail, sort_keys=True))
            raise RuntimeError(f"{self.name} exited before RPC readiness: {self.process.returncode}; {excerpt}")
        try:
            self.call("getwalletinfo", quiet=True)
            return True
        except (OSError, RPCError, http.client.HTTPException, json.JSONDecodeError):
            return False

    def call(self, method, *params, quiet=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=3600)
        auth = base64.b64encode(f"releasenet:{self.password}".encode()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
        connection.request("POST", "/", body, {"Authorization": "Basic " + auth,
                                               "Content-Type": "application/json"})
        response = json.loads(connection.getresponse().read().decode())
        connection.close()
        if response.get("error"):
            if not quiet:
                self.rig.log(f"RPC {self.name} {method} error={response['error']}")
            raise RPCError(response["error"])
        return response["result"]

    def stop(self):
        if self.process is None:
            return
        if self.process.poll() is None:
            try:
                self.call("stop", quiet=True)
            except (OSError, RPCError, http.client.HTTPException) as error:
                self.rig.log(f"STOP {self.name} RPC raised {error!r}")
        try:
            code = self.process.wait(timeout=120)
            self.rig.log(f"STOP {self.name} exit={code}")
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=30)
            raise RuntimeError(f"{self.name} required termination after RPC stop timeout")


class ReleaseNet:
    def __init__(self, args):
        self.args = args
        self.workdir = Path(args.workdir).resolve()
        if self.workdir.exists() and any(self.workdir.iterdir()):
            raise RuntimeError("workdir must be new or empty")
        self.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.evidence = self.workdir / "evidence"
        self.evidence.mkdir(mode=0o700, exist_ok=True)
        self.log_path = self.evidence / "harness.log"
        self._log = self.log_path.open("a")
        self.p_daemon = Path(args.p_daemon).resolve() if args.p_daemon else None
        self.p_cli = Path(args.p_cli).resolve() if args.p_cli else None
        self.release_root = Path(args.release_root).resolve() if args.release_root else None
        self.release_zip = Path(args.release_zip).resolve() if args.release_zip else None
        self.wine_root = Path(args.wine_root).resolve() if args.wine_root else None
        self.wine_prefix = self.workdir / "wine-prefix"
        self.wine = self.wine_root / "usr/lib/wine/wine64" if self.wine_root else None
        self.release_exe_windows = None
        self.release_hashes = None
        self.p_hash = sha256(self.p_daemon) if self.p_daemon else None
        self.p_cli_hash = sha256(self.p_cli) if self.p_cli else None
        self.p_commit = args.p_source_commit
        self.p_wp1 = args.p_wp1
        self.profile = args.profile
        self.mocktime = aligned(args.mocktime or time.time())
        self.nodes = {
            "R": Node(self, "R", "R", 40110, 40120),
            "P": Node(self, "P", "P", 40111, 40121),
        }
        self.started = False
        self.step = 0
        self.redactions = {
            str(Path.home()): "<HOME>",
            str(self.workdir): "<WORK>",
            str(self.release_root) if self.release_root else "<unset>": "<RELEASE>",
            str(self.wine_root) if self.wine_root else "<unset>": "<WINE>",
        }
        # Wine prints translated Z:\\... paths, so redact both spellings.
        for original, replacement in list(self.redactions.items()):
            if original != "<unset>":
                self.redactions["Z:" + original.replace("/", "\\")] = replacement
                self.redactions["Z:" + original] = replacement

    def close_log(self):
        self._log.close()

    def redact(self, value):
        text = str(value)
        for original, replacement in sorted(self.redactions.items(), key=lambda item: -len(item[0])):
            if original and original != "<unset>":
                text = text.replace(original, replacement)
        return text

    def redact_argv(self, argv):
        return [self.redact(item) for item in argv]

    def log(self, message=""):
        text = self.redact(message)
        print(text, flush=True)
        self._log.write(text + "\n")
        self._log.flush()

    def jsonl(self, name, row):
        with (self.evidence / name).open("a") as stream:
            stream.write(json.dumps(row, sort_keys=True) + "\n")

    def wait_for(self, description, predicate, laps=120, pause=0.5):
        for _ in range(laps):
            if predicate():
                return True
            time.sleep(pause)
        raise RuntimeError(f"timeout waiting for {description}")

    def setup_assets(self):
        self.release_hashes = verify_release(self.release_root, self.release_zip)
        if not re.fullmatch(r"[0-9a-f]{40}", self.p_commit or ""):
            raise RuntimeError("a full 40-character P source commit is required")
        if not self.p_daemon.is_file() or not self.p_cli.is_file():
            raise RuntimeError("P daemon and CLI must be regular files")
        if self.profile != "mldsa65":
            raise RuntimeError("stock testnet enables only ML-DSA-65; -pqprofile is regtest-only")
        os.environ["PQ_OLD_WINE_ROOT"] = str(self.wine_root)
        os.environ["PQ_OLD_RELEASE_ROOT"] = str(self.release_root)
        os.environ["PQ_OLD_WINEPREFIX"] = str(self.wine_prefix)
        # The existing wrapper validates its environment at import time, so load it
        # only after the three required values have been pinned for this run.
        import importlib
        self.wine_release = importlib.import_module("oldbinary.wine_release")
        template = Path(self.args.wine_prefix_template).resolve()
        if not self.wine_prefix.exists():
            # Wine prefixes contain Z: -> /; preserve links exactly as cp -a does.
            shutil.copytree(template, self.wine_prefix, symlinks=True)
        self.wine_environment()
        self.release_exe_windows = self.wine_release.winepath(self.release_root / "scootercoind.exe",
                                                               self.wine_environment())
        wine_version = command([str(self.wine), "--version"])
        if wine_version.returncode:
            raise RuntimeError("user-space Wine is not runnable")
        self.wine_version = wine_version.stdout.strip()
        self.log(f"ASSETS R verified zip={self.release_hashes['zip']} "
                 f"daemon={self.release_hashes['daemon']} cli={self.release_hashes['cli']}")
        self.log(f"ASSETS P sha256={self.p_hash} commit={self.p_commit} WP1={self.p_wp1}")

    def wine_environment(self):
        return self.wine_release.environment()

    def identity(self, node):
        if node.kind == "R":
            current = verify_release(self.release_root, self.release_zip)
            return {
                "role": "R", "asset": "scootercoin-0.20.1-win64.zip",
                "zip_sha256": current["zip"], "binary_sha256": current["daemon"],
                "cli_sha256": current["cli"], "source_commit": RELEASE_SOURCE_COMMIT,
                "wine_version": self.wine_version, "wp1": "not-applicable",
            }
        return {
            "role": "P", "binary_sha256": sha256(self.p_daemon),
            "cli_sha256": sha256(self.p_cli), "source_commit": self.p_commit,
            "wp1": self.p_wp1, "profile": self.profile,
        }

    def state(self, node):
        if node.process is None or node.process.poll() is not None:
            return None
        info = node.call("getblockchaininfo", quiet=True)
        deployment = info.get("softforks", {}).get("pqmldsa")
        return {
            "height": info["blocks"], "bestblockhash": info["bestblockhash"],
            "chainwork": info["chainwork"], "verificationprogress": info["verificationprogress"],
            "pq_mldsa": deployment if deployment is not None else "not-reported-by-release",
        }

    def receipt(self, moment, extra=None):
        self.step += 1
        row = {
            "step": self.step, "moment": moment, "chain": "testnet", "profile": self.profile,
            "mocktime": self.mocktime, "nodes": {},
        }
        private = dict(row)
        private["nodes"] = {}
        for name, node in self.nodes.items():
            item = self.identity(node)
            item["argv"] = self.redact_argv(node.argv)
            item["state"] = self.state(node)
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
        self.log(f"RECEIPT {moment} " + json.dumps({
            name: None if item["state"] is None else {
                "height": item["state"]["height"], "tip": item["state"]["bestblockhash"],
                "pq": item["state"]["pq_mldsa"],
            } for name, item in row["nodes"].items()
        }, sort_keys=True))

    def start_all(self, staking=None):
        staking = staking or {}
        self.started = True
        for node in self.nodes.values():
            node.start(staking=staking.get(node.name, False))
        self.wait_for("two intended loopback peers", lambda: all(
            len(node.call("getpeerinfo", quiet=True)) >= 1 for node in self.nodes.values()),
            laps=240, pause=0.25)
        self.check_peers("start")
        self.receipt("connected")

    def check_peers(self, moment):
        expected = {"127.0.0.1:40110", "127.0.0.1:40111"}
        row = {}
        for name, node in self.nodes.items():
            peers = node.call("getpeerinfo")
            addresses = {peer["addr"] for peer in peers}
            if not peers or not addresses.issubset(expected):
                raise IsolationError(f"{name} has unintended peers at {moment}: {sorted(addresses)}")
            row[name] = [{"addr": peer["addr"], "inbound": peer["inbound"],
                          "subver": peer.get("subver", "")} for peer in peers]
        self.jsonl("peers.jsonl", {"moment": moment, "peers": row})
        self.log(f"PEERS {moment} " + json.dumps(row, sort_keys=True))

    def stop_all(self):
        for node in self.nodes.values():
            node.stop()
        if self.wine_prefix.exists():
            env = self.wine_environment()
            server = self.wine_root / "usr/lib/wine/wineserver64"
            subprocess.run([str(server), "-k"], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=30, check=False)
            # Wineserver and its helper processes exit asynchronously after -k.
            for _ in range(40):
                if command(["pgrep", "-a", "wine"]).returncode != 0:
                    break
                time.sleep(0.25)
            if command(["pgrep", "-a", "wine"]).returncode == 0:
                # A crashed Windows node can leave winedbg attached and prevent the
                # graceful server shutdown. This private PID namespace contains no
                # other jobs; all node RPC stops (or the crash) have already happened.
                subprocess.run(["pkill", "-KILL", "wine"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                for _ in range(40):
                    if command(["pgrep", "-a", "wine"]).returncode != 0:
                        break
                    time.sleep(0.25)
        daemons = command(["pgrep", "-a", "-x", "scootercoind"])
        wines = command(["pgrep", "-a", "wine"])
        leftovers = (daemons.stdout if daemons.returncode == 0 else "") + \
                    (wines.stdout if wines.returncode == 0 else "")
        self.jsonl("cleanup.json", {"scootercoind": daemons.stdout.splitlines(),
                                    "wine": wines.stdout.splitlines()})
        self.log(f"CLEANUP scootercoind={daemons.stdout.strip()!r} wine={wines.stdout.strip()!r}")
        self.started = False
        if leftovers:
            raise RuntimeError("leftover node or Wine processes: " + leftovers)

    def restart_all(self, staking=None):
        self.stop_all()
        self.start_all(staking=staking)

    def sync(self, expected, observer=None):
        observer = observer or ("R" if expected == "P" else "P")
        producer = self.nodes[expected]
        target = producer.call("getbestblockhash")
        height = producer.call("getblockcount")
        other = self.nodes[observer]
        try:
            self.wait_for(f"{observer} acceptance of {expected} height {height}",
                          lambda: other.call("getbestblockhash", quiet=True) == target,
                          laps=240, pause=0.25)
        except RuntimeError as error:
            details = {
                "producer": expected, "observer": observer, "height": height, "hash": target,
                "observer_tips": other.call("getchaintips", quiet=True),
                "observer_debug": self.debug_excerpt(observer),
            }
            self.jsonl("rejections.jsonl", details)
            raise ChainRejected(json.dumps(details, sort_keys=True)) from error
        states = [self.state(node) for node in self.nodes.values()]
        if states[0]["chainwork"] != states[1]["chainwork"]:
            raise ChainRejected(f"chainwork differs after {expected} block {height}: {states}")
        return target, height

    def debug_excerpt(self, name, maximum=6000):
        path = self.nodes[name].chain_dir / "debug.log"
        if not path.exists():
            return "debug.log not present"
        text = path.read_bytes()[-maximum:].decode(errors="replace")
        return self.redact(text)

    def mine(self, role, count, addresses):
        node = self.nodes[role]
        start_height = node.call("getblockcount")
        started = time.monotonic()
        produced = []
        for offset in range(0, count, 10):
            batch = min(10, count - offset)
            hashes = node.call("generatetoaddress", batch, addresses[role], 10_000_000)
            if len(hashes) != batch:
                raise RuntimeError(f"{role} generated {len(hashes)} of {batch} blocks")
            tip, height = self.sync(role)
            produced.extend(hashes)
            self.log(f"POW producer={role} height={height} tip={tip} batch={batch} "
                     f"elapsed={time.monotonic() - started:.3f}s")
            if height % 50 == 0 or height == 501:
                self.receipt(f"pow-{role.lower()}-{height}")
        elapsed = time.monotonic() - started
        row = {"role": role, "from": start_height + 1, "to": start_height + count,
               "blocks": count, "elapsed_seconds": elapsed,
               "seconds_per_block": elapsed / count, "tip": produced[-1],
               "pow": "scrypt-1024-1-1", "difficulty": node.call("getdifficulty"),
               "networkhashps": node.call("getnetworkhashps")}
        self.jsonl("pow-timings.jsonl", row)
        return produced

    def fanout(self, role, addresses_count, rounds):
        node = self.nodes[role]
        self.log(f"FANOUT {role} creating {addresses_count} synthetic addresses")
        destinations = [node.call("getnewaddress", f"releasenet-{role.lower()}-fanout", "legacy")
                        for _ in range(addresses_count)]
        outputs = {address: 0.01 for address in destinations}
        txids = []
        for round_number in range(rounds):
            txid = node.call("sendmany", "", outputs, 1, f"synthetic staking fanout {round_number}")
            txids.append(txid)
            hashes = node.call("generatetoaddress", 1, self.rig_address(role), 10_000_000)
            self.sync(role)
            self.log(f"FANOUT {role} round={round_number + 1}/{rounds} txid={txid} "
                     f"height={node.call('getblockcount')}")
        row = {"role": role, "addresses": addresses_count, "rounds": rounds,
               "candidate_outputs": addresses_count * rounds, "txids": txids,
               "height": node.call("getblockcount")}
        self.jsonl("fanout.jsonl", row)
        self.receipt(f"fanout-{role.lower()}")

    def rig_address(self, role):
        if not hasattr(self, "_addresses"):
            self._addresses = {}
        if role not in self._addresses:
            self._addresses[role] = self.nodes[role].call(
                "getnewaddress", f"releasenet-{role.lower()}-pow", "legacy")
        return self._addresses[role]

    def grow(self):
        addresses = {role: self.rig_address(role) for role in ("R", "P")}
        self.receipt("pow-genesis")
        pow_started = time.monotonic()
        self.mine("R", 150, addresses)
        self.fanout("R", self.args.fanout_addresses, self.args.fanout_rounds)
        r_remaining = 250 - self.nodes["R"].call("getblockcount")
        self.mine("R", r_remaining, addresses)
        self.mine("P", 360 - 250 - self.args.fanout_rounds, addresses)
        self.fanout("P", self.args.fanout_addresses, self.args.fanout_rounds)
        self.mine("P", 501 - self.nodes["P"].call("getblockcount"), addresses)
        elapsed = time.monotonic() - pow_started
        info = self.nodes["P"].call("getblockchaininfo")
        if info["blocks"] != 501:
            raise RuntimeError(f"expected height 501, got {info['blocks']}")
        self.jsonl("pow-total.json", {"elapsed_seconds": elapsed, "height": 501,
                                      "tip": info["bestblockhash"], "chainwork": info["chainwork"]})
        self.receipt("pow-complete-501", {"pow_elapsed_seconds": elapsed})

    def stake_one(self, role, maximum_restarts=120):
        target_height = self.nodes[role].call("getblockcount") + 1
        started = time.monotonic()
        for attempt in range(maximum_restarts):
            tip = self.nodes[role].call("getblockheader", self.nodes[role].call("getbestblockhash"))
            self.mocktime = aligned(max(self.mocktime + 16, tip["time"] + 16))
            self.restart_all(staking={role: True})
            before = self.nodes[role].call("getbestblockhash")
            try:
                self.wait_for(f"{role} wallet PoS block {target_height}",
                              lambda: self.nodes[role].call("getblockcount", quiet=True) >= target_height,
                              laps=48, pause=0.25)
            except RuntimeError:
                self.log(f"POS {role} no kernel at mocktime={self.mocktime} attempt={attempt + 1}")
                continue
            tip_hash, height = self.sync(role)
            block = self.nodes[role].call("getblock", tip_hash, 2)
            if block.get("flags") != "proof-of-stake" or height < target_height:
                raise RuntimeError(f"{role} did not create the expected PoS block: {block}")
            coinstake = block["tx"][1]
            wallet_tx = self.nodes[role].call("gettransaction", coinstake["txid"])
            if not any(entry.get("category") == "stake" or entry.get("generated") for entry in
                       wallet_tx.get("details", [])) and "generated" not in wallet_tx:
                # The selected role was the only staking wallet; retain full RPC evidence even
                # when this old wallet version uses a different gettransaction detail shape.
                self.log(f"POS {role} wallet gettransaction has legacy shape: {wallet_tx}")
            elapsed = time.monotonic() - started
            row = {"role": role, "height": height, "hash": tip_hash, "time": block["time"],
                   "previous": before, "coinstake_txid": coinstake["txid"],
                   "attempts": attempt + 1, "elapsed_seconds": elapsed,
                   "time_control": "restart both nodes with identical startup -mocktime"}
            self.jsonl("pos.jsonl", row)
            self.receipt(f"first-pos-{role.lower()}", {"pos": row})
            self.log(f"POS producer={role} height={height} hash={tip_hash} "
                     f"attempts={attempt + 1} elapsed={elapsed:.3f}s")
            return row
        raise RuntimeError(f"{role} did not stake within {maximum_restarts} mocktime restarts")

    def snapshot_state(self):
        rows = {}
        for name, node in self.nodes.items():
            info = node.call("getblockchaininfo")
            utxo = node.call("gettxoutsetinfo")
            serialized = utxo.get("hash_serialized", utxo.get("hash_serialized_2"))
            if serialized is None:
                raise RuntimeError(f"{name} exposes no serialized UTXO hash")
            rows[name] = {
                "height": info["blocks"], "bestblockhash": info["bestblockhash"],
                "chainwork": info["chainwork"], "utxo_hash": serialized,
                "total_amount": str(utxo["total_amount"]), "transactions": utxo["transactions"],
                "txouts": utxo["txouts"], "pq_mldsa": info.get("softforks", {}).get(
                    "pqmldsa", "not-reported-by-release"),
            }
        keys = ("height", "bestblockhash", "chainwork", "utxo_hash", "total_amount",
                "transactions", "txouts")
        if any(rows["R"][key] != rows["P"][key] for key in keys):
            raise ChainRejected("final R/P chain or UTXO state differs: " + json.dumps(rows))
        if self.p_wp1 == "off":
            deployment = rows["P"]["pq_mldsa"]
            if not isinstance(deployment, dict) or deployment.get("bip9", {}).get("status") != "defined":
                raise RuntimeError("stock P must report DEPLOYMENT_PQ_MLDSA DEFINED: " + repr(deployment))
        with (self.evidence / "final-state.json").open("w") as stream:
            stream.write(json.dumps(rows, indent=2, sort_keys=True) + "\n")
        self.log("FINAL " + json.dumps(rows, sort_keys=True))
        return rows

    def save_snapshot(self, destination):
        if self.started:
            raise RuntimeError("snapshots are copied only after clean RPC shutdown")
        destination = Path(destination).resolve()
        if destination.exists():
            raise RuntimeError("snapshot destination must not exist")
        destination.mkdir(mode=0o700, parents=True)
        for name in ("R", "P"):
            shutil.copytree(self.nodes[name].datadir, destination / name, symlinks=True)
        metadata = {
            "format": 1, "chain": "testnet", "mocktime": self.mocktime,
            "state": json.loads((self.evidence / "final-state.json").read_text()),
            "p_source_commit": self.p_commit, "p_binary_sha256": self.p_hash,
            "p_wp1": self.p_wp1, "profile": self.profile,
            "release_zip_sha256": self.release_hashes["zip"],
            "release_daemon_sha256": self.release_hashes["daemon"],
        }
        (destination / "snapshot.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        self.log(f"SNAPSHOT saved state={metadata['state']['P']['height']} "
                 f"tip={metadata['state']['P']['bestblockhash']}")

    def load_snapshot(self, source):
        source = Path(source).resolve()
        metadata = json.loads((source / "snapshot.json").read_text())
        if metadata.get("format") != 1 or metadata.get("chain") != "testnet":
            raise RuntimeError("unsupported snapshot format")
        for name in ("R", "P"):
            target = self.nodes[name].datadir
            if target.exists():
                raise RuntimeError("refusing to overlay an existing datadir")
            shutil.copytree(source / name, target, symlinks=True)
        self.mocktime = aligned(max(self.mocktime, metadata["mocktime"]))
        self.jsonl("loaded-snapshot.json", metadata)
        self.log(f"SNAPSHOT loaded height={metadata['state']['P']['height']} "
                 f"tip={metadata['state']['P']['bestblockhash']}")
