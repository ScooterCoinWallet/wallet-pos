#!/usr/bin/env python3
"""Exercise the test-only private main-chain PQ schedule build.

Run a default build first with --expect default --output OBSERVATIONS, then the
flagged build (--enable-pq-mainparams-schedule) with --expect scheduled
--baseline OBSERVATIONS. The script re-executes itself in a fresh user, network
and PID namespace whose only interface is loopback, proves that before and after
every node start, and uses only ports 41000-41999. Testnet runtime is an explicit
skip: the released testnet genesis fails its own PoW check (see
doc/pq-testnet-schedule.md); testnet parameters are covered by the unit test.
"""

import argparse
import base64
import copy
import http.client
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent / "releasenet"))
from releasenet_common import isolation_snapshot, sha256  # noqa: E402

MARKER = "pqmainsched"
BASE_VERSION = "v0.21.0-beta1"
BASE_SUBVERSION = "/Scootercoin:0.21.0(beta1)/"
SCHEDULED_SUBVERSION = "/Scootercoin:0.21.0(beta1; pqmainsched)/"
MAIN_GENESIS = "d9bf94a4fa2d53855b3eb082446cda22c6f69f85895491b95dff7140ad3e621f"
MAIN_GENESIS_TIME = 1477265354
NO_TIMEOUT = 9223372036854775807
PORT_MIN, PORT_MAX = 41000, 41999
UNKNOWN_FLAG_ERROR = "Invalid parameter -pqprivatemainparams"
NO_FLAG_ERROR = "must never join the public network"
TESTNET_SKIP = (
    "testnet genesis dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad "
    "fails its own Scrypt PoW check in both the release and this branch; testnet "
    "parameters are covered by src/test/pq_mainparams_schedule_tests.cpp"
)

# Every option that differs from the daemon default, with its reason.
OPTION_REASONS = {
    "-datadir": "fresh private datadir inside the job workspace",
    "-conf": "synthetic RPC credentials only",
    "-server": "RPC is needed to observe the node",
    "-rpcbind": "RPC on loopback only",
    "-rpcallowip": "RPC on loopback only",
    "-rpcport": "fixed non-default port in 41000-41999",
    "-port": "fixed non-default port in 41000-41999",
    "-bind": "P2P listener on loopback only",
    "-listen": "listening only where a loopback -bind is given",
    "-connect": "connect-only to the other private loopback node",
    "-dnsseed": "never query DNS seeds",
    "-discover": "never discover or advertise own addresses",
    "-upnp": "never map ports",
    "-listenonion": "never create a Tor service",
    "-onlynet": "IPv4 only; loopback is the only interface",
    "-disablewallet": "no wallet is needed or opened",
    "-persistmempool": "no mempool state is kept",
    "-par": "bounded CPU use on a shared machine",
    "-printtoconsole": "logs go to debug.log",
    "-pqprivatemainparams": "runtime opt-in required by the flagged build",
    "-regtest": "row checks the chain restriction of the runtime flag",
    "-proxy": "row checks the proxy refusal",
    "-zmqpubrawblock": "row checks that every ZMQ publisher is refused",
}


class Rig:
    def __init__(self, args):
        self.args = args
        self.daemon = args.daemon.resolve()
        self.cli = args.cli.resolve()
        self.daemon_sha256 = sha256(self.daemon)
        self.cli_sha256 = sha256(self.cli)
        self.home = str(Path.home())
        self.next_port = args.port_base
        self.receipts = []
        self.isolation = []
        self.scheduled = args.expect == "scheduled"
        self.node_count = 0

    def port(self):
        port = self.next_port
        self.next_port += 1
        assert PORT_MIN <= port <= PORT_MAX, port
        return port

    def scrub(self, text):
        return text.replace(self.home, "~")

    def isolation_check(self, label):
        row = isolation_snapshot()
        row["label"] = label
        self.isolation.append(row)
        return row

    def receipt(self, row, outcome, argv=None, **fields):
        reasons = {}
        for arg in argv or []:
            name = arg.split("=", 1)[0]
            if name.startswith("-"):
                reasons[name] = OPTION_REASONS.get(name, "row-specific refusal input")
        entry = {
            "row": row, "outcome": outcome, "role": "P",
            "source_commit": self.args.source_commit,
            "pq_mainparams_schedule_option": self.scheduled,
            "daemon_sha256": self.daemon_sha256, "cli_sha256": self.cli_sha256,
            "argv": [self.scrub(arg) for arg in argv or []],
            "option_reasons": reasons,
        }
        entry.update(fields)
        self.receipts.append(entry)
        print(f"{outcome} {self.args.expect} {row}", flush=True)
        return entry

    def new_datadir(self, name):
        self.node_count += 1
        datadir = self.args.workdir / f"{self.node_count:02d}-{name}"
        datadir.mkdir(mode=0o700)
        password = secrets.token_hex(24)
        conf = datadir / "scootercoin.conf"
        conf.write_text(f"rpcuser=pqmainsched\nrpcpassword={password}\n", encoding="utf-8")
        conf.chmod(0o600)
        return datadir, conf, f"pqmainsched:{password}"

    def base_argv(self, datadir, conf, rpc_port):
        return [str(self.daemon), f"-datadir={datadir}", f"-conf={conf}", "-server=1",
                "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={rpc_port}",
                "-onlynet=ipv4", "-disablewallet=1", "-persistmempool=0", "-par=1",
                "-printtoconsole=0"]


ISOLATED_NET = ["-dnsseed=0", "-discover=0", "-upnp=0", "-listenonion=0"]


def rpc_call(port, auth, method, params=None):
    body = json.dumps({"jsonrpc": "1.0", "id": "pqmainsched", "method": method,
                       "params": params or []})
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("POST", "/", body=body, headers={
            "Authorization": "Basic " + base64.b64encode(auth.encode()).decode(),
            "Content-Type": "application/json",
        })
        response = connection.getresponse()
        payload = json.loads(response.read().decode())
    finally:
        connection.close()
    if response.status != 200 or payload.get("error") is not None:
        raise RuntimeError(f"RPC {method} failed: HTTP {response.status}: {payload.get('error')}")
    return payload["result"]


def daemon_count():
    result = subprocess.run(["pgrep", "-xc", "scootercoind"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    return int(result.stdout.strip() or "0")


def enter_isolated_namespace():
    links = subprocess.check_output(["ip", "-o", "link", "show"], text=True).splitlines()
    if len(links) != 1 or ": lo:" not in links[0]:
        result = subprocess.run(["unshare", "-Urnpf", "--mount-proc", sys.executable,
                                 str(Path(__file__).resolve()), *sys.argv[1:]], check=False)
        sys.exit(result.returncode)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


def normalized_deployment(info):
    deployment = info["softforks"].get("pqmldsa")
    if deployment is None:
        # RPC hides deployments whose timeout predates 2009; the unit test pins
        # the hidden default {bit 3, start 0, timeout 0}.
        return {"active": False, "bip9": {"status": "defined", "start_time": 0, "timeout": 0},
                "rpc_entry_present": False}
    result = copy.deepcopy(deployment)
    result["rpc_entry_present"] = True
    return result


def check_deployment(rig, info):
    deployment = normalized_deployment(info)
    bip9 = deployment["bip9"]
    assert info["chain"] == "main" and info["blocks"] == 0, info
    assert info["bestblockhash"] == MAIN_GENESIS, info
    if rig.scheduled:
        assert deployment["rpc_entry_present"] is True, deployment
        assert (bip9["status"], bip9["start_time"], bip9["timeout"]) == \
            ("defined", MAIN_GENESIS_TIME, NO_TIMEOUT), deployment
    else:
        assert deployment["rpc_entry_present"] is False, deployment
        assert (bip9["status"], bip9["start_time"], bip9["timeout"]) == ("defined", 0, 0)
    assert deployment["active"] is False
    return deployment


def consensus_view(info):
    view = {key: copy.deepcopy(info[key]) for key in (
        "chain", "blocks", "headers", "bestblockhash", "difficulty", "mediantime",
        "moneysupply", "pruned", "chainwork", "softforks")}
    view["softforks"].pop("pqmldsa", None)
    return view


def network_view(network):
    return {key: network[key] for key in ("version", "protocolversion", "localservices",
                                          "relayfee", "incrementalfee")}


class Started:
    def __init__(self, process, argv, rpc_port, auth, datadir):
        self.process, self.argv, self.rpc_port, self.auth, self.datadir = \
            process, argv, rpc_port, auth, datadir

    def call(self, method, params=None):
        return rpc_call(self.rpc_port, self.auth, method, params)


def start(rig, name, extra, conf_extra=""):
    rig.isolation_check(f"before start {name}")
    datadir, conf, auth = rig.new_datadir(name)
    if conf_extra:
        with conf.open("a", encoding="utf-8") as stream:
            stream.write(conf_extra)
    rpc_port = rig.port()
    argv = rig.base_argv(datadir, conf, rpc_port) + extra
    with (datadir / "console.log").open("ab") as output:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if process.poll() is not None:
            console = (datadir / "console.log").read_text(errors="replace")
            raise AssertionError(f"{name} exited with {process.returncode}: {rig.scrub(console)}")
        try:
            rpc_call(rpc_port, auth, "getblockchaininfo")
            break
        except (OSError, RuntimeError):
            time.sleep(0.2)
    else:
        process.terminate()
        process.wait(timeout=30)
        raise AssertionError(f"{name} RPC did not become ready")
    rig.isolation_check(f"after start {name}")
    return Started(process, argv, rpc_port, auth, datadir)


def stop(rig, node):
    stopped = False
    if node.process.poll() is None:
        try:
            node.call("stop")
            stopped = True
        except (OSError, RuntimeError):
            node.process.terminate()
    try:
        code = node.process.wait(timeout=120)
    except subprocess.TimeoutExpired:
        node.process.kill()
        code = node.process.wait(timeout=10)
        stopped = False
    assert stopped and code == 0, (stopped, code)
    rig.isolation_check(f"after stop {node.datadir.name}")


def expect_refusal(rig, row, extra, expected_error, conf_extra=""):
    rig.isolation_check(f"before {row}")
    datadir, conf, _ = rig.new_datadir(row)
    if conf_extra:
        with conf.open("a", encoding="utf-8") as stream:
            stream.write(conf_extra)
    rpc_port = rig.port()
    argv = rig.base_argv(datadir, conf, rpc_port) + extra
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            timeout=120, check=False)
    output = result.stdout + result.stderr
    assert result.returncode == 1, (row, result.returncode, rig.scrub(output))
    assert expected_error in output, (row, rig.scrub(output))
    # Refused before any block index was created.
    assert not (datadir / "blocks").exists(), row
    assert daemon_count() == 0
    rig.isolation_check(f"after {row}")
    rig.receipt(row, "PASS", argv, exit_status=result.returncode,
                error=rig.scrub(output.strip())[-600:], height=None, bestblockhash=None,
                chainwork=None, pqmldsa="not started")


def chain_fields(info):
    return {"height": info["blocks"], "bestblockhash": info["bestblockhash"],
            "chainwork": info["chainwork"]}


def check_version_strings(rig, observations):
    versions = {}
    for chain, chain_arg in (("main", None), ("testnet", "-testnet"), ("regtest", "-regtest")):
        for role, executable in (("daemon", rig.daemon), ("cli", rig.cli)):
            argv = [str(executable)] + ([chain_arg] if chain_arg else []) + ["-version"]
            result = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
            assert result.returncode == 0, result.stderr
            expected = BASE_VERSION + ("-" + MARKER if rig.scheduled else "")
            assert expected in result.stdout, result.stdout
            assert (MARKER in result.stdout) == rig.scheduled, result.stdout
            assert "pqtestnetsched" not in result.stdout, result.stdout
            versions[f"{chain}-{role}"] = result.stdout
            rig.receipt(f"{chain}-{role}-version", "PASS", argv, height=None,
                        bestblockhash=None, chainwork=None, pqmldsa="not evaluated by -version")
    observations["versions"] = versions


def isolated_single(rig, extra_flag):
    """Connect-only to a loopback port nobody listens on: no peer can appear."""
    return extra_flag + ["-listen=0", f"-connect=127.0.0.1:{rig.port()}"] + ISOLATED_NET


def run_default(rig, observations):
    rig.receipt("testnet-runtime", "SKIP", [], reason=TESTNET_SKIP, height=None,
                bestblockhash=None, chainwork=None, pqmldsa="UNAVAILABLE_GENESIS_POW_DEFECT")
    # The runtime flag is unknown to a default build: rejected on the command line.
    expect_refusal(rig, "default-flag-on-command-line-rejected",
                   isolated_single(rig, ["-pqprivatemainparams"]), UNKNOWN_FLAG_ERROR)
    # In a config file it is ignored and cannot schedule anything.
    for row, conf_extra in (("default-runtime", ""),
                            ("default-flag-in-config-ignored", "pqprivatemainparams=1\n")):
        node = start(rig, row, isolated_single(rig, []), conf_extra)
        try:
            info = node.call("getblockchaininfo")
            network = node.call("getnetworkinfo")
            peers = node.call("getpeerinfo")
            assert peers == [], peers
            assert network["subversion"] == BASE_SUBVERSION, network
            assert network["version"] == 210000
            deployment = check_deployment(rig, info)
            if conf_extra:
                debug = (node.datadir / "debug.log").read_text(errors="replace")
                assert "Ignoring unknown configuration value pqprivatemainparams" in debug
                assert "pqprivatemainparams" not in debug.replace(
                    "Ignoring unknown configuration value pqprivatemainparams", ""), "flag had an effect"
            rig.receipt(row, "PASS", node.argv, **chain_fields(info), pqmldsa=deployment,
                        subversion=network["subversion"], peers=peers,
                        conf_extra=conf_extra.strip() or None)
            if not conf_extra:
                observations["runtime"] = {"info": info, "network": network}
        finally:
            stop(rig, node)


def run_scheduled(rig, observations):
    rig.receipt("testnet-runtime", "SKIP", [], reason=TESTNET_SKIP, height=None,
                bestblockhash=None, chainwork=None, pqmldsa="UNAVAILABLE_GENESIS_POW_DEFECT")
    flag = ["-pqprivatemainparams"]
    loop = f"-connect=127.0.0.1:{rig.port()}"
    refusals = [
        ("flagged-without-flag-refused", [loop, "-listen=0"] + ISOLATED_NET, NO_FLAG_ERROR),
        ("flagged-flag-zero-refused", ["-pqprivatemainparams=0", loop, "-listen=0"] + ISOLATED_NET,
         NO_FLAG_ERROR),
        ("flagged-nonloopback-connect-refused",
         flag + ["-connect=192.0.2.1:41999", "-listen=0"] + ISOLATED_NET, "-connect must be"),
        ("flagged-any-address-connect-refused",
         flag + ["-connect=0.0.0.0:41999", "-listen=0"] + ISOLATED_NET, "-connect must be"),
        ("flagged-missing-connect-refused", flag + ["-listen=0"] + ISOLATED_NET,
         "at least one -connect"),
        ("flagged-dnsseed-refused", flag + [loop, "-listen=0", "-dnsseed=1", "-discover=0",
                                            "-upnp=0", "-listenonion=0"], "-dnsseed=0 is required"),
        ("flagged-discover-refused", flag + [loop, "-listen=0", "-dnsseed=0", "-discover=1",
                                             "-upnp=0", "-listenonion=0"], "-discover=0 is required"),
        ("flagged-upnp-refused", flag + [loop, "-listen=0", "-dnsseed=0", "-discover=0",
                                         "-upnp=1", "-listenonion=0"], "-upnp=0 is required"),
        ("flagged-listenonion-refused", flag + [loop, "-listen=0", "-dnsseed=0", "-discover=0",
                                                "-upnp=0", "-listenonion=1"],
         "-listenonion=0 is required"),
        ("flagged-nonloopback-bind-refused",
         flag + [loop, "-listen=1", f"-bind=0.0.0.0:{rig.port()}"] + ISOLATED_NET, "-bind must be"),
        ("flagged-listen-without-bind-refused", flag + [loop, "-listen=1"] + ISOLATED_NET,
         "-listen=0 or a loopback -bind"),
        ("flagged-proxy-refused", flag + [loop, "-listen=0", "-proxy=127.0.0.1:41998"] + ISOLATED_NET,
         "-proxy is not allowed"),
        ("flagged-flag-on-regtest-refused", ["-regtest"] + flag + ["-listen=0", "-connect=0"]
         + ISOLATED_NET, "only valid with main-chain parameters"),
    ]
    for row, extra, error in refusals:
        expect_refusal(rig, row, extra, error)
    zmq_error = "is not allowed in the private main-parameter build"
    expect_refusal(rig, "flagged-zmqpub-command-line-refused",
                   flag + [loop, "-listen=0", "-zmqpubrawblock=tcp://192.0.2.1:41490"]
                   + ISOLATED_NET, "-zmqpubrawblock " + zmq_error)
    expect_refusal(rig, "flagged-zmqpub-config-refused",
                   flag + [loop, "-listen=0"] + ISOLATED_NET,
                   "-zmqpubhashtx " + zmq_error,
                   "zmqpubhashtx=tcp://192.0.2.1:41491\n")

    # Two flagged nodes, each listening on loopback and connect-only to the other.
    p2p = [rig.port(), rig.port()]
    nodes = []
    try:
        for index, name in enumerate(("scheduled-a", "scheduled-b")):
            extra = flag + ["-listen=1", f"-bind=127.0.0.1:{p2p[index]}", f"-port={p2p[index]}",
                            f"-connect=127.0.0.1:{p2p[1 - index]}"] + ISOLATED_NET
            nodes.append(start(rig, name, extra))
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            peers = [node.call("getpeerinfo") for node in nodes]
            # Every connection, in both directions, has completed its handshake.
            if all(peer_list and all(peer.get("subver") for peer in peer_list)
                   for peer_list in peers):
                break
            time.sleep(0.5)
        else:
            raise AssertionError("flagged nodes did not exchange version messages")
        for index, node in enumerate(nodes):
            info = node.call("getblockchaininfo")
            network = node.call("getnetworkinfo")
            peer_list = node.call("getpeerinfo")
            assert peer_list, peer_list
            for peer in peer_list:
                host = peer["addr"].rsplit(":", 1)[0]
                assert host == "127.0.0.1", peer["addr"]
                assert peer["subver"] == SCHEDULED_SUBVERSION, peer
                # Only the intended private peer: outbound to its port, or
                # inbound on this node's own loopback bind.
                if peer["inbound"]:
                    assert peer["addrbind"] == f"127.0.0.1:{p2p[index]}", peer
                else:
                    assert peer["addr"] == f"127.0.0.1:{p2p[1 - index]}", peer
            assert network["subversion"] == SCHEDULED_SUBVERSION, network
            assert network["version"] == 210000
            assert network["localaddresses"] == [], network
            deployment = check_deployment(rig, info)
            rig.receipt(f"scheduled-runtime-{'ab'[index]}", "PASS", node.argv, **chain_fields(info),
                        pqmldsa=deployment, subversion=network["subversion"],
                        p2p_user_agents=[{"addr": peer["addr"], "subver": peer["subver"],
                                          "inbound": peer["inbound"]} for peer in peer_list])
            if index == 0:
                observations["runtime"] = {"info": info, "network": network}
    finally:
        for node in nodes:
            stop(rig, node)


def compare_with_baseline(rig, observations):
    baseline = json.loads(rig.args.baseline.read_text(encoding="utf-8"))
    assert baseline["expectation"] == "default"
    default_info = baseline["runtime"]["info"]
    scheduled_info = observations["runtime"]["info"]
    assert consensus_view(scheduled_info) == consensus_view(default_info), \
        (consensus_view(scheduled_info), consensus_view(default_info))
    assert network_view(observations["runtime"]["network"]) == \
        network_view(baseline["runtime"]["network"])
    for key, scheduled_version in observations["versions"].items():
        assert scheduled_version.replace("-" + MARKER, "") == baseline["versions"][key], key
    rig.receipt("cross-build-comparison", "PASS", [],
                note="consensus view equal apart from pqmldsa; version text equal apart from marker",
                **chain_fields(scheduled_info),
                pqmldsa={"default": normalized_deployment(default_info),
                         "scheduled": normalized_deployment(scheduled_info)})


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--daemon", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--expect", required=True, choices=("default", "scheduled"))
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--workdir", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--port-base", type=int, default=41000)
    args = parser.parse_args()
    assert re.fullmatch(r"[0-9a-f]{40}", args.source_commit)
    assert PORT_MIN <= args.port_base <= PORT_MAX - 64
    if args.expect == "scheduled":
        assert args.baseline is not None, "scheduled comparison requires --baseline"
    assert not args.workdir.exists(), "workdir must be fresh"
    assert not str(args.workdir.resolve()).startswith("/mnt/"), "workdir must not be under /mnt"
    args.workdir.mkdir(mode=0o700, parents=True)
    args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    assert daemon_count() == 0
    rig = Rig(args)
    rig.isolation_check("start")
    observations = {"expectation": args.expect, "source_commit": args.source_commit,
                    "daemon_sha256": rig.daemon_sha256, "cli_sha256": rig.cli_sha256}
    failure = None
    try:
        check_version_strings(rig, observations)
        if rig.scheduled:
            run_scheduled(rig, observations)
            compare_with_baseline(rig, observations)
        else:
            run_default(rig, observations)
        rig.isolation_check("end")
        assert daemon_count() == 0
    except Exception as error:  # every failure is recorded as a FAIL receipt
        failure = error
        rig.receipt("failure", "FAIL", [], error=rig.scrub(repr(error))[:4000])
    with args.evidence_dir.joinpath("receipts.jsonl").open("x", encoding="utf-8") as stream:
        for receipt in rig.receipts:
            stream.write(json.dumps(receipt, sort_keys=True) + "\n")
        stream.write(json.dumps({"row": "isolation", "outcome": "FAIL" if failure else "PASS",
                                 "snapshots": rig.isolation}, sort_keys=True) + "\n")
    if failure is not None:
        print(f"FAIL {args.expect}: {rig.scrub(repr(failure))[:2000]}", flush=True)
        return 1
    args.output.write_text(json.dumps(observations, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    passed = sum(1 for receipt in rig.receipts if receipt["outcome"] == "PASS")
    print(f"PASS {args.expect}: {passed} rows, {len(rig.isolation)} isolation snapshots, "
          "1 explicit testnet runtime skip", flush=True)
    return 0


if __name__ == "__main__":
    enter_isolated_namespace()
    sys.exit(main())
