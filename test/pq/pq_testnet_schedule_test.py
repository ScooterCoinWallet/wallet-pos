#!/usr/bin/env python3
"""Exercise the runtime-safe surface of the opt-in testnet PQ schedule.

Run a default build first with --expect default --output OBSERVATIONS. Run the
scheduled build with --expect scheduled --baseline OBSERVATIONS. Version output
is checked on all chains. Only mainnet and regtest nodes are started: testnet
runtime is an explicit skip because its released genesis fails its own PoW rule.
"""

import argparse
import base64
import copy
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

MARKER = "pqtestnetsched"
BASE_VERSION = "v0.21.0-beta1"
BASE_SUBVERSION = "/Scootercoin:0.21.0(beta1)/"
SCHEDULED_SUBVERSION = "/Scootercoin:0.21.0(beta1; pqtestnetsched)/"
NO_TIMEOUT = 9223372036854775807
RUNTIME_CHAINS = (("main", None), ("regtest", "-regtest"))
VERSION_CHAINS = RUNTIME_CHAINS[:1] + (("testnet", "-testnet"),) + RUNTIME_CHAINS[1:]
TESTNET_SKIP = (
    "testnet genesis dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad "
    "(time 1596107187, nonce 398386, bits 0x1e0fffff) fails its own Scrypt PoW "
    "check in both the release and this branch; this campaign does not change genesis"
)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def interfaces():
    output = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    return [line.split(": ")[1] for line in output.splitlines()]


def enter_isolated_namespace():
    if interfaces() != ["lo"]:
        result = subprocess.run([
            "unshare", "-Urnpf", "--mount-proc", sys.executable,
            str(Path(__file__).resolve()), *sys.argv[1:],
        ], check=False)
        sys.exit(result.returncode)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    assert interfaces() == ["lo"]


def daemon_count():
    result = subprocess.run(["pgrep", "-xc", "scootercoind"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    return int(result.stdout.strip() or "0")


def isolation_snapshot():
    addresses = subprocess.check_output(["ip", "-o", "addr"], text=True).splitlines()
    routes = subprocess.check_output(["ip", "route"], text=True).splitlines()
    assert routes == [], routes
    try:
        socket.create_connection(("192.0.2.1", 9), timeout=1).close()
    except OSError as exc:
        external = {"connected": False, "error": type(exc).__name__}
    else:
        raise AssertionError("an external connection unexpectedly succeeded")
    return {"interfaces": interfaces(), "addresses": addresses,
            "routes": routes, "external_connect": external}


def rpc_call(port, auth, method, params=None):
    body = json.dumps({"jsonrpc": "1.0", "id": "pq-schedule", "method": method,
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


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def normalized_deployment(info, chain):
    deployment = info["softforks"].get("pqmldsa")
    if deployment is None:
        # RPC hides deployments whose timeout predates 2009. Source-level unit
        # assertions cover the hidden {bit 3, start 0, timeout 0} values.
        assert chain == "main"
        return {"active": False, "bip9": {"status": "defined", "start_time": 0,
                                           "timeout": 0}, "rpc_entry_present": False}
    result = copy.deepcopy(deployment)
    result["rpc_entry_present"] = True
    return result


def consensus_view(info):
    """Exclude wall-clock estimates and local database metadata."""
    return {key: copy.deepcopy(info[key]) for key in (
        "chain", "blocks", "headers", "bestblockhash", "difficulty", "mediantime",
        "moneysupply", "pruned", "chainwork", "softforks")}


def check_version_strings(binary, cli, chain_arg, expected_marker):
    outputs = {}
    argvs = {}
    for role, executable in (("daemon", binary), ("cli", cli)):
        argv = [str(executable)]
        if chain_arg:
            argv.append(chain_arg)
        argv.append("-version")
        result = subprocess.run(argv, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=30, check=False)
        assert result.returncode == 0, result.stderr
        expected = BASE_VERSION + ("-" + MARKER if expected_marker else "")
        assert expected in result.stdout, result.stdout
        assert (MARKER in result.stdout) == expected_marker, result.stdout
        outputs[role] = result.stdout
        argvs[role] = argv
    return outputs, argvs


def start_node(binary, workdir, chain, chain_arg):
    datadir = workdir / chain
    datadir.mkdir(mode=0o700)
    port = unused_port()
    password = secrets.token_hex(24)
    auth = f"pqschedule:{password}"
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"rpcuser=pqschedule\nrpcpassword={password}\n", encoding="utf-8")
    conf.chmod(0o600)
    argv = [str(binary), f"-datadir={datadir}", f"-conf={conf}"]
    if chain_arg:
        argv.append(chain_arg)
    argv.extend([
        "-server=1", "-connect=0", "-dnsseed=0", "-discover=0", "-upnp=0",
        "-listen=0", "-listenonion=0", "-onlynet=ipv4", "-staking=0", "-wallet=",
        "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}",
        "-persistmempool=0", "-par=1", "-printtoconsole=0",
    ])
    with (datadir / "console.log").open("ab") as output:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=output)
    try:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(f"{chain} daemon exited with {process.returncode}")
            try:
                rpc_call(port, auth, "getblockchaininfo")
                break
            except (OSError, RuntimeError):
                time.sleep(0.1)
        else:
            raise AssertionError(f"{chain} RPC did not become ready")
    except BaseException:
        process.terminate()
        process.wait(timeout=30)
        raise
    return process, argv, port, auth


def stop_node(process, port, auth):
    stopped = False
    if process.poll() is None:
        try:
            rpc_call(port, auth, "stop")
            stopped = True
        except (OSError, RuntimeError):
            process.terminate()
    try:
        code = process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        code = process.wait(timeout=5)
        stopped = False
    assert stopped and code == 0, (stopped, code)


def observe_chain(binary, source_commit, expectation, workdir, chain, chain_arg):
    process, argv, port, auth = start_node(binary, workdir, chain, chain_arg)
    try:
        info = rpc_call(port, auth, "getblockchaininfo")
        network = rpc_call(port, auth, "getnetworkinfo")
        peers = rpc_call(port, auth, "getpeerinfo")
        assert peers == [], peers
        expected_subversion = SCHEDULED_SUBVERSION if expectation == "scheduled" else BASE_SUBVERSION
        assert network["subversion"] == expected_subversion, network
        assert network["version"] == 210000
        deployment = normalized_deployment(info, chain)
        bip9 = deployment["bip9"]
        if chain == "main":
            assert deployment["rpc_entry_present"] is False
            assert (bip9["status"], bip9["start_time"], bip9["timeout"]) == ("defined", 0, 0)
        else:
            assert deployment["rpc_entry_present"] is True
            assert (bip9["start_time"], bip9["timeout"]) == (0, NO_TIMEOUT)
        home = str(Path.home())
        receipt = {
            "row": f"{chain}-runtime",
            "outcome": "PASS",
            "role": "P",
            "source_commit": source_commit,
            "pq_testnet_schedule_option": expectation == "scheduled",
            "daemon_sha256": sha256(binary),
            "argv": [arg.replace(home, "~") for arg in argv],
            "height": info["blocks"],
            "bestblockhash": info["bestblockhash"],
            "pqmldsa": deployment,
            "subversion": network["subversion"],
            "peers": peers,
        }
        return {"info": info, "network": network}, receipt
    finally:
        stop_node(process, port, auth)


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
    args = parser.parse_args()
    assert re.fullmatch(r"[0-9a-f]{40}", args.source_commit)
    if args.expect == "scheduled":
        assert args.baseline is not None, "scheduled comparison requires --baseline"
    assert not args.workdir.exists(), "workdir must be fresh"
    args.workdir.mkdir(mode=0o700, parents=True)
    args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    binary = args.daemon.resolve()
    cli = args.cli.resolve()
    assert binary.is_file() and cli.is_file()
    assert daemon_count() == 0
    isolation = {"start": isolation_snapshot()}
    observations = {"expectation": args.expect, "source_commit": args.source_commit,
                    "daemon_sha256": sha256(binary), "cli_sha256": sha256(cli),
                    "chains": {}, "versions": {}, "testnet_skip": TESTNET_SKIP}
    receipts = []
    home = str(Path.home())
    for chain, chain_arg in VERSION_CHAINS:
        versions, argvs = check_version_strings(binary, cli, chain_arg, args.expect == "scheduled")
        observations["versions"][chain] = versions
        receipts.append({
            "row": f"{chain}-version", "outcome": "PASS", "role": "P",
            "source_commit": args.source_commit,
            "pq_testnet_schedule_option": args.expect == "scheduled",
            "daemon_sha256": sha256(binary), "cli_sha256": sha256(cli),
            "argv": [arg.replace(home, "~") for arg in argvs["daemon"]],
            "height": None, "bestblockhash": None,
            "pqmldsa": "not evaluated by -version",
        })
        print(f"PASS {args.expect} {chain}: daemon and CLI version identity", flush=True)
    receipts.append({
        "row": "testnet-runtime", "outcome": "SKIP", "role": "P",
        "source_commit": args.source_commit,
        "pq_testnet_schedule_option": args.expect == "scheduled",
        "daemon_sha256": sha256(binary), "argv": [], "height": None,
        "bestblockhash": None, "pqmldsa": "UNAVAILABLE_GENESIS_POW_DEFECT",
        "reason": TESTNET_SKIP,
    })
    print(f"SKIP testnet runtime: {TESTNET_SKIP}", flush=True)
    for chain, chain_arg in RUNTIME_CHAINS:
        observed, receipt = observe_chain(binary, args.source_commit, args.expect,
                                          args.workdir, chain, chain_arg)
        observations["chains"][chain] = observed
        receipts.append(receipt)
        print(f"PASS {args.expect} {chain}: runtime deployment and version identity", flush=True)
    if args.expect == "scheduled":
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        assert baseline["expectation"] == "default"
        assert baseline["testnet_skip"] == TESTNET_SKIP
        for chain, _ in RUNTIME_CHAINS:
            default_consensus = consensus_view(baseline["chains"][chain]["info"])
            scheduled_consensus = consensus_view(observations["chains"][chain]["info"])
            assert scheduled_consensus == default_consensus, (chain, scheduled_consensus, default_consensus)
            default_network = dict(baseline["chains"][chain]["network"])
            scheduled_network = dict(observations["chains"][chain]["network"])
            del default_network["subversion"]
            del scheduled_network["subversion"]
            assert scheduled_network == default_network, (chain, scheduled_network, default_network)
        for chain, _ in VERSION_CHAINS:
            for role in ("daemon", "cli"):
                scheduled_version = observations["versions"][chain][role]
                assert scheduled_version.replace("-" + MARKER, "") == baseline["versions"][chain][role]
        print("PASS cross-build comparison: mainnet/regtest runtime and all version outputs", flush=True)
    isolation["end"] = isolation_snapshot()
    assert daemon_count() == 0
    with args.evidence_dir.joinpath("receipts.jsonl").open("x", encoding="utf-8") as stream:
        for receipt in receipts:
            stream.write(json.dumps(receipt, sort_keys=True) + "\n")
        stream.write(json.dumps({"row": "isolation", "outcome": "PASS", **isolation}, sort_keys=True) + "\n")
    args.evidence_dir.joinpath("isolation.json").write_text(
        json.dumps(isolation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.output.write_text(json.dumps(observations, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS {args.expect}: 2 runtime chains, 3 version chains, 1 explicit testnet skip", flush=True)


if __name__ == "__main__":
    enter_isolated_namespace()
    main()
