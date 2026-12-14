#!/usr/bin/env python3
# Shared R-node startup and receipt helpers for the isolated mixed-node suites.
"""Add the released Windows v0.20.1 daemon as an R node in the PQ harness."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pos_softfork_test as base  # noqa: E402


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def wine_version():
    root = Path(os.environ["PQ_OLD_WINE_ROOT"]).resolve()
    result = subprocess.run([str(root / "usr/lib/wine/wine64"), "--version"],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            timeout=30, check=True)
    return result.stdout.strip()


def receipt(role, binary, **extra):
    """Return one JSON-serializable node receipt; no local path is persisted."""
    row = {"role": role, "binary_sha256": sha256(binary), **extra}
    if role == "R":
        release = Path(os.environ["PQ_OLD_RELEASE_ROOT"]).resolve()
        daemon_hash = sha256(release / "scootercoind.exe")
        cli_hash = sha256(release / "scootercoin-cli.exe")
        if (os.environ["PQ_OLD_ASSET_SHA256"] != "266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9"
                or daemon_hash != "7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc"
                or cli_hash != "e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344"):
            raise RuntimeError("R release asset or executable hash does not match v0.20.1")
        row["binary_sha256"] = daemon_hash
        row.update({
            "asset": "scootercoin-0.20.1-win64.zip",
            "asset_sha256": os.environ["PQ_OLD_ASSET_SHA256"],
            "daemon_exe_sha256": daemon_hash,
            "cli_exe_sha256": cli_hash,
            "source_commit": "82ff8754c25d549ad866a3bcbe9116f93919ea76",
            "wine_version": wine_version(),
        })
    return row


def enable_pq_wallet(node, moment):
    """Idempotently opt in a P wallet, then prove the enabled state explicitly."""
    if base.rpc(node, "getwalletinfo", quiet=True).get("pq_enabled") is not True:
        try:
            base.rpc(node, "enablepqwallet", "enable-pq-wallet", quiet=True)
        except base.RPCError as error:
            if "already enabled" not in error.message.lower():
                raise
    info = base.rpc(node, "getwalletinfo")
    label = f"{moment}: {node} wallet is PQ-enabled before PQ operations"
    base.check(label, info.get("pq_enabled") is True, repr(info.get("pq_enabled")))
    if info.get("pq_enabled") is not True:
        raise RuntimeError(label)
    base.log(f"OPT-IN {moment}: {node} pq_enabled=true")


def write_receipt(row):
    path = base.RUN / "receipts.jsonl"
    with path.open("a") as stream:
        stream.write(json.dumps(row, sort_keys=True) + "\n")
    base.log("RECEIPT " + json.dumps(row, sort_keys=True))


def start(node="R", ordinal=7, restart=False, staking=False, extra_args=()):
    """Start R with the same RPC and loopback contract as the Linux nodes."""
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700, exist_ok=restart)
    (datadir / "regtest" / "wallets").mkdir(mode=0o700, parents=True, exist_ok=True)
    daemon = Path(os.environ["PQ_OLD_DAEMON"]).resolve()
    cli = Path(os.environ.get("PQ_OLD_CLI") or os.environ["PQ_P_CLI"]).resolve()
    cfg = {"bin": daemon, "cli": cli, "p2p": 29700 + ordinal,
           "rpc": 29720 + ordinal, "password": secrets.token_hex(24),
           "now": base.last_time, "label": "R"}
    base.NODES[node] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(daemon), f"-datadir={datadir}", f"-conf={conf}", "-regtest", "-server=1",
        "-listen=1", "-dnsseed=0", "-discover=0", "-upnp=0", "-listenonion=0",
        "-onlynet=ipv4", "-keypool=6", f"-bind=127.0.0.1:{cfg['p2p']}",
        f"-port={cfg['p2p']}", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
        f"-rpcport={cfg['rpc']}", "-par=1", "-txindex=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", f"-staking={int(staking)}",
        "-wallet=", "-fallbackfee=0.0001", "-debug=net", "-debug=validation",
        "-debug=mempool", "-debug=mempoolrej", "-debug=coinstake",
    ]
    if staking:
        args.append("-walletbroadcast=0")
    args.extend(extra_args)
    base.log(f"START {node} kind=R loopback p2p={cfg['p2p']} rpc={cfg['rpc']} staking={int(staking)}")
    with (datadir / "console.log").open("ab") as output:
        base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs[node].poll() is not None:
            raise RuntimeError(f"{node} exited before RPC readiness with {base.procs[node].returncode}")
        try:
            base.rpc(node, "getwalletinfo", quiet=True)
            return True
        except (OSError, base.RPCError):
            return False

    if not base.wait_for(f"{node} wallet RPC", ready, laps=240, pause=0.25):
        raise RuntimeError(f"{node} wallet RPC did not become ready")
    base.check(f"{node} released wallet RPC ready", True)


def shutdown_wine():
    """After RPC stop, terminate helper services belonging only to this prefix."""
    root = Path(os.environ["PQ_OLD_WINE_ROOT"]).resolve()
    env = os.environ.copy()
    env["WINEPREFIX"] = str(Path(os.environ["PQ_OLD_WINEPREFIX"]).resolve())
    env["WINEDEBUG"] = "-all"
    env["WINEDLLOVERRIDES"] = "mscoree,mshtml=;winemenubuilder.exe=d"
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    subprocess.run([str(root / "usr/lib/wine/wineserver64"), "-k"], env=env,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=30, check=False)
    result = subprocess.run(["pgrep", "-a", "wine"], capture_output=True, text=True, check=False)
    count = len(result.stdout.splitlines()) if result.returncode == 0 else 0
    base.check("no Wine processes remain after RPC shutdown", count == 0, result.stdout.strip())
    return count
