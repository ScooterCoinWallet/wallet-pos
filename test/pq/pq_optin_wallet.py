#!/usr/bin/env python3
# Run in an isolated loopback-only namespace with the environment run.sh exports for the wallet suites:
#   PQ_WORKDIR=WORK python3 -B -u pq_optin_wallet.py run-01 --profile mldsa65
"""PQ is an explicit per-wallet opt-in, off by default; enabling it moves no funds.

B1  A new or existing wallet has PQ disabled. Every PQ wallet function refuses
    with a message that names how to enable it: getnewpqaddress, migratetopq,
    spendpqoutput, importing PQ keys, and pq_inputs "only"/"allow" on
    sendtoaddress, sendmany, fundrawtransaction and walletcreatefundedpsbt.
    enablepqwallet requires the exact confirmation string and explains the
    consequences; createwallet pq_enabled=true enables a new wallet. The choice
    survives a restart; a restart never enables PQ by itself.
B2  Enabling PQ creates no transaction, spends nothing and changes no output:
    balances, listunspent, the transaction list, the mempool and the chain are
    identical before and after. A wallet created by the unpatched U node is
    opened by this build without any change and stays loadable by U; U refuses
    a wallet that enabled PQ ("requires newer version").

This module also holds the small node harness shared by the pq_optin_* tests.
Synthetic regtest keys and values only.
"""

import argparse
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq

base = pq.base
rpc = pq.rpc
log = pq.log
check = base.check
require = pq.require
COIN = pq.COIN

VB_ALWAYS = "pqmldsa:-1:-1"
VB_DEFINED = f"pqmldsa:1:{pq.MAX_TIME}"
RPC_WALLET_ERROR = -4
RPC_INVALID_PARAMETER = -8
CONFIRM = "enable-pq-wallet"
DISABLED = "PQ is not enabled for this wallet"
ENABLE_HINT = "enablepqwallet"
WARNING_0201 = "0.20.1 and older versions refuse to open it"
REFUSAL = ("Refusing to create a PQ output before the PQ deployment is ACTIVE: "
           "such an output is anyone-can-spend at consensus level")
NOTHING_SENT = "no transaction was created or sent"


# ---------------------------------------------------------------- shared harness

def start(node, port, vbparams, extra=(), kind="P"):
    """Start a P (or unpatched U) node on loopback only, with the default wallet loaded."""
    datadir = base.RUN / node
    datadir.mkdir(mode=0o700, exist_ok=True)
    (datadir / "regtest" / "wallets").mkdir(mode=0o700, parents=True, exist_ok=True)
    cfg = {"bin": pq.daemon_for(kind), "cli": pq.cli_for(kind),
           "p2p": port, "rpc": port + 10, "password": secrets.token_hex(24),
           "now": base.last_time, "label": kind}
    pq.NODES[node] = cfg
    conf = datadir / "scootercoin.conf"
    conf.write_text(f"regtest=1\n[regtest]\nrpcuser=poc\nrpcpassword={cfg['password']}\n")
    conf.chmod(0o600)
    args = [
        str(cfg["bin"]), f"-datadir={datadir}", "-regtest", "-server=1", "-listen=1",
        "-dnsseed=0", "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-keypool=6",
        "-rpcallowip=127.0.0.1", "-rpcbind=127.0.0.1", f"-rpcport={cfg['rpc']}",
        f"-bind=127.0.0.1:{port}", f"-port={port}", "-par=1", "-persistmempool=0",
        "-printtoconsole=0", f"-mocktime={base.last_time}", "-staking=0",
        "-wallet=", "-fallbackfee=0.0001", "-debug=validation", "-debug=mempool",
        *([f"-vbparams={vbparams}", f"-pqprofile={pq.PROFILE_NAME}"] if kind == "P" else []), *extra,
    ]
    log(f"START {node} {kind} loopback p2p={port} rpc={cfg['rpc']} vbparams={vbparams if kind == 'P' else 'none'}")
    with (datadir / "console.log").open("ab") as output:
        base.procs[node] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def ready():
        if base.procs[node].poll() is not None:
            raise RuntimeError(f"{node} exited before RPC readiness with {base.procs[node].returncode}")
        try:
            # listwallets also answers when several wallets are loaded.
            return bool(rpc(node, "listwallets", quiet=True))
        except (OSError, base.RPCError):
            return False

    require(f"{node} wallet RPC ready", base.wait_for("wallet RPC", ready, laps=240, pause=0.25))


def stop(node):
    process = base.procs[node]
    stopped = False
    if process.poll() is None:
        try:
            rpc(node, "stop", quiet=True)
            log(f"STOP {node} RPC exit=0")
            stopped = True
        except (OSError, base.RPCError):
            log(f"STOP {node} RPC exit=1")
            process.terminate()
    try:
        code = process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        code = process.wait(timeout=5)
    del base.procs[node]
    pq.NODES.pop(node, None)
    check(f"{node} stopped by RPC and exited", stopped and code == 0, f"process exit={code}")


def wallet_rpc(node, wallet, method, *params):
    """Call one named wallet over the /wallet/<name> endpoint."""
    import base64
    import http.client
    from urllib.parse import quote
    cfg = pq.NODES[node]
    conn = http.client.HTTPConnection("127.0.0.1", cfg["rpc"], timeout=120)
    auth = base64.b64encode(f"poc:{cfg['password']}".encode()).decode()
    body = json.dumps({"jsonrpc": "1.0", "id": method, "method": method, "params": list(params)})
    conn.request("POST", "/wallet/" + quote(wallet, safe=""), body,
                 {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    response = json.loads(conn.getresponse().read().decode())
    conn.close()
    if response.get("error"):
        raise base.RPCError(response["error"])
    return response["result"]


def call(node, method, *params, wallet=None):
    if wallet is None:
        return rpc(node, method, *params, quiet=True)
    return wallet_rpc(node, wallet, method, *params)


def refuses(node, label, method, *params, code, texts, wallet=None):
    """One CHECK: the call fails with the code and every expected text fragment."""
    try:
        result = call(node, method, *params, wallet=wallet)
        check(f"{node} {label}: {method} refuses", False, f"unexpected success {str(result)[:160]}")
        return None
    except base.RPCError as error:
        log(f"  rpc {node} {method} -> error code={error.code} message={error.message!r}")
        ok = error.code == code and all(text in error.message for text in texts)
        check(f"{node} {label}: {method} refuses (code {code})", ok, f"code={error.code} message={error.message!r}")
        return error.message


def succeeds(node, label, method, *params, wallet=None):
    try:
        result = call(node, method, *params, wallet=wallet)
        check(f"{node} {label}: {method} succeeds", True)
        return result
    except base.RPCError as error:
        check(f"{node} {label}: {method} succeeds", False, f"code={error.code} message={error.message!r}")
        return None


def loopback_and_peers(when, nodes):
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    names = [line.split(": ")[1] for line in interfaces.splitlines()]
    check(f"{when}: network namespace has only loopback", names == ["lo"], repr(names))
    for node in nodes:
        peers = rpc(node, "getpeerinfo")
        check(f"{when}: {node} peers are loopback only",
              all(peer["addr"].startswith("127.0.0.1:") for peer in peers),
              repr([peer["addr"] for peer in peers]))


def mine(node, count, address=None):
    address = address or rpc(node, "getnewaddress", "", "legacy")
    return rpc(node, "generatetoaddress", count, address)


def wallet_state(node, wallet=None):
    """Everything B2 requires to be unchanged by enabling PQ."""
    balances = call(node, "getbalances", wallet=wallet)
    balances = {key: value for key, value in balances.items() if key != "pq_enabled"}
    info = call(node, "getwalletinfo", wallet=wallet)
    unspent = sorted(call(node, "listunspent", 0, 9999999, wallet=wallet), key=lambda u: (u["txid"], u["vout"]))
    transactions = call(node, "listtransactions", "*", 1000, 0, True, wallet=wallet)
    return {
        "balances": balances,
        "balance": info["balance"],
        "txcount": info["txcount"],
        "keypoolsize": info["keypoolsize"],
        "listunspent": unspent,
        "listtransactions": transactions,
        "mempool": rpc(node, "getrawmempool"),
        "blocks": rpc(node, "getblockcount"),
        "tip": rpc(node, "getbestblockhash"),
    }


def run(main, description):
    """Common entry point: fresh run directory, harness log, cleanup and summary."""
    parser = argparse.ArgumentParser(allow_abbrev=False, description=description)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")

    def on_timeout(signum, frame):
        raise TimeoutError(f"run interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, on_timeout)
    workdir = Path(os.environ.get("PQ_WORKDIR", pq.HERE)).resolve()
    base.RUN = workdir / "run" / args.run_id
    base.RUN.mkdir(mode=0o700, parents=True)
    status = 1
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
            require("network namespace has only loopback",
                    [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
            pq.NODES.clear()
            base.last_time = int(time.time()) // 16 * 16
            main()
            status = 0
        except Exception:
            log(traceback.format_exc())
        finally:
            for name in list(base.procs):
                stop(name)
            status |= not all(ok for _, ok in base.results)
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    return status


# ---------------------------------------------------------------- B1 / B2

def disabled_refusals(node, wallet, classical, funded):
    """B1: every PQ wallet function refuses while PQ is disabled, naming how to enable it."""
    texts = (DISABLED, ENABLE_HINT)
    refuses(node, "disabled", "getnewpqaddress", code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
    refuses(node, "disabled", "migratetopq", {"dry_run": True}, code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
    refuses(node, "disabled", "spendpqoutput", "11" * 32, 0, classical, 0.001,
            code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
    for mode in ("only", "allow"):
        refuses(node, f"disabled pq_inputs={mode}", "sendtoaddress", classical, 1, "", "", False, False,
                None, "UNSET", False, mode, code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
        refuses(node, f"disabled pq_inputs={mode}", "sendmany", "", {classical: 1}, 1, "", [], False,
                None, "UNSET", mode, code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
        raw = rpc(node, "createrawtransaction", [], {classical: 1})
        refuses(node, f"disabled pq_inputs={mode}", "fundrawtransaction", raw, {"pq_inputs": mode},
                code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
        refuses(node, f"disabled pq_inputs={mode}", "walletcreatefundedpsbt", [], {classical: 1}, 0,
                {"pq_inputs": mode}, code=RPC_WALLET_ERROR, texts=texts, wallet=wallet)
    if funded:
        # The default "exclude" stays available: a classical funding still works.
        raw = rpc(node, "createrawtransaction", [], {classical: 1})
        result = succeeds(node, "disabled pq_inputs=exclude", "fundrawtransaction", raw, {"pq_inputs": "exclude"},
                          wallet=wallet)
        check(f"{node} pq_inputs=exclude funding is classical", result is not None and not result["pq_class"],
              repr(result and {k: result[k] for k in ("pq_class", "fee_lane")}))
    # planpqmigration is read-only and creates no key, so it stays available.
    plan = succeeds(node, "disabled read-only plan", "planpqmigration", wallet=wallet)
    check(f"{node} planpqmigration is side-effect free", plan is not None and plan["side_effect_free"])


def comparable(state, fields_of=None):
    """wallet_state() limited to what an older version reports.

    Entries are projected onto the keys the older version shows (this branch adds
    informational fields such as exposure_warning). The keypool is refilled to
    -keypool on every wallet load by every version, so only its bound is kept."""
    state = dict(state)
    state["balances"] = {key: state["balances"][key] for key in ("mine", "watchonly") if key in state["balances"]}
    state["keypoolsize"] = state["keypoolsize"] <= 6
    if fields_of is not None:
        for key in ("listunspent", "listtransactions"):
            if len(state[key]) == len(fields_of[key]):  # a length change stays visible as a mismatch
                state[key] = [{k: v for k, v in entry.items() if k in old}
                              for entry, old in zip(state[key], fields_of[key])]
    return state


def old_wallet_phase():
    """B2 for an existing wallet: a wallet created by the unpatched U node is opened by
    this build without any change, stays loadable by U afterwards, and U refuses a
    wallet that enabled PQ (mandatory flag)."""
    if not pq.daemon_for("U").is_file():
        check("old wallet phase: unpatched U daemon available", False, str(pq.daemon_for("U")))
        return
    start("O", 29541, None, kind="U")
    loopback_and_peers("old wallet: U started", ("O",))
    check("old wallet: U has no PQ RPC", "enablepqwallet" not in rpc("O", "help"))
    mine("O", 105)
    rpc("O", "sendtoaddress", rpc("O", "getnewaddress", "", "bech32"), 3)
    mine("O", 1)
    rpc("O", "createwallet", "later")
    created_by_u = comparable(wallet_state("O", ""))
    later_by_u = comparable(wallet_state("O", "later"))
    stop("O")

    start("O", 29541, VB_DEFINED, extra=("-wallet=later",))
    check("old wallet: this build opens the U wallet with PQ disabled",
          wallet_rpc("O", "", "getwalletinfo")["pq_enabled"] is False and
          wallet_rpc("O", "later", "getwalletinfo")["pq_enabled"] is False)
    opened = comparable(wallet_state("O", ""), created_by_u)
    (base.RUN / "old-wallet-by-u.json").write_text(json.dumps(created_by_u, sort_keys=True, indent=1))
    (base.RUN / "old-wallet-opened.json").write_text(json.dumps(opened, sort_keys=True, indent=1))
    for key in created_by_u:
        same = json.dumps(created_by_u[key], sort_keys=True) == json.dumps(opened[key], sort_keys=True)
        check(f"old wallet: starting this build left {key} unchanged", same,
              "" if same else f"U={json.dumps(created_by_u[key])[:240]} now={json.dumps(opened[key])[:240]}")
    check("old wallet: second U wallet unchanged",
          json.dumps(later_by_u, sort_keys=True) ==
          json.dumps(comparable(wallet_state("O", "later"), later_by_u), sort_keys=True))
    succeeds("O", "old wallet", "enablepqwallet", CONFIRM, wallet="later")
    stop("O")

    start("O", 29541, None, kind="U")
    reopened = comparable(wallet_state("O"))
    (base.RUN / "old-wallet-reopened-by-u.json").write_text(json.dumps(reopened, sort_keys=True, indent=1))
    check("old wallet: U reopens the wallet this build used (PQ never enabled), unchanged",
          json.dumps(created_by_u, sort_keys=True) == json.dumps(reopened, sort_keys=True))
    message = refuses("O", "old wallet", "loadwallet", "later", code=RPC_WALLET_ERROR,
                      texts=("requires newer version",))
    log(f"U refusal of the PQ-enabled wallet: {message!r}")
    check("old wallet: U loaded only the default wallet", rpc("O", "listwallets") == [""])
    loopback_and_peers("old wallet: end", ("O",))
    stop("O")


def main():
    loopback_and_peers("start", ())
    old_wallet_phase()
    start("P", 29501, VB_ALWAYS)
    loopback_and_peers("P started", ("P",))
    mine("P", 105)
    require("P is below the PoW cutoff", rpc("P", "getblockcount") == 105)
    classical = rpc("P", "getnewaddress", "", "legacy")

    # ---- B1: off by default
    info = rpc("P", "getwalletinfo")
    check("default wallet: getwalletinfo pq_enabled=false", info.get("pq_enabled") is False, repr(info.get("pq_enabled")))
    check("default wallet: getbalances pq_enabled=false", rpc("P", "getbalances").get("pq_enabled") is False)
    check("default wallet: PQ deployment is ACTIVE (refusals below are the opt-in, not activation)",
          info["pq_protection"] == "active", repr(info["pq_protection"]))
    disabled_refusals("P", None, classical, True)
    check("refusals created no PQ key and kept PQ disabled", rpc("P", "getwalletinfo")["pq_enabled"] is False)

    # createwallet: default off, explicit on, and never for watch-only wallets.
    created = succeeds("P", "default createwallet", "createwallet", "plain")
    check("createwallet default: pq_enabled=false",
          created is not None and wallet_rpc("P", "plain", "getwalletinfo")["pq_enabled"] is False)
    created = succeeds("P", "explicit createwallet", "createwallet", "optin", False, False, "", True, True)
    check("createwallet pq_enabled=true: enabled and warned",
          created is not None and wallet_rpc("P", "optin", "getwalletinfo")["pq_enabled"] is True and
          WARNING_0201 in created["warning"], repr(created))
    created = succeeds("P", "explicit createwallet false", "createwallet", "optout", False, False, "", True, False)
    check("createwallet pq_enabled=false: disabled",
          created is not None and wallet_rpc("P", "optout", "getwalletinfo")["pq_enabled"] is False)
    refuses("P", "watch-only", "createwallet", "watchonly-pq", True, False, "", True, True,
            code=RPC_WALLET_ERROR, texts=("private keys disabled",))
    disabled_refusals("P", "plain", classical, False)

    # Importing PQ keys from a dump is refused while disabled.
    succeeds("P", "enabled wallet key", "getnewpqaddress", wallet="optin")
    dump = base.RUN / "synthetic-optin.dump"
    succeeds("P", "dump of a PQ-enabled wallet", "dumpwallet", str(dump), wallet="optin")
    check("dump contains a synthetic pq02 record", any(line.startswith("pq02 ") for line in dump.read_text().splitlines()))
    refuses("P", "disabled", "importwallet", str(dump), code=RPC_WALLET_ERROR, texts=(DISABLED, ENABLE_HINT),
            wallet="plain")
    check("refused import left the wallet disabled", wallet_rpc("P", "plain", "getwalletinfo")["pq_enabled"] is False)
    dump.unlink()
    for name in ("plain", "optin", "optout"):
        rpc("P", "unloadwallet", name)
    require("only the default wallet is loaded again", rpc("P", "listwallets") == [""])

    # enablepqwallet needs the exact confirmation and explains the consequences.
    for wrong in ("", "yes", "true", "enable-pq"):
        refuses("P", f"confirmation {wrong!r}", "enablepqwallet", wrong, code=RPC_INVALID_PARAMETER,
                texts=(f'enablepqwallet "{CONFIRM}"', WARNING_0201, "not safe for funds"))
    check("wrong confirmations left PQ disabled", rpc("P", "getwalletinfo")["pq_enabled"] is False)
    help_text = rpc("P", "help", "enablepqwallet")
    check("help enablepqwallet explains 0.20.1 and the fund risk",
          WARNING_0201 in help_text and "not safe for funds" in help_text and "creates no key" in help_text)

    # ---- B2: enabling moves no funds
    # Give the wallet a varied history first: a classical payment in a block and one in the mempool.
    other = rpc("P", "getnewaddress", "", "bech32")
    rpc("P", "sendtoaddress", other, 3)
    mine("P", 1)
    pending = rpc("P", "sendtoaddress", other, 2)
    require("a classical payment is pending in the mempool", pending in rpc("P", "getrawmempool"))
    before = wallet_state("P")
    enabled = succeeds("P", "confirmed", "enablepqwallet", CONFIRM)
    check("enablepqwallet result: enabled, first time, warned",
          enabled is not None and enabled["pq_enabled"] is True and enabled["already_enabled"] is False and
          WARNING_0201 in enabled["warning"], repr(enabled))
    after = wallet_state("P")
    for key in before:
        same = json.dumps(before[key], sort_keys=True) == json.dumps(after[key], sort_keys=True)
        check(f"B2 enabling left {key} byte-identical", same,
              "" if same else f"before={json.dumps(before[key])[:300]} after={json.dumps(after[key])[:300]}")
    check("B2 mempool holds only the earlier classical payment", after["mempool"] == [pending], repr(after["mempool"]))
    check("getwalletinfo pq_enabled=true after enabling", rpc("P", "getwalletinfo")["pq_enabled"] is True)
    again = succeeds("P", "idempotent", "enablepqwallet", CONFIRM)
    check("enabling twice reports already_enabled", again is not None and again["already_enabled"] is True)
    check("enabling twice changed nothing", json.dumps(wallet_state("P"), sort_keys=True) ==
          json.dumps(after, sort_keys=True))

    # The opt-in opens the PQ functions.
    created = succeeds("P", "enabled", "getnewpqaddress")
    check("enabled wallet creates a PQ address", created is not None and created["pq_profile"] == pq.PROFILE_NAME)

    # ---- persistence across restart, and a restart never enables PQ
    rpc("P", "loadwallet", "plain")
    plain_before = wallet_state("P", "plain")
    stop("P")
    start("P", 29501, VB_ALWAYS, extra=("-wallet=plain", "-wallet=optin"))
    check("restart: default wallet stays enabled", wallet_rpc("P", "", "getwalletinfo")["pq_enabled"] is True)
    check("restart: optin wallet stays enabled", wallet_rpc("P", "optin", "getwalletinfo")["pq_enabled"] is True)
    check("restart: plain wallet stays disabled", wallet_rpc("P", "plain", "getwalletinfo")["pq_enabled"] is False)
    plain_after = wallet_state("P", "plain")
    plain_after["mempool"] = plain_before["mempool"]  # the node mempool is not persisted (-persistmempool=0)
    check("restart: plain wallet balances, outputs and history unchanged",
          json.dumps(plain_before, sort_keys=True) == json.dumps(plain_after, sort_keys=True))
    loopback_and_peers("end", ("P",))
    stop("P")


if __name__ == "__main__":
    sys.exit(run(main, __doc__))
