#!/usr/bin/env python3
# Run the native-staker window retry case via: ./run.sh --suite cap --cap count --u U --p P --workdir WORK
"""Drive the real wallet staker through unreadable then restored count-window history."""

import argparse
import os
import re
import subprocess
import sys
import time
import traceback
from pathlib import Path

import pq_softfork_test as pq
import pq_cap_test as cap

base = pq.base
rpc = base.rpc
require = cap.require
log = base.log


def select_stake_time():
    """Choose a synthetic kernel slot before enabling the real wallet staker."""
    parent = rpc("P", "getbestblockhash")
    now = max(rpc("P", "getblockheader", parent)["time"], base.last_time) // 16 * 16 + 16
    available = [coin for coin in cap.POW_COINS if base.gettxout("P", coin[0], coin[1]) is not None]
    for _ in range(120):
        if any(base.kernel_ok(parent, now, coin) for coin in available):
            base.last_time = now
            base.set_time(now)
            return
        now += 16
    raise RuntimeError("no synthetic native-staker kernel found")


def debug_since(debug, offset):
    with debug.open("r", errors="replace") as stream:
        stream.seek(offset)
        return stream.read()


def main():
    interfaces = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    require("staker retry namespace has loopback only",
            [line.split(": ")[1] for line in interfaces.splitlines()] == ["lo"])
    require("staker retry test requires count mode", cap.MODE == "count", cap.MODE)
    cap.NODES.clear()
    cap.CAP = cap.cap_spec("count", count=2, window=3, window_max=4)
    cap.KEY = pq.MlDsaKey()
    cap.PQ_SCRIPT = cap.KEY.script()
    cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
    base.last_time = int(time.time()) // 16 * 16
    cap.start("U", "U", 1)
    cap.start("P", "P", 2, cap.CAP)
    pq.add_peer("P", "U")
    pq.peers("start", ("U", "P"))
    rpc("P", "importprivkey", cap.synthetic_wif(), "synthetic-staker-retry", False)
    cap.fund_and_activate()
    select_stake_time()

    height = rpc("P", "getblockcount")
    debug = base.RUN / "P" / "regtest" / "debug.log"
    cap.stop("P")
    offset = debug.stat().st_size
    undo_dir = base.RUN / "P" / "regtest" / "blocks"
    saved_dir = base.RUN / "saved-window-undo"
    saved_dir.mkdir(mode=0o700)
    undo_files = sorted(undo_dir.glob("rev*.dat"))
    require("synthetic chain has undo files to hide", bool(undo_files))
    for undo_file in undo_files:
        os.replace(undo_file, saved_dir / undo_file.name)
    log(f"HISTORY unavailable: moved {len(undo_files)} synthetic undo files aside")

    # The normal startup VerifyDB would reject the deliberately missing undo
    # before RPC/staking starts. Level 0 skips undo reads; runtime window reads
    # still fail closed.
    cap.start("P", "P", cap.NODES["P"]["p2p"] - 29300, cap.CAP, staking=True, restart=True,
              extra_args=["-checklevel=0"])
    pq.add_peer("P", "U")
    rpc_error = None
    try:
        rpc("P", "getblocktemplate", {"rules": ["segwit", "pqmldsa"]})
    except base.RPCError as error:
        rpc_error = error
    require("getblocktemplate fails while count-window undo history is unavailable",
            rpc_error is not None)
    require("getblocktemplate reports the dedicated PQ-window RPC error",
            rpc_error is not None and rpc_error.code == -1 and
            rpc_error.message == "PQ cap window history unavailable",
            f"code={getattr(rpc_error, 'code', None)} message={getattr(rpc_error, 'message', None)}")

    retry_message = "ThreadStakeMiner(): PQ window history unavailable; retrying after the normal staking interval"
    require("real wallet staker retries after the normal interval instead of exiting",
            base.wait_for("two staker window retries",
                          lambda: debug_since(debug, offset).count(retry_message) >= 2,
                          laps=160, pause=0.5))
    recent_debug = debug_since(debug, offset)
    require("staker thread did not take the fatal template-exit path",
            "ThreadStakeMiner(): Failed to create block template; thread exiting" not in recent_debug)
    require("staker daemon remains alive and does not stake without window history",
            base.procs["P"].poll() is None and rpc("P", "getblockcount") == height)

    for undo_file in undo_files:
        os.replace(saved_dir / undo_file.name, undo_dir / undo_file.name)
    log(f"HISTORY restored: moved {len(undo_files)} synthetic undo files back")
    require("real wallet staker survives and produces a block after history recovery",
            base.wait_for("native PoS after undo restore",
                          lambda: rpc("P", "getblockcount", quiet=True) > height,
                          laps=200, pause=0.5))
    require("staker process remains alive after recovery", base.procs["P"].poll() is None)
    recovered_tip = rpc("P", "getbestblockhash")
    pq.agree(recovered_tip, ("U", "P"))
    template = rpc("P", "getblocktemplate", {"rules": ["segwit", "pqmldsa"]})
    require("getblocktemplate succeeds again after window history recovery",
            isinstance(template, dict) and template["previousblockhash"] == recovered_tip)
    pq.peers("end", ("U", "P"))
    cap.stop("P")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", choices=sorted(pq.PROFILES), default=os.environ.get("PQ_PROFILE", "mldsa65"))
    args = parser.parse_args()
    pq.set_profile(args.profile)
    if cap.MODE != "count":
        sys.exit("PQ_CAP must be count")
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN identifier")
    base.RUN = Path(os.environ.get("PQ_WORKDIR", Path(__file__).resolve().parent)).resolve() / "run" / args.run_id
    base.RUN.mkdir(mode=0o700, parents=True)
    status = 1
    with (base.RUN / "harness.log").open("x") as base._log:
        try:
            main()
            status = 0 if all(ok for _, ok in base.results) else 1
        except Exception:
            log(traceback.format_exc())
        finally:
            base.stop_nodes()
            leftovers = [name for name, process in base.procs.items() if process.poll() is None]
            status |= bool(leftovers)
            log(f"leftover daemons tracked by harness: {leftovers}")
            passed = sum(ok for _, ok in base.results)
            log(f"SUMMARY {passed}/{len(base.results)} checks passed; exit={status}")
    sys.exit(status)
