#!/usr/bin/env python3
"""Grow or resume an isolated R/P testnet-mode chain through initial PoS."""

import argparse
import json
from pathlib import Path
import sys
import traceback

from releasenet_common import (
    ChainRejected,
    IsolationError,
    ReleaseHashError,
    ReleaseNet,
    command,
    isolation_snapshot,
    sha256,
    verify_release,
)


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    result.add_argument("--p-daemon")
    result.add_argument("--p-cli")
    result.add_argument("--p-source-commit")
    result.add_argument("--p-wp1", choices=("off", "on"), default="off")
    result.add_argument("--release-root")
    result.add_argument("--release-zip")
    result.add_argument("--wine-root")
    result.add_argument("--wine-prefix-template")
    result.add_argument("--workdir")
    result.add_argument("--profile", default="mldsa65",
                        help="only mldsa65 is enabled by stock testnet; -pqprofile is regtest-only")
    result.add_argument("--mode", choices=("grow", "verify"), default="grow",
                        help="grow mines/stakes; verify resumes a snapshot and compares final state")
    result.add_argument("--snapshot-from")
    result.add_argument("--snapshot-out")
    result.add_argument("--mocktime", type=int)
    result.add_argument("--fanout-addresses", type=int, default=1000)
    result.add_argument("--fanout-rounds", type=int, default=5)
    result.add_argument("--max-stake-restarts", type=int, default=120)
    result.add_argument("--self-test", choices=("verify-release", "release-hash", "isolation"))
    return result


def require_normal_arguments(args):
    names = ("p_daemon", "p_cli", "p_source_commit", "release_root", "release_zip",
             "wine_root", "wine_prefix_template", "workdir")
    missing = [name for name in names if not getattr(args, name)]
    if missing:
        raise RuntimeError("missing required arguments: " + ", ".join(missing))
    if args.fanout_addresses < 1 or args.fanout_rounds < 1:
        raise RuntimeError("fanout dimensions must be positive")
    if args.mode == "grow" and args.snapshot_from:
        # Resume means revalidate and make a reusable copy. WP3/WP4 own their
        # activation logic and import ReleaseNet rather than overloading grow.
        args.mode = "verify"


def self_test(args):
    if args.self_test == "verify-release":
        hashes = verify_release(args.release_root, args.release_zip)
        print("GREEN control: all released R asset hashes match " + json.dumps(hashes, sort_keys=True))
        return 0
    if args.self_test == "release-hash":
        try:
            verify_release(args.release_root, args.release_zip)
        except ReleaseHashError as error:
            print(f"EXPECTED_RED release identity check failed closed: {error}")
            return 0
        print("MUTATION_ESCAPED substituted R binary was accepted")
        return 1
    if args.self_test == "isolation":
        green = isolation_snapshot()
        print("GREEN control: " + json.dumps(green, sort_keys=True))
        commands = (
            ["ip", "link", "add", "rnmut0", "type", "dummy"],
            ["ip", "link", "set", "rnmut0", "up"],
            ["ip", "addr", "add", "192.0.2.1/32", "dev", "rnmut0"],
            ["ip", "route", "add", "default", "dev", "rnmut0"],
        )
        for argv in commands:
            completed = command(argv)
            if completed.returncode:
                print(f"ISOLATION_MUTATION_SETUP_FAILED {argv}: {completed.stderr.strip()}")
                return 2
        try:
            isolation_snapshot(connect_attempt=False)
        except IsolationError as error:
            print(f"EXPECTED_RED isolation check failed closed: {error}")
            return 0
        print("MUTATION_ESCAPED namespace route was accepted")
        return 1
    raise AssertionError(args.self_test)


def run(args):
    require_normal_arguments(args)
    rig = ReleaseNet(args)
    status = 1
    try:
        start_isolation = isolation_snapshot()
        rig.jsonl("isolation.jsonl", {"moment": "start", **start_isolation})
        rig.log("ISOLATION start " + json.dumps(start_isolation, sort_keys=True))
        rig.setup_assets()
        rig.receipt("assets-verified")
        if args.snapshot_from:
            rig.load_snapshot(args.snapshot_from)
        rig.start_all()
        if args.mode == "grow":
            rig.grow()
            rig.stake_one("R", maximum_restarts=args.max_stake_restarts)
            rig.stake_one("P", maximum_restarts=args.max_stake_restarts)
        rig.check_peers("end")
        final = rig.snapshot_state()
        rig.receipt("final", {"final": final})
        end_isolation = isolation_snapshot()
        rig.jsonl("isolation.jsonl", {"moment": "end", **end_isolation})
        rig.log("ISOLATION end " + json.dumps(end_isolation, sort_keys=True))
        rig.stop_all()
        rig.release_hashes = verify_release(rig.release_root, rig.release_zip)
        if sha256(rig.p_daemon) != rig.p_hash:
            raise RuntimeError("P binary changed during the run")
        rig.jsonl("final-hashes.json", {"release": rig.release_hashes, "p_sha256": rig.p_hash,
                                        "p_source_commit": rig.p_commit, "p_wp1": rig.p_wp1})
        if args.snapshot_out:
            rig.save_snapshot(args.snapshot_out)
        status = 0
    except ChainRejected as error:
        rig.log("STOP / RELEASED BINARY REJECTS OR CHAIN DIVERGES")
        rig.log(str(error))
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
                if status == 0:
                    status = 1
        try:
            final_isolation = isolation_snapshot()
            rig.jsonl("isolation.jsonl", {"moment": "post-cleanup", **final_isolation})
        except Exception:
            rig.log(traceback.format_exc())
            status = 1
        rig.log(f"SUMMARY mode={args.mode} exit={status}")
        rig.close_log()
    return status


def main():
    args = parser().parse_args()
    if args.self_test:
        return self_test(args)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
