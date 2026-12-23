#!/usr/bin/env python3
"""Drive WP3c/WP4 PoS and PQ activation on an isolated private chain.

Main parameters use released R plus flagged P/Q. The P-only regtest rehearsal
uses the same staking/versionbits driver but is not released-binary evidence.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import traceback

from longrun import (
    AgreementError,
    STOP_HEADING,
    StopRequested,
    SupervisorLock,
    atomic_json,
    lock_held,
    read_json,
)
from mainparams import ChainRejected, command
from pos import (
    MAIN,
    REGTEST,
    PQ_MASK,
    PosRig,
    activation_plan,
    aligned,
    fake_time_ns,
    first_mpos_candidate,
    first_pos_height,
    next_mocktime,
    pq_status,
    window_start,
)

STATUS = "status.json"
CONFIG = "control-config.json"
STOP_REQUEST = "STOP.request"


class Driver:
    def __init__(self, args):
        self.args = args
        self.workdir = Path(args.workdir).resolve()
        self.spec = MAIN if args.mode in ("wp3c", "wp4", "time-probe") else REGTEST
        self.plan = activation_plan(self.spec)
        self.rig = None
        self.started_monotonic = time.monotonic()
        self.blocks_this_run = 0
        self.clean_shutdown = False

    def status(self, state, error=None, **extra):
        previous = read_json(self.workdir / STATUS, {})
        row = {
            "format": 2, "mode": self.args.mode, "chain": self.spec.name,
            "state": state, "updated_unix": int(time.time()),
            "height": previous.get("height", 0),
            "bestblockhash": previous.get("bestblockhash"),
            "tip_time": previous.get("tip_time"),
            "last_error": error, "clean_shutdown": self.clean_shutdown,
            "time_control": self.args.time_control,
            "fake_scale": self.args.fake_scale,
            "port_base": self.args.port_base,
            "blocks_this_run": self.blocks_this_run,
            "elapsed_seconds": time.monotonic() - self.started_monotonic,
        }
        if self.rig is not None and self.rig.started:
            try:
                node = self.rig.nodes["R"]
                info = node.call("getblockchaininfo", quiet=True)
                header = node.call("getblockheader", info["bestblockhash"], quiet=True)
                row.update({"height": info["blocks"], "bestblockhash": info["bestblockhash"],
                            "tip_time": header["time"]})
                row["pq_mldsa"] = pq_status(self.rig.nodes["P"].call("getblockchaininfo", quiet=True))
            except Exception:
                pass
        row.update(extra)
        atomic_json(self.workdir / STATUS, row)
        self.copy_evidence(status_only=True)
        return row

    def copy_evidence(self, status_only=False):
        if not self.args.evidence_copy or self.rig is None:
            return
        destination = Path(self.args.evidence_copy).resolve()
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not status_only:
            for name in ("harness.log", "receipts.jsonl", "isolation.jsonl", "peers.jsonl",
                         "agreement.jsonl", "pos.jsonl", "rejections.jsonl", "pow-signals.json",
                         "window-audits.jsonl", "clock-anchors.jsonl",
                         "funding.json", "restart-probe.jsonl", "fakeclock-probe.json"):
                source = self.rig.evidence / name
                if source.exists():
                    temporary = destination / (name + ".tmp")
                    shutil.copyfile(source, temporary)
                    os.replace(temporary, destination / name)
        if (self.workdir / STATUS).exists():
            atomic_json(destination / STATUS, self.rig.sanitize(read_json(self.workdir / STATUS)))

    def check_stop(self):
        if (self.workdir / STOP_REQUEST).exists():
            raise StopRequested("operator requested a clean stop")

    def prepare(self):
        self.rig = PosRig(self.args, self.spec)
        self.rig.check_isolation("driver-start")
        self.rig.setup_assets()
        funding_path = self.rig.evidence / "funding.json"
        raw_path = self.rig.workdir / "funding.hex"
        if funding_path.exists() and raw_path.exists():
            funding = json.loads(funding_path.read_text())
            self.rig.replay_transactions = [{"txid": funding["txid"], "hex": raw_path.read_text().strip()}]
        metadata = None
        if not (self.workdir / "runtime" / "nodes" / "R").exists() and self.args.snapshot_source:
            metadata = self.rig.load_snapshot(self.args.snapshot_source)
        previous = read_json(self.workdir / STATUS, {})
        height = previous.get("height", 0)
        if metadata:
            height = metadata.get("height")
            if height is None:
                state = metadata["state"]
                height = state["R"]["height"] if "R" in state else state["height"]
        tip_time = previous.get("tip_time")
        if metadata:
            # Snapshot tip_time was derived from the last driver-produced block
            # in older runs and can be stale. It is never a clock authority.
            # This wall-clock value only permits a non-staking bootstrap; start()
            # re-anchors from the restored chain's actual R header before staking.
            tip_time = int(time.time())
        if tip_time is None and self.spec.name == "main-private" and height:
            tip_time = self.spec.genesis_time + height * self.spec.pow_spacing
        if tip_time is None:
            tip_time = int(time.time())
        self.rig.mocktime = aligned(tip_time + 16)
        if self.args.time_control == "fake":
            self.rig.reset_fake_clock(tip_time)
        self.status("prepared", height=height, tip_time=tip_time,
                    clock_anchor="non-staking-bootstrap" if metadata else "persisted-bootstrap")

    def start(self):
        # Start without a staker so even a stale bootstrap clock cannot produce
        # a block. The restored chain's actual R header is the sole resume anchor.
        self.rig.start_all()
        reference = self.rig.nodes["R"].call("getblockchaininfo")
        tip = self.rig.actual_tip({"R": {"height": reference["blocks"],
                                         "bestblockhash": reference["bestblockhash"]}})
        anchor = aligned(tip["tip_time"] + 16)
        fake_anchor = None if self.rig.fake_anchor_ns is None else self.rig.fake_anchor_ns // 1_000_000_000
        reanchor = self.rig.mocktime != anchor or (
            self.args.time_control == "fake" and fake_anchor != anchor)
        if reanchor:
            self.rig.mocktime = anchor
            if self.args.time_control == "fake":
                self.rig.reset_fake_clock(tip["tip_time"])
            self.rig.jsonl("clock-anchors.jsonl", {
                "source": "actual-r-best-header", "height": tip["height"],
                "bestblockhash": tip["bestblockhash"], "tip_time": tip["tip_time"],
                "aligned_clock": anchor, "time_control": self.args.time_control,
                "fake_scale": self.args.fake_scale,
            })
            self.rig.restart_all()
        reference = self.rig.nodes["R"].call("getblockchaininfo")
        self.rig.sync("R", reference["bestblockhash"], reference["blocks"])
        states = self.rig.agreement(
            "initial-agreement",
            allow_ibd=self.spec.name == "regtest" and reference["blocks"] == 0)
        tip = self.rig.actual_tip(states)
        self.status("running", **tip, clock_anchor="actual-r-best-header")
        return states

    def after_block(self, row):
        self.blocks_this_run += 1
        self.status("running", height=row["height"], bestblockhash=row["hash"],
                    tip_time=row["time"], producer=row["role"],
                    pq_mldsa=pq_status(self.rig.nodes["P"].call("getblockchaininfo")))
        if row["height"] % 16 == 0:
            self.rig.check_peers(f"height-{row['height']}")
            self.copy_evidence()
        self.check_stop()

    def fund_p(self):
        path = self.rig.evidence / "funding.json"
        if path.exists():
            row = json.loads(path.read_text())
            self.rig.log(f"FUNDING resume txid={row['txid']}")
            return row
        count = self.args.fanout_outputs
        amount = self.args.fanout_amount
        addresses = [self.rig.nodes["P"].call("getnewaddress", "wp3c-synthetic-stake", "legacy")
                     for _ in range(count)]
        txid = self.rig.nodes["R"].call("sendmany", "", {address: amount for address in addresses},
                                       1, "synthetic WP3c P stake funding")
        row = {"txid": txid, "outputs": count, "amount_per_output": amount,
               "source_height": self.rig.nodes["R"].call("getblockcount"),
               "maturity": 100, "keys": "fresh synthetic P wallet addresses; not logged"}
        atomic_json(path, row)
        raw = self.rig.nodes["R"].call("gettransaction", txid)["hex"]
        (self.rig.workdir / "funding.hex").write_text(raw + "\n")
        (self.rig.workdir / "funding.hex").chmod(0o600)
        self.rig.replay_transactions = [{"txid": txid, "hex": raw}]
        self.rig.receipt("p-funded-from-r", {"funding": row})
        return row

    def require_first_pos(self, row, role):
        expected = first_pos_height(self.spec, role)
        if row["height"] != expected:
            raise RuntimeError(f"first {role} PoS height {row['height']} != {expected}")
        states = self.rig.agreement(f"first-pos-{role.lower()}")
        self.rig.receipt(f"first-pos-{role.lower()}-accepted-by-all", {"pos": row})
        return states

    def run_wp3c(self):
        if self.spec.name != "main-private":
            raise RuntimeError("WP3c requires main parameters")
        states = self.start()
        height = states["R"]["height"]
        if height == self.spec.last_pow:
            self.fund_p()
        while height < self.spec.last_pow + 100:
            row = self.rig.stake_one("R", self.args.max_stake_restarts)
            if row["height"] == self.spec.first_pos:
                self.require_first_pos(row, "R")
                funding = json.loads((self.rig.evidence / "funding.json").read_text())
                if self.rig.nodes["P"].call("gettransaction", funding["txid"]).get("confirmations", 0) != 1:
                    raise RuntimeError("the first R PoS block did not confirm P funding")
                self.rig.replay_transactions = []
            self.after_block(row)
            height = row["height"]
        funding = json.loads((self.rig.evidence / "funding.json").read_text())
        transaction = self.rig.nodes["P"].call("gettransaction", funding["txid"])
        if transaction.get("confirmations", 0) < 100:
            raise RuntimeError("P funding has not reached 100 confirmations")
        while height < self.spec.first_mpos:
            row = self.rig.stake_one("P", self.args.max_stake_restarts)
            if row["height"] == first_pos_height(self.spec, "P"):
                self.require_first_pos(row, "P")
            self.after_block(row)
            height = row["height"]
        if height == self.spec.first_mpos:
            row = self.rig.stake_one("R", self.args.max_stake_restarts)
            if row["height"] != first_mpos_candidate(self.spec) or not row["mpos_candidate"]:
                raise RuntimeError("R did not cross the exact first MPoS candidate")
            if row["coinstake_outputs"] < 11:
                raise RuntimeError("first MPoS coinstake lacks nine historical recipients")
            self.rig.agreement("first-mpos-r")
            self.rig.receipt("first-mpos-r-accepted-by-p", {"pos": row})
            self.after_block(row)
            height = row["height"]
        states = self.rig.agreement("wp3c-complete")
        tip = self.rig.actual_tip(states)
        self.rig.stop_all()
        self.clean_shutdown = True
        destination = self.args.snapshot_out or self.workdir / f"snapshot-{tip['height']}-wp3c"
        self.rig.save_snapshot(destination, states)
        self.status("completed", **tip)
        self.copy_evidence()

    def audit_pow_signals(self):
        start = window_start(self.spec.last_pow, self.spec.window)
        versions = {}
        for name in ("R", "P"):
            node = self.rig.nodes[name]
            count = 0
            for height in range(start, self.spec.last_pow + 1):
                block_hash = node.call("getblockhash", height)
                header = node.call("getblockheader", block_hash)
                if header["version"] & PQ_MASK:
                    count += 1
            versions[name] = {"from": start, "to": self.spec.last_pow, "bit3_signals": count}
            if count:
                raise RuntimeError("the existing PoW segment unexpectedly signals PQ bit 3")
        row = {"window": self.spec.window, "external_miner_version": "0x20000000",
               "versions": versions}
        atomic_json(self.rig.evidence / "pow-signals.json", row)
        self.rig.receipt("pow-bit3-audit", row)

    def audit_pos_window(self, start, end, expected_minimum):
        signals = 0
        for height in range(start, end + 1):
            block_hash = self.rig.nodes["P"].call("getblockhash", height)
            header = self.rig.nodes["P"].call("getblockheader", block_hash)
            if header["version"] & PQ_MASK:
                signals += 1
        if signals < expected_minimum:
            raise RuntimeError(f"window {start}-{end} signals {signals} < {expected_minimum}")
        row = {"from": start, "to": end, "signals": signals,
               "window": self.spec.window, "threshold": self.spec.threshold}
        self.rig.jsonl("window-audits.jsonl", row)
        return row

    def checkpoint(self, label, states):
        tip = self.rig.actual_tip(states)
        self.rig.stop_all()
        self.clean_shutdown = True
        destination = self.workdir / f"snapshot-{tip['height']}-{label}"
        if not destination.exists():
            self.rig.save_snapshot(destination, states)
        self.status("checkpoint-saved", **tip, checkpoint=label)
        self.copy_evidence()
        return self.start()

    def wp4_stake_role(self, next_height):
        if self.spec.name != "main-private" or next_height >= self.plan.full_start:
            return "P"
        # P's original 64 funded kernels are consumed once each. The wallet's
        # nDepth and GetBlocksToMaturity checks together require depth 101.
        # During the partial window, R fills exactly those positions for which
        # no P coinstake is mature. R does not signal bit 3, so this cannot lock.
        source_height = next_height - 101
        if source_height < first_pos_height(self.spec, "P"):
            return "R"
        node = self.rig.nodes["P"]
        header = node.call("getblockheader", node.call("getblockhash", source_height))
        return "P" if header["version"] & PQ_MASK else "R"

    def run_wp4(self):
        states = self.start()
        height = states["R"]["height"]
        minimum = first_mpos_candidate(self.spec) if self.spec.name == "main-private" else self.spec.first_pos
        if not minimum <= height <= self.plan.active_since:
            raise RuntimeError("WP4 must resume the completed WP3c chain before or at ACTIVE")
        if self.spec.name == "main-private":
            self.audit_pow_signals()
        previous_role = None
        while height < self.plan.active_since:
            role = self.wp4_stake_role(height + 1)
            if role != previous_role:
                reason = ("mature P coinstake or full/locked signalling window" if role == "P" else
                          "no P-signalled coinstake at next height - 101; partial-window R bridge")
                self.rig.receipt("wp4-stake-role", {
                    "next_height": height + 1, "role": role, "reason": reason})
                previous_role = role
            row = self.rig.stake_one(role, self.args.max_stake_restarts)
            self.after_block(row)
            height = row["height"]
            if height == self.plan.partial_end:
                status = pq_status(self.rig.nodes["P"].call("getblockchaininfo"))
                if status["status"] != "started":
                    raise RuntimeError("partial PoW/PoS window unexpectedly locked in")
                self.rig.receipt("partial-window-cannot-lock", {"pq": status})
            if height == self.plan.full_end:
                self.audit_pos_window(self.plan.full_start, self.plan.full_end, self.spec.threshold)
                status = pq_status(self.rig.nodes["P"].call("getblockchaininfo"))
                if status["status"] != "locked_in" or status["since"] != self.plan.locked_in_since:
                    raise RuntimeError(f"LOCKED_IN transition mismatch: {status}")
                states = self.rig.agreement("locked-in")
                states = self.checkpoint("locked-in", states)
            if height == self.plan.active_observation_tip:
                self.audit_pos_window(self.plan.locked_in_since, self.plan.active_observation_tip,
                                      self.spec.threshold)
                status = pq_status(self.rig.nodes["P"].call("getblockchaininfo"))
                if status["status"] != "active" or status["since"] != self.plan.active_since:
                    raise RuntimeError(f"ACTIVE transition mismatch: {status}")
                states = self.rig.agreement("active-before-first-active-block")
                states = self.checkpoint("active", states)
        states = self.rig.agreement("active-first-block")
        if self.spec.name == "main-private":
            network = self.rig.nodes["R"].call("getnetworkinfo")
            self.rig.receipt("r-unknown-bit-warning-observation", {
                "warnings": network.get("warnings", ""),
                "note": "unknown versionbits are warnings only; R accepted every block",
            })
        tip = self.rig.actual_tip(states)
        self.rig.stop_all()
        self.clean_shutdown = True
        destination = self.args.snapshot_out or self.workdir / f"snapshot-{tip['height']}-active"
        self.rig.save_snapshot(destination, states)
        self.status("completed", **tip)
        self.copy_evidence()

    def mine_rehearsal_pow(self):
        p_address = self.rig.nodes["P"].call("getnewaddress", "rehearsal-p-mature", "legacy")
        r_address = self.rig.nodes["R"].call("getnewaddress", "rehearsal-r", "legacy")
        for height in range(1, self.spec.last_pow + 1):
            role = "R" if height == 1 or height >= 13 else "P"
            address = r_address if role == "R" else p_address
            hashes = self.rig.nodes[role].call("generatetoaddress", 1, address, 10000000)
            self.rig.sync(role, hashes[-1], height, submit=True)
            if height % 10 == 0 or height == self.spec.last_pow:
                self.status("running", height=height, bestblockhash=hashes[-1],
                            tip_time=self.rig.nodes[role].call("getblockheader", hashes[-1])["time"])
        self.rig.receipt("rehearsal-pow-complete", {
            "p_prefund": "P coinbases at heights 2 through 12 provide eleven mature kernels",
            "r_coins": "R-role coinbase at height 1 is mature at height 111; later R coinbases are spare",
            "difference_from_wp3c": "PoW pre-funding replaces the cutoff transfer and 100-block wait",
        })

    def run_rehearsal(self):
        states = self.start()
        if states["R"]["height"] == 0:
            self.mine_rehearsal_pow()
        height = self.rig.nodes["R"].call("getblockcount")
        if height != self.spec.last_pow:
            raise RuntimeError("rehearsal resume must be at the regtest PoW cutoff")
        row = self.rig.stake_one("R", self.args.max_stake_restarts)
        self.require_first_pos(row, "R")
        self.after_block(row)
        height = row["height"]
        row = self.rig.stake_one("P", self.args.max_stake_restarts)
        self.require_first_pos(row, "P")
        self.after_block(row)
        height = row["height"]
        while height < self.plan.active_since:
            if self.args.rehearsal_stop_after and height >= self.args.rehearsal_stop_after:
                break
            row = self.rig.stake_one("P", self.args.max_stake_restarts)
            self.after_block(row)
            height = row["height"]
            if height == self.plan.full_end:
                self.audit_pos_window(self.plan.full_start, self.plan.full_end, self.spec.threshold)
                status = pq_status(self.rig.nodes["P"].call("getblockchaininfo"))
                if status["status"] != "locked_in" or status["since"] != self.plan.locked_in_since:
                    raise RuntimeError(f"regtest LOCKED_IN mismatch: {status}")
                self.rig.agreement("rehearsal-locked-in")
            if height == self.plan.active_observation_tip:
                status = pq_status(self.rig.nodes["P"].call("getblockchaininfo"))
                if status["status"] != "active" or status["since"] != self.plan.active_since:
                    raise RuntimeError(f"regtest ACTIVE mismatch: {status}")
                self.rig.agreement("rehearsal-active")
        states = self.rig.agreement("rehearsal-complete")
        tip = self.rig.actual_tip(states)
        self.rig.stop_all()
        self.clean_shutdown = True
        destination = self.args.snapshot_out or self.workdir / f"snapshot-{tip['height']}-rehearsal"
        self.rig.save_snapshot(destination, states)
        self.status("completed", **tip,
                    rehearsal_limit="regtest first_mpos=5000 was not reached")
        self.copy_evidence()

    def run_time_probe(self):
        states = self.start()
        rows = []
        if self.args.time_control == "fake":
            real_before = time.time_ns()
            monotonic_before = time.monotonic()
            time.sleep(3)
            real_after = time.time_ns()
            for name, node in self.rig.nodes.items():
                template = node.call("getblocktemplate", {"rules": ["segwit"]})
                expected = fake_time_ns(real_after, self.rig.fake_real_anchor_ns,
                                        self.rig.fake_anchor_ns, self.rig.fake_scale) / 1e9
                actual = template["curtime"]
                if abs(actual - expected) > 5:
                    raise RuntimeError(f"{name} does not see the shared fake clock: {actual} != {expected}")
                rows.append({"node": name, "curtime": actual, "expected_within_seconds": 5,
                             "uptime": node.call("uptime"),
                             "debug_excerpt": self.rig.debug_excerpt(node, 2000)})
            result = {"method": "fake", "scale": self.rig.fake_scale,
                      "real_elapsed_seconds": time.monotonic() - monotonic_before,
                      "fake_elapsed_seconds": (real_after - real_before) * self.rig.fake_scale / 1e9,
                      "nodes": rows, "height": states["R"]["height"]}
            atomic_json(self.rig.evidence / "fakeclock-probe.json", self.rig.sanitize(result))
            self.rig.receipt("fake-clock-proven-r-p-q", {"fake_clock": {
                "scale": self.rig.fake_scale, "curtimes": [row["curtime"] for row in rows]}})
        else:
            for cycle in range(self.args.probe_cycles):
                started = time.monotonic()
                self.rig.stop_all()
                self.rig.start_all()
                elapsed = time.monotonic() - started
                row = {"cycle": cycle + 1, "elapsed_seconds": elapsed,
                       "height": self.rig.nodes["R"].call("getblockcount")}
                self.rig.jsonl("restart-probe.jsonl", row)
                rows.append(row)
            self.rig.agreement("mock-restart-probe")
        self.rig.stop_all()
        self.clean_shutdown = True
        self.status("completed", probe_results=rows)
        self.copy_evidence()

    def run(self):
        with SupervisorLock(self.workdir / "supervisor.lock"):
            self.prepare()
            try:
                if self.args.mode == "wp3c":
                    self.run_wp3c()
                elif self.args.mode in ("wp4", "rehearsal-wp4"):
                    self.run_wp4()
                elif self.args.mode == "rehearsal":
                    self.run_rehearsal()
                else:
                    self.run_time_probe()
                return 0
            except StopRequested as error:
                states = self.rig.agreement("clean-stop")
                tip = self.rig.actual_tip(states)
                self.rig.stop_all()
                self.clean_shutdown = True
                self.rig.save_snapshot(self.workdir / f"snapshot-{tip['height']}-stopped", states)
                self.status("stopped", **tip, stop_reason=str(error))
                self.copy_evidence()
                return 0
            except ChainRejected as error:
                self.rig.log(STOP_HEADING)
                self.rig.log(traceback.format_exc())
                if self.rig.started:
                    self.rig.stop_all()
                self.status("error", error=STOP_HEADING + ": " + str(error), terminal_rejection=True)
                self.copy_evidence()
                return 3
            except Exception as error:
                self.rig.log(traceback.format_exc())
                if self.rig.started:
                    try:
                        self.rig.stop_all()
                        self.clean_shutdown = True
                    except Exception:
                        self.rig.log("ERROR-CLEANUP " + traceback.format_exc())
                self.status("error", error=str(error))
                self.copy_evidence()
                return 1
            finally:
                self.copy_evidence()
                self.rig.close()


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    result.add_argument("--mode", choices=("wp3c", "wp4", "rehearsal", "rehearsal-wp4", "time-probe"), required=True)
    result.add_argument("--action", choices=("start", "resume", "run", "status", "stop"), default="start")
    result.add_argument("--workdir", required=True)
    result.add_argument("--release-root")
    result.add_argument("--release-zip")
    result.add_argument("--wine-root")
    result.add_argument("--wine-prefix-template")
    result.add_argument("--p-daemon")
    result.add_argument("--p-cli")
    result.add_argument("--p-source-commit")
    result.add_argument("--p-sha256")
    result.add_argument("--snapshot-source")
    result.add_argument("--snapshot-out")
    result.add_argument("--evidence-copy")
    result.add_argument("--time-control", choices=("mock", "fake"), default="fake")
    result.add_argument("--fake-library")
    result.add_argument("--fake-scale", type=int, default=2)
    result.add_argument("--mocktime", type=int)
    result.add_argument("--port-base", type=int, default=39200)
    result.add_argument("--fanout-outputs", type=int, default=64)
    result.add_argument("--fanout-amount", type=float, default=10.0)
    result.add_argument("--max-stake-restarts", type=int, default=120)
    result.add_argument("--probe-cycles", type=int, default=2)
    result.add_argument("--rehearsal-stop-after", type=int)
    result.add_argument("--resume-workdir", action="store_true")
    return result


def config_from_args(args):
    names = ("mode", "release_root", "release_zip", "wine_root", "wine_prefix_template",
             "p_daemon", "p_cli", "p_source_commit", "p_sha256", "snapshot_source",
             "snapshot_out", "evidence_copy", "time_control", "fake_library", "fake_scale",
             "mocktime", "port_base", "fanout_outputs", "fanout_amount", "max_stake_restarts",
             "probe_cycles", "rehearsal_stop_after")
    row = {name: getattr(args, name) for name in names}
    row["resume_workdir"] = True
    return row


def args_from_config(workdir):
    args = parser().parse_args(["--mode", "wp3c", "--workdir", str(workdir), "--action", "run"])
    config = read_json(Path(workdir) / CONFIG)
    if config is None:
        raise RuntimeError("run directory has no control configuration")
    for name, value in config.items():
        setattr(args, name, value)
    args.action = "run"
    args.workdir = str(workdir)
    return args


def validate_fresh(args):
    required = ["p_daemon", "p_source_commit", "p_sha256"]
    if args.mode in ("wp3c", "wp4", "time-probe"):
        required.extend(["release_root", "release_zip", "wine_root", "wine_prefix_template"])
        if not args.snapshot_source:
            required.append("snapshot_source")
    if args.mode == "rehearsal-wp4" and not args.snapshot_source:
        required.append("snapshot_source")
    if args.time_control == "fake":
        required.append("fake_library")
    missing = [name for name in required if not getattr(args, name)]
    if missing:
        raise RuntimeError("missing arguments: " + ", ".join(missing))
    if not re.fullmatch(r"[0-9a-f]{40}", args.p_source_commit):
        raise RuntimeError("P source commit must be full 40-character hex")
    if not re.fullmatch(r"[0-9a-f]{64}", args.p_sha256):
        raise RuntimeError("P daemon SHA-256 must be full 64-character hex")
    if args.fake_scale < 1 or args.fake_scale > 1024:
        raise RuntimeError("fake scale must be between 1 and 1024")
    if args.fanout_outputs < 1 or args.fanout_amount <= 0:
        raise RuntimeError("fanout dimensions must be positive")


def detached(args, resume):
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if lock_held(workdir / "supervisor.lock"):
        print(json.dumps({"result": "already-running", "status": read_json(workdir / STATUS)}))
        return 0
    if resume:
        previous = read_json(workdir / STATUS, {})
        if previous.get("terminal_rejection"):
            raise RuntimeError("refusing resume after released-binary rejection")
        if previous.get("state") != "stopped" and not previous.get("clean_shutdown"):
            raise RuntimeError("resume requires a clean stopped state; start from a snapshot instead")
        args_from_config(workdir)
    else:
        if (workdir / CONFIG).exists():
            raise RuntimeError("start requires a new workdir; use resume")
        validate_fresh(args)
        atomic_json(workdir / CONFIG, config_from_args(args))
    (workdir / STOP_REQUEST).unlink(missing_ok=True)
    launching = dict(read_json(workdir / STATUS, {}))
    launching.update({"state": "launching", "clean_shutdown": False, "last_error": None})
    atomic_json(workdir / STATUS, launching)
    output = (workdir / "detached.log").open("ab")
    process = subprocess.Popen([
        "unshare", "-Urnpf", "--mount-proc", sys.executable, "-B",
        str(Path(__file__).resolve()), "--mode", args.mode, "--action", "run",
        "--workdir", str(workdir),
    ], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
    output.close()
    atomic_json(workdir / "launcher.json", {"pid": process.pid, "started_unix": int(time.time())})
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        row = read_json(workdir / STATUS, {})
        if row.get("state") in ("running", "error", "completed"):
            print(json.dumps(row, sort_keys=True))
            return 0 if row.get("state") != "error" else 1
        if process.poll() is not None:
            raise RuntimeError(f"driver exited during startup with {process.returncode}")
        time.sleep(0.5)
    raise RuntimeError("timeout waiting for detached driver startup")


def control_stop(workdir):
    workdir = Path(workdir).resolve()
    if not lock_held(workdir / "supervisor.lock"):
        print(json.dumps(read_json(workdir / STATUS, {}), sort_keys=True))
        return 0
    (workdir / STOP_REQUEST).write_text(str(int(time.time())) + "\n")
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        if not lock_held(workdir / "supervisor.lock"):
            row = read_json(workdir / STATUS, {})
            if row.get("state") != "stopped":
                raise RuntimeError("driver did not reach clean stopped state")
            print(json.dumps(row, sort_keys=True))
            return 0
        time.sleep(0.5)
    raise RuntimeError("timeout waiting for clean driver stop")


def main():
    args = parser().parse_args()
    if args.action == "status":
        row = read_json(Path(args.workdir).resolve() / STATUS)
        if row is None:
            raise RuntimeError("status file does not exist")
        print(json.dumps(row, sort_keys=True))
        return 0
    if args.action == "stop":
        return control_stop(args.workdir)
    if args.action in ("start", "resume"):
        return detached(args, args.action == "resume")
    if (Path(args.workdir) / CONFIG).exists():
        configured = args_from_config(args.workdir)
        configured.action = "run"
        args = configured
    else:
        validate_fresh(args)
        workdir = Path(args.workdir).resolve()
        workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_json(workdir / CONFIG, config_from_args(args))
    if os.environ.get("PQ_POS_NAMESPACED") != "1":
        env = os.environ.copy()
        env["PQ_POS_NAMESPACED"] = "1"
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "http_proxy", "https_proxy",
                     "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env.pop(name, None)
        argv = ["unshare", "-Urnpf", "--mount-proc", sys.executable, "-B",
                str(Path(__file__).resolve()), "--mode", args.mode, "--action", "run",
                "--workdir", args.workdir]
        return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, check=False).returncode
    raised = command(["ip", "link", "set", "lo", "up"])
    if raised.returncode:
        raise RuntimeError("cannot raise private loopback")
    return Driver(args).run()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"activation control error: {error}", file=sys.stderr)
        sys.exit(2)
