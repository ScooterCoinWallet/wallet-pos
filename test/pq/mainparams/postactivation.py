#!/usr/bin/env python3
"""Drive WP5 post-activation rows on an isolated ACTIVE private chain.

Main parameters use the checksum-verified released R plus flagged P/Q. The
regtest mode is a P-only rehearsal and never constitutes released-R evidence.
Only synthetic keys, fresh private datadirs and loopback peers are used.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
PQ_DIR = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(PQ_DIR))

import pos_softfork_test as base  # noqa: E402
import pq_softfork_test as pq  # noqa: E402
import pq_cap_test as cap  # noqa: E402
from longrun import AgreementError, SupervisorLock, normalized_state  # noqa: E402
from mainparams import ChainRejected, RPCError, base58check  # noqa: E402
from pos import MAIN, REGTEST, PosNode, PosRig, aligned, fake_time_ns, pq_status  # noqa: E402
from test_framework.key import ECKey  # noqa: E402
from test_framework.messages import (  # noqa: E402
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    FromHex,
    ToHex,
    hash256,
    ser_string,
    ser_uint256,
    uint256_from_compact,
)
from test_framework.script import (  # noqa: E402
    CScript,
    OP_CHECKSIG,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_HASH160,
    SIGHASH_ALL,
    LegacySignatureHash,
)

COIN = 100_000_000
FEE = 100_000
MAIN_PROFILE = "mldsa65"
MAIN_CAP = cap.cap_spec("weight")
ROWS = (
    "valid-pq",
    "wallets",
    "r-stake",
    "lifecycle",
    "invalid-signature",
    "coinstake-output",
    "stake-input",
    "over-cap",
)
INVALID_ROWS = frozenset(ROWS[4:])
COMPARE_KEYS = (
    "height", "bestblockhash", "chainwork", "utxo_hash", "total_amount",
    "transactions", "txouts",
)
R_HASHES = {
    "zip_sha256": "266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9",
    "binary_sha256": "7250d76622fa7fad3fc1fac24acb1cde4933f3152a2d921ac78dc73cc60e5cbc",
    "cli_sha256": "e6b991065109badffa8d23dda673251922a852e421939d69ce2a497c8d3d5344",
}


def validate_profile(chain, profile):
    """Main has a fixed ML-DSA-65 set; only regtest may rehearse ML-DSA-44."""
    if profile not in pq.PROFILES:
        raise ValueError("unknown PQ profile")
    if chain == MAIN.name and profile != MAIN_PROFILE:
        raise ValueError("main parameters enable ML-DSA-65 only")
    if chain not in (MAIN.name, REGTEST.name):
        raise ValueError("unsupported chain")
    return profile


def select_rows(requested="all"):
    """Return deterministic execution order; invalid is a convenience group."""
    if requested in (None, "", "all"):
        return list(ROWS)
    selected = set()
    for item in requested.split(","):
        item = item.strip()
        if item == "invalid":
            selected.update(INVALID_ROWS)
        elif item in ROWS:
            selected.add(item)
        else:
            raise ValueError(f"unknown WP5 row: {item}")
    return [row for row in ROWS if row in selected]


def compare_state_rows(rows):
    """Compare every active role, including fresh-R, without special-casing Q."""
    if len(rows) < 2 or "P" not in rows:
        raise AgreementError("an agreement receipt needs P and at least one observer")
    reference = rows["P"]
    differences = {}
    for name, row in rows.items():
        for key in COMPARE_KEYS:
            if row[key] != reference[key]:
                differences.setdefault(key, {})[name] = row[key]
                differences[key]["P"] = reference[key]
    if differences:
        raise AgreementError("WP5 chain or UTXO state differs: " +
                             json.dumps(differences, sort_keys=True))
    return rows


def restored_tip(states, header):
    """Use the restored nodes' agreed best header, never stale snapshot metadata."""
    if not states:
        raise AgreementError("restored WP5 snapshot has no node states")
    reference = next(iter(states.values()))
    for name, state in states.items():
        if (state["height"], state["bestblockhash"]) != \
                (reference["height"], reference["bestblockhash"]):
            raise AgreementError(f"restored WP5 tip differs for {name}")
    if (header.get("height"), header.get("hash")) != \
            (reference["height"], reference["bestblockhash"]):
        raise AgreementError("restored WP5 best header does not match the agreed tip")
    if not isinstance(header.get("time"), int) or header["time"] < 0:
        raise AgreementError("restored WP5 best header has no valid time")
    return {"height": reference["height"], "bestblockhash": reference["bestblockhash"],
            "tip_time": header["time"]}


def validate_active_profile(info, profile, released_old=False):
    """Check P's ACTIVE profile/cap; released R has no pqmldsa RPC deployment."""
    if released_old:
        return True
    deployment = info.get("softforks", {}).get("pqmldsa")
    if not isinstance(deployment, dict):
        raise RuntimeError("P node does not report pqmldsa")
    profiles = deployment.get("pq_profiles", [])
    if deployment.get("bip9", {}).get("status") != "active" or \
            deployment.get("pq_cap") != MAIN_CAP or \
            [entry["name"] for entry in profiles] != [profile]:
        raise RuntimeError("node does not have the expected ACTIVE profile/cap")
    return True


def validate_receipt(row):
    """Fail closed if an identity, argv reason, chain state or PQ state is absent."""
    if row.get("chain") not in (MAIN.name, REGTEST.name) or not row.get("moment"):
        raise ValueError("receipt lacks chain or moment")
    if not row.get("nodes"):
        raise ValueError("receipt has no node roles")
    for name, item in row["nodes"].items():
        if not item.get("argv") or not item.get("option_reasons"):
            raise ValueError(f"{name} receipt lacks argv or option reasons")
        for argument in item["argv"]:
            if argument.startswith("-") and argument.split("=", 1)[0] not in item["option_reasons"]:
                raise ValueError(f"{name} option has no recorded reason: {argument}")
        state = item.get("state")
        if state is None or not all(key in state for key in
                                    ("height", "bestblockhash", "chainwork", "initialblockdownload")):
            raise ValueError(f"{name} receipt lacks chain state")
        if item.get("role") == "R":
            if any(item.get(key) != value for key, value in R_HASHES.items()):
                raise ValueError("receipt does not carry the pinned R ZIP/daemon/CLI identities")
            if item.get("released_binary") is not True:
                raise ValueError("R receipt is not explicitly marked as released")
        else:
            if not re.fullmatch(r"[0-9a-f]{64}", item.get("binary_sha256", "")):
                raise ValueError(f"{name} lacks its P ELF hash")
            if not re.fullmatch(r"[0-9a-f]{40}", item.get("source_commit", "")):
                raise ValueError(f"{name} lacks its full source commit")
            if item.get("wp2_mainparams_option") != "on":
                raise ValueError(f"{name} does not record the WP2 build option")
            deployment = state.get("pq_mldsa")
            if not isinstance(deployment, dict) or deployment.get("bip9", {}).get("status") != "active":
                raise ValueError(f"{name} is not ACTIVE")
    return True


def submit_valid_pq_spend(old, patched, serialized, txid):
    """Record R's policy refusal, then use P for relay; R must accept the block."""
    observation = None
    try:
        if old.call("sendrawtransaction", serialized) != txid:
            raise AgreementError("old role returned the wrong txid for a valid PQ spend")
    except RPCError as error:
        expected = "non-mandatory-script-verify-flag (Witness version reserved for soft-fork upgrades)"
        if expected not in str(error):
            raise
        observation = {"txid": txid, "old_role_policy_rejection": str(error)}
    if patched.call("sendrawtransaction", serialized) != txid:
        raise AgreementError("P did not accept a valid PQ spend for relay")
    return observation


def over_cap_count(transaction_weight, limit=MAIN_CAP["weight_limit"]):
    """Smallest equal-shape transaction count strictly above the weight cap."""
    if transaction_weight < 1 or limit < 1:
        raise ValueError("weight and limit must be positive")
    count = limit // transaction_weight + 1
    if count * transaction_weight <= limit:
        raise AssertionError("over-cap arithmetic did not cross the limit")
    return count


def fresh_sync_estimate(height=386500):
    """Bracket fresh R sync using measured release validation and submit rates.

    FIX-A measured R ConnectBlock=0.001841200 s/block and the wider submitblock
    interval=0.008966970 s/block. The latter is the planning figure. WP3a's
    native 2500-block sync took 13.379229 s including startup and is not used as
    a Wine validation rate. Actual ACTIVE-chain PQ work may increase the result.
    """
    if height < 1:
        raise ValueError("height must be positive")
    validation = height * 0.001841200
    planning = height * 0.008966970311210026
    return {
        "height": height,
        "validation_only_lower_bound_seconds": validation,
        "planning_seconds": planning,
        "planning_minutes": planning / 60,
        "wp3a_native_control_seconds": 13.379229,
        "wp3a_native_control_blocks": 2500,
        "note": "planning uses FIX-A R submit/validation rate; PQ-heavy blocks are not extrapolated",
    }


def isolate_wp5_ephemeral_range(path=Path("/proc/sys/net/ipv4/ip_local_port_range")):
    """Keep kernel-selected outbound ports away from WP5's fixed 39300 range.

    A restored node binds only after its lengthy block-index load. Meanwhile its
    already-running peers can otherwise receive an ephemeral outbound port that
    equals the restored node's later fixed P2P/RPC port. This sysctl is private to
    the new network namespace and does not alter the host or another namespace.
    """
    fields = path.read_text().split()
    if len(fields) != 2:
        raise RuntimeError("unexpected IPv4 ephemeral port range")
    lower, upper = (int(value) for value in fields)
    if upper < 39300 or lower > 39399:
        return f"{lower} {upper}"
    lower = 39400
    if lower > upper:
        raise RuntimeError("IPv4 ephemeral range cannot exclude WP5 fixed ports")
    path.write_text(f"{lower} {upper}\n")
    return f"{lower} {upper}"


def elapsed_measurement(started, fake_scale):
    """Return wall time and its explicitly labelled accelerated-clock equivalent."""
    if fake_scale < 1:
        raise ValueError("fake scale must be positive")
    wall = time.monotonic() - started
    return {"wall_seconds": wall, "fake_elapsed_seconds": wall * fake_scale}


def wait_for_tip_and_ibd(rig, description, tip, ibd_role, laps, pause):
    """Wait for every node to reach P's fixed tip and leave IBD.

    Return how long the released-R role remained in IBD after first reaching
    that tip. A zero measurement means it was already out of IBD at the tip.
    """
    last_infos = {}
    ibd_started = None
    ibd_measured = False
    ibd_after_tip = {"wall_seconds": 0.0, "fake_elapsed_seconds": 0.0}
    waiting = list(rig.nodes)
    for lap in range(laps):
        for name, node in rig.nodes.items():
            last_infos[name] = node.call("getblockchaininfo", quiet=True)
        role_info = last_infos[ibd_role]
        role_at_tip = (role_info.get("blocks") == tip["blocks"] and
                       role_info.get("bestblockhash") == tip["bestblockhash"])
        role_ibd = role_info.get("initialblockdownload") is not False
        if role_at_tip and role_ibd and ibd_started is None:
            ibd_started = time.monotonic()
        elif role_at_tip and not role_ibd and ibd_started is not None and not ibd_measured:
            ibd_after_tip = elapsed_measurement(ibd_started, rig.fake_scale)
            ibd_measured = True
        waiting = [
            name for name, info in last_infos.items()
            if info.get("blocks") != tip["blocks"] or
            info.get("bestblockhash") != tip["bestblockhash"] or
            info.get("initialblockdownload") is not False
        ]
        if not waiting:
            return ibd_after_tip
        if lap + 1 < laps:
            time.sleep(pause)
    name = waiting[0]
    raise AgreementError(
        f"timeout waiting for {description}: node {name} last getblockchaininfo=" +
        json.dumps(last_infos[name], sort_keys=True))


def native_hash160(data):
    """Use the pinned C++ verification probe when Python lacks RIPEMD-160."""
    encoded = subprocess.check_output(
        [str(pq.VERIFY_BENCH), "--p2sh", data.hex()], text=True, timeout=20).strip()
    wrapped = bytes.fromhex(encoded)
    if len(wrapped) != 23 or wrapped[:2] != b"\xa9\x14" or wrapped[-1:] != b"\x87":
        raise RuntimeError("verification probe returned an invalid P2SH script")
    return wrapped[2:22]


def decode_wif(text):
    """Decode this source family's compressed synthetic WIF without logging it."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    value = 0
    for char in text:
        value = value * 58 + alphabet.index(char)
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    raw = b"\0" * (len(text) - len(text.lstrip("1"))) + raw
    if len(raw) != 38 or raw[-5] != 1 or hash256(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("unsupported synthetic WIF")
    if raw[0] not in (176, 130):
        raise ValueError("unexpected synthetic WIF network")
    return raw[1:33]


def subsidy(height, chain):
    halving_interval = 150 if chain == REGTEST.name else 840000
    halvings = height // halving_interval
    return 0 if halvings >= 64 else (150 * COIN) >> halvings


class WP5Node(PosNode):
    """PosNode with the regtest-only profile and one-shot reindex additions."""

    # Loading 386k block indexes has exceeded the inherited four-minute window.
    # This is one bounded wait for the same process, never a node-start retry.
    rpc_ready_laps = 4800

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.extra_args = []

    def arguments(self):
        args = super().arguments()
        if self.kind != "R" and self.rig.spec.name == REGTEST.name:
            args.append(f"-pqprofile={self.rig.profile}")
        if self.rig.spec.name == REGTEST.name:
            args.append("-checkpoints=0")
        args.extend(self.extra_args)
        return args

    def option_reasons(self):
        full_argv = self.argv
        self.argv = [arg for arg in full_argv
                     if arg.split("=", 1)[0] not in ("-pqprofile", "-reindex")]
        try:
            reasons = super().option_reasons()
        finally:
            self.argv = full_argv
        for argument in self.argv:
            name = argument.split("=", 1)[0]
            if name == "-pqprofile":
                reasons[name] = "P-only regtest rehearsal profile; never passed on main"
            elif name == "-reindex":
                reasons[name] = "revalidate the private chain and reproduce its UTXO state"
        return reasons


class WP5Rig(PosRig):
    # Release 82ff8754 computes min(0.8 * 150 * 100, DEFAULT_MAX_TIP_AGE).
    # Keep this as an assertion about the released IBD heuristic, never an
    # R option: the fix is to restore a recent shared clock, not relax validation.
    r_max_tip_age_seconds = 12000
    # A matching tip can remain transiently in IBD after a restart. Bound the
    # clearance wait to ten minutes; never turn it into a node-start retry.
    ibd_clear_laps = 2400
    ibd_clear_pause = 0.25
    clock_margin_seconds = 16

    def __init__(self, args, spec):
        self.profile = args.profile
        # PosRig pins WP3c/WP4's 39200 range in its constructor. Construct with
        # that inherited placeholder, then create only WP5's 39300-range nodes.
        requested_port_base = args.port_base
        args.port_base = 39200
        try:
            super().__init__(args, spec)
        finally:
            args.port_base = requested_port_base
        self.port_base = requested_port_base
        offsets = {"R": (0, 1), "P": (1, 2), "Q": (2, 0)}
        self.nodes = {
            name: WP5Node(self, name, old.kind, *offsets[name])
            for name, old in self.nodes.items()
        }
        self.last_clock_anchor = None
        self.last_clock_state = None
        # Latest observed stored tip per role survives temporary ring changes.
        self.recorded_clock_tips = {}
        self.last_stop_clock_time = None

    def clock_reanchor_required(self):
        return self.spec.name == MAIN.name and self.time_control == "fake"

    def anchor_clock_before_start(self):
        """Use stopped-node tips, or the last agreement on the first restart."""
        if not self.clock_reanchor_required():
            return False
        recorded = getattr(self, "recorded_clock_tips", {})
        headers = {name: recorded[name] for name in self.nodes if name in recorded}
        if headers:
            # A fresh-R has no stored header: its empty datadir must not become
            # the reference, while P's last stopped header remains authoritative.
            reference = max(headers, key=lambda name: (
                headers[name]["time"], headers[name]["height"], name))
            tip = headers[reference]
            medians = {name: int(header["mediantime"])
                       for name, header in headers.items()}
            stopped = {
                "agreement_moment": "last-running-node-set-before-stop",
                "reference_node": reference,
                "height": int(tip["height"]),
                "bestblockhash": tip["hash"],
                "tip_time": max(int(header["time"]) for header in headers.values()),
                "median_time_past": medians,
                "median_time_floor": max(medians.values()),
                "headers": headers,
            }
            self._anchor_clock(
                stopped, source="last-stopped-node-tips-with-median-floor",
                stop_clock_time=getattr(self, "last_stop_clock_time", None))
            return True
        agreed = getattr(self, "last_clock_state", None)
        if agreed is None:
            return False
        self._anchor_clock(
            agreed, source="last-agreed-p-header-with-all-node-median-floor")
        return True

    def _record_clock_before_stop(self):
        """Retain every running node's actual stored tip and the stop clock."""
        if not getattr(self, "started", False) or not self.clock_reanchor_required():
            return False
        if self.fake_anchor_ns is None or self.fake_real_anchor_ns is None:
            raise AgreementError("cannot retain a WP5 stop clock before fake-clock initialization")
        captured = {}
        for name, node in self.nodes.items():
            process = getattr(node, "process", None)
            if process is not None and process.poll() is not None:
                continue
            info = node.call("getblockchaininfo")
            block_hash = info["bestblockhash"]
            header = node.call("getblockheader", block_hash)
            if int(header["height"]) != int(info["blocks"]) or \
                    header.get("hash", block_hash) != block_hash:
                raise AgreementError(f"{name} stopped tip header differs from chain info")
            captured[name] = {
                "height": int(header["height"]), "hash": block_hash,
                "time": int(header["time"]), "mediantime": int(header["mediantime"]),
            }
        if not captured:
            return False
        if not hasattr(self, "recorded_clock_tips"):
            self.recorded_clock_tips = {}
        self.recorded_clock_tips.update(captured)
        fake_ns = self.fake_anchor_ns + \
            (time.time_ns() - self.fake_real_anchor_ns) * self.fake_scale
        self.last_stop_clock_time = fake_ns // 1_000_000_000
        return True

    def suspend_one_shot_options(self):
        # WP5Node.extra_args is exclusively for one-shot row options. They must
        # not turn the clock-discovery bootstrap into the measured reindex.
        saved = {name: list(node.extra_args) for name, node in self.nodes.items()}
        for node in self.nodes.values():
            node.extra_args.clear()
        return saved

    def restore_one_shot_options(self, saved):
        for name, node in self.nodes.items():
            node.extra_args[:] = saved[name]

    def _record_clock_agreement(self, rows, moment):
        """Retain exact header times and MTPs while every live node agrees."""
        headers = {}
        for name, row in rows.items():
            header = self.nodes[name].call("getblockheader", row["bestblockhash"])
            if int(header["height"]) != row["height"] or \
                    header.get("hash", row["bestblockhash"]) != row["bestblockhash"]:
                raise AgreementError(f"{name} agreed tip header differs from chain state")
            headers[name] = {
                "height": int(header["height"]),
                "time": int(header["time"]),
                "mediantime": int(header["mediantime"]),
            }
        tip = headers["P"]
        medians = {name: header["mediantime"] for name, header in headers.items()}
        self.last_clock_state = {
            "agreement_moment": moment,
            "reference_node": "P",
            "height": tip["height"],
            "bestblockhash": rows["P"]["bestblockhash"],
            "tip_time": tip["time"],
            "median_time_past": medians,
            "median_time_floor": max(medians.values()),
            "headers": headers,
        }

    def _anchor_clock(self, agreed, source, stop_clock_time=None):
        tip_time = int(agreed["tip_time"])
        medians = {name: int(value)
                   for name, value in agreed["median_time_past"].items()}
        median_floor = max(medians.values())
        previous_anchor = (None if self.fake_anchor_ns is None else
                           self.fake_anchor_ns // 1_000_000_000)
        stop_clock_age = (None if stop_clock_time is None else
                          int(stop_clock_time) - tip_time)
        # The stop clock is diagnostic only. Using it as a floor can leave the
        # newest tip too old for R while a restored ring is still starting.
        planned_anchor = aligned(max(tip_time, median_floor) + self.clock_margin_seconds)
        planned_tip_age = planned_anchor - tip_time
        if planned_tip_age > self.clock_margin_seconds:
            raise AgreementError(
                f"refusing WP5 start: planned tip age {planned_tip_age} exceeds "
                f"the {self.clock_margin_seconds}-second anchor margin")
        self.reset_fake_clock(tip_time, minimum_time=median_floor)
        row = dict(agreed)
        row.update({
            "source": source,
            "height": int(agreed["height"]),
            "tip_time": tip_time,
            "newest_tip_per_node": agreed["headers"],
            "median_time_past": medians,
            "median_time_floor": median_floor,
            "margin_seconds": self.clock_margin_seconds,
            "stop_clock_time": stop_clock_time,
            "stop_clock_age_seconds": stop_clock_age,
            "previous_anchor": previous_anchor,
            "anchor_time": self.mocktime,
            "tip_age_seconds": self.mocktime - tip_time,
            "r_max_tip_age_seconds": self.r_max_tip_age_seconds,
            "fake_scale": self.fake_scale,
        })
        if row["tip_age_seconds"] >= self.r_max_tip_age_seconds:
            raise AgreementError("re-anchored WP5 tip remains outside R's max tip age")
        if self.mocktime < median_floor:
            raise AgreementError("re-anchored WP5 clock precedes a node's median time past")
        for name, header in agreed["headers"].items():
            if self.mocktime < int(header["time"]):
                raise AgreementError(
                    f"refusing WP5 start: anchor {self.mocktime} precedes {name} "
                    f"recorded tip time {header['time']} at height {header['height']}")
        self.last_clock_anchor = row
        self.jsonl("clock-anchors.jsonl", row)
        self.log("CLOCK_ANCHOR " + json.dumps({
            "source": source, "reference_node": row["reference_node"],
            "height": row["height"], "tip_time": tip_time,
            "anchor_time": self.mocktime, "tip_age_seconds": row["tip_age_seconds"],
            "median_time_floor": median_floor,
            "margin_seconds": self.clock_margin_seconds,
            "stop_clock_time": stop_clock_time,
        }, sort_keys=True))

    def reanchor_clock(self):
        """Discover restored headers only during the no-agreement bootstrap."""
        infos = {}
        headers = {}
        for name, node in self.nodes.items():
            info = node.call("getblockchaininfo")
            header = node.call("getblockheader", info["bestblockhash"])
            if header["height"] != info["blocks"]:
                raise AgreementError(f"{name} restored tip header height differs from chain info")
            infos[name] = info
            headers[name] = header
        reference = "R" if "R" in self.nodes else "fresh-R" if "fresh-R" in self.nodes else None
        if reference is None:
            raise AgreementError("WP5 bootstrap clock anchor requires R or fresh-R")
        tip = headers[reference]
        medians = {name: int(header["mediantime"]) for name, header in headers.items()}
        agreed = {
            "agreement_moment": "initial-live-bootstrap",
            "reference_node": reference,
            "height": int(tip["height"]),
            "bestblockhash": infos[reference]["bestblockhash"],
            "tip_time": int(tip["time"]),
            "median_time_past": medians,
            "median_time_floor": max(medians.values()),
            "headers": {name: {"height": int(header["height"]),
                               "time": int(header["time"]),
                               "mediantime": medians[name]}
                        for name, header in headers.items()},
        }
        self._anchor_clock(
            agreed, source="initial-live-bootstrap-with-all-node-median-floor")

    def identity(self, node):
        item = super().identity(node)
        if self.spec.name == REGTEST.name:
            item["role"] = node.name + "-P-rehearsal"
            item["released_binary"] = False
        return item

    def stop_all(self):
        # Capture before any RPC shutdown: a fixture block may be newer than the
        # last agreement, and every restart path in PosRig/Driver funnels here.
        try:
            try:
                self._record_clock_before_stop()
            finally:
                super().stop_all()
        finally:
            if self.spec.name == MAIN.name and self.wine_prefix.exists():
                # MainParamsRig has already issued wineserver -k. Wait for that exact
                # private server to die before a fixed-port restart; ss alone cannot
                # observe Wine's transient Windows socket ownership (bind error 10013).
                subprocess.run(
                    [str(self.wine_root / "usr/lib/wine/wineserver64"), "-w"],
                    env=self.wine_release.environment(), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=90, check=True,
                )

    def _state_rows(self):
        infos = {}
        rows = {}
        for name, node in self.nodes.items():
            infos[name] = node.call("getblockchaininfo")
            rows[name] = normalized_state(infos[name], node.call("gettxoutsetinfo"))
        return rows, infos

    @staticmethod
    def _zero_ibd_delays(rows):
        return {name: {"wall_seconds": 0.0, "fake_elapsed_seconds": 0.0}
                for name in rows}

    def _wait_for_ibd_clearance(self, moment, rows, infos):
        """Poll only after compared fields match; retain each node's clear delay."""
        delays = self._zero_ibd_delays(rows)
        pending = [name for name, row in rows.items() if row["initialblockdownload"]]
        if not pending:
            return rows, delays
        started = time.monotonic()
        for lap in range(self.ibd_clear_laps):
            for name in list(pending):
                infos[name] = self.nodes[name].call("getblockchaininfo", quiet=True)
                if infos[name].get("initialblockdownload") is False:
                    delays[name] = elapsed_measurement(started, self.fake_scale)
                    pending.remove(name)
            if not pending:
                # Re-read every compared field after the wait. A chain or UTXO
                # change is still an agreement failure, never hidden by IBD clearing.
                rows, infos = self._state_rows()
                compare_state_rows(rows)
                return rows, delays
            if lap + 1 < self.ibd_clear_laps:
                time.sleep(self.ibd_clear_pause)
        name = pending[0]
        raise AgreementError(
            f"timeout waiting for WP5 IBD clearance at {moment}: node {name} "
            "last getblockchaininfo=" + json.dumps(infos[name], sort_keys=True))

    def receipt(self, moment, extra=None):
        if moment == "ring-connected":
            extra = dict(extra or {})
            clock_anchor = getattr(self, "last_clock_anchor", None)
            if clock_anchor is not None:
                extra["clock_anchor"] = clock_anchor
            rows, infos = self._state_rows()
            try:
                compare_state_rows(rows)
            except AgreementError:
                # A fresh ring legitimately connects before its heights match;
                # preserve that synchronization receipt and its immediate state.
                pass
            else:
                rows, delays = self._wait_for_ibd_clearance(moment, rows, infos)
                extra = dict(extra or {})
                extra["ibd_clear_delays"] = delays
        return super().receipt(moment, extra)

    def agreement(self, moment, allow_ibd=False):
        rows, infos = self._state_rows()
        # State mismatches fail before any sleep, exactly as they did previously.
        compare_state_rows(rows)
        delays = self._zero_ibd_delays(rows)
        if not allow_ibd:
            rows, delays = self._wait_for_ibd_clearance(moment, rows, infos)
        self._record_clock_agreement(rows, moment)
        self.last_states = rows
        summary = {
            "moment": moment,
            "height": rows["P"]["height"],
            "bestblockhash": rows["P"]["bestblockhash"],
            "chainwork": rows["P"]["chainwork"],
            "utxo_hash": rows["P"]["utxo_hash"],
            "agreement": True,
            "ibd_clear_delays": delays,
            "pq_mldsa": {name: pq_status(node.call("getblockchaininfo"))
                         for name, node in self.nodes.items()},
        }
        self.jsonl("agreement.jsonl", summary | {"states": rows})
        receipt = self.receipt(moment, {"agreement": summary})
        validate_receipt(receipt)
        return rows


class SyntheticPosBlock(pq.Block):
    """Signed PoS block with chain-specific bits, subsidy and main MPoS outputs."""

    def __init__(self, *args, bits, fees, mpos_scripts, chain, **kwargs):
        self.bits = bits
        self.fees = fees
        self.mpos_scripts = mpos_scripts
        self.chain = chain
        super().__init__(*args, **kwargs)

    def build(self):
        cb = CTransaction()
        cb.nVersion = 2
        cb.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF),
                        CScript([self.height, self.tag.encode()]), 0xFFFFFFFF)]
        cb.vout = [CTxOut(0, b"")]
        txid, index, amount = self.stake
        inputs = [(txid, index, self.kernel_script)]
        total = amount
        if self.extra:
            more_txid, more_index, more_amount = self.extra
            inputs.append((more_txid, more_index, None))
            total += more_amount
        reward = self.fees + subsidy(self.height, self.chain)
        if self.mpos_scripts:
            piece = reward // 10
            staker_credit = total + piece + reward % 10
        else:
            piece = 0
            staker_credit = total + reward
        coinstake = base.make_tx(inputs, [(0, b""), (staker_credit, base.P2PK)])
        for input_index, (script_sig, witness) in self.input_overrides.items():
            if script_sig is not None:
                coinstake.vin[input_index].scriptSig = script_sig
            if witness is not None:
                pq.set_witness(coinstake, input_index, witness)
        for script in self.mpos_scripts:
            coinstake.vout.append(CTxOut(piece, script))
        # LegacySignatureHash commits to every output. base.make_tx signs the
        # kernel before the main-chain MPoS outputs are appended, so re-sign only
        # after the coinstake has its final output set (the signature is identical
        # in the no-MPoS rehearsal). Independent PQ input overrides stay untouched.
        base.sign_p2pk_input(coinstake, 0, self.kernel_script)
        coinstake.rehash()
        if any(not tx.wit.is_null() for tx in [coinstake] + self.txs):
            root = base.merkle([0, 0] + [tx.calc_sha256(True) for tx in self.txs])
            commitment = hash256(ser_uint256(root) + ser_uint256(0))
            cb.vout.append(CTxOut(0, b"\x6a\x24\xaa\x21\xa9\xed" + commitment))
            pq.set_witness(cb, 0, [ser_uint256(0)])
        cb.rehash()
        self.vtx = [cb, coinstake] + self.txs
        self.merkle = base.merkle([tx.sha256 for tx in self.vtx])
        header = (struct.pack("<i", self.version) + ser_uint256(self.prev) +
                  ser_uint256(self.merkle) + struct.pack("<III", self.ntime, self.bits, 0))
        stake = ser_uint256(int(txid, 16)) + struct.pack("<I", index)
        self.hash = hash256(header)[::-1].hex()
        signature = base.KEY.sign_ecdsa(hash256(header + stake))
        if len(self.vtx) >= 253:
            raise RuntimeError("WP5 fixture exceeds one-byte transaction count")
        self.hex = (header + stake + ser_string(signature) + bytes([len(self.vtx)]) +
                    b"".join(tx.serialize_with_witness() for tx in self.vtx)).hex()


class SyntheticChain:
    """Adapter reusing the existing PQ signer and P2P transport with PosRig."""

    def __init__(self, rig, oqs_harness):
        self.rig = rig
        self.keys = {}
        self.scripts = {}
        self.values = {}
        self.current_kernel_script = None
        pq.set_profile(rig.profile)
        pq.OQS_HARNESS = Path(oqs_harness).resolve()
        pq.VERIFY_BENCH = pq.OQS_HARNESS.with_name("pq-verify-bench")
        if not pq.OQS_HARNESS.is_file() or not pq.VERIFY_BENCH.is_file():
            raise RuntimeError("WP5 requires the pinned OQS harness and verification probe")
        cap.CAP = dict(MAIN_CAP)
        cap.KEY = pq.MlDsaKey()
        cap.PQ_SCRIPT = cap.KEY.script()
        cap.WRAPPED_SCRIPT = pq.p2sh_script(cap.PQ_SCRIPT)
        cap.NATIVE = []
        cap.WRAPPED = []
        cap.CLASSICAL = []
        cap.POW_COINS = []
        base.NODES.clear()
        for name, node in rig.nodes.items():
            base.NODES[name] = {"p2p": node.p2p, "rpc": node.rpc_port,
                                "password": node.password, "now": rig.mocktime}
        base.RUN = rig.workdir / "nodes"
        base._log = rig._log
        base.log = rig.log
        pq.log = rig.log
        cap.log = rig.log
        base.results.clear()
        self.sent_stake_pairs = set()
        self.invalid_pair_records = {}
        base.stake_pool = []
        base.stake_heights = {}
        base.last_time = rig.mocktime
        base.POS_BITS = 0x207FFFFF
        base.MAGIC = bytes.fromhex("fbc0b6db" if rig.spec.name == MAIN.name else "f1ed86c2")
        base.set_time = lambda _value: None  # Nodes share fakeclock; main has no RPC setmocktime.

        def rpc(name, method, *params, quiet=False):
            return rig.nodes[name].call(method, *params, quiet=quiet)

        base.rpc = rpc
        pq.rpc = rpc
        cap.rpc = rpc
        base.sign_p2pk_input = self.sign_input
        base.kernel_ok = self.kernel_ok

    def sync_nodes(self):
        """Refresh the adapter after PosRig restarts generate new RPC passwords."""
        for name, node in self.rig.nodes.items():
            base.NODES[name] = {"p2p": node.p2p, "rpc": node.rpc_port,
                                "password": node.password, "now": self.rig.mocktime}

    @staticmethod
    def is_p2pkh(script):
        return len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac"

    @staticmethod
    def is_p2pk(script):
        return len(script) in (35, 67) and script[-1:] == b"\xac"

    def key_for_address(self, node, address):
        secret = decode_wif(node.call("dumpprivkey", address))
        key = ECKey()
        key.set(secret, True)
        return key

    def select_key(self, coin):
        key = self.keys[coin[:2]]
        base.KEY = key
        public = key.get_pubkey().get_bytes()
        base.P2PK = CScript([public, OP_CHECKSIG])
        pq.P2PK = base.P2PK
        return key

    def sign_input(self, tx, index, script):
        sighash, error = LegacySignatureHash(script, tx, index, SIGHASH_ALL)
        if error is not None:
            raise RuntimeError(f"cannot sign synthetic input: {error}")
        signature = base.KEY.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
        if self.is_p2pkh(script):
            tx.vin[index].scriptSig = CScript([signature, base.KEY.get_pubkey().get_bytes()])
        else:
            tx.vin[index].scriptSig = CScript([signature])

    def load_wallet_coins(self):
        node = self.rig.nodes["P"]
        base.stake_pool = []
        base.stake_heights = {}
        for item in node.call("listunspent", 100):
            script = CScript(bytes.fromhex(item["scriptPubKey"]))
            if not (self.is_p2pkh(script) or self.is_p2pk(script)) or "address" not in item:
                continue
            coin = (item["txid"], item["vout"], round(item["amount"] * COIN))
            transaction = node.call("gettransaction", coin[0])
            header = node.call("getblockheader", transaction["blockhash"])
            self.values[coin[:2]] = coin[2]
            self.scripts[coin[:2]] = script
            self.keys[coin[:2]] = self.key_for_address(node, item["address"])
            base.stake_heights[coin[:2]] = (header["height"], transaction["blockhash"])
            base.stake_pool.append(coin)
        if not base.stake_pool:
            raise RuntimeError("P has no mature classical P2PK/P2PKH wallet kernels")

    def kernel_ok(self, prev_hash, ntime, stake):
        previous = self.rig.nodes["P"].call("getblock", prev_hash)
        txid, index, value = stake
        coin_block = self.rig.nodes["P"].call(
            "getblockheader", base.stake_heights[(txid, index)][1])
        payload = (ser_uint256(int(previous["modifier"], 16)) +
                   struct.pack("<I", coin_block["time"]) + ser_uint256(int(txid, 16)) +
                   struct.pack("<II", index, ntime))
        proof = int.from_bytes(hash256(payload), "little")
        target = (uint256_from_compact(base.POS_BITS) * value) % (1 << 256)
        return proof <= target

    def mpos_scripts(self, parent_height):
        if self.rig.spec.name != MAIN.name or parent_height < MAIN.first_mpos:
            return []
        result = []
        for height in range(parent_height - 100, parent_height - 109, -1):
            block_hash = self.rig.nodes["P"].call("getblockhash", height)
            block = self.rig.nodes["P"].call("getblock", block_hash, 2)
            script = bytes.fromhex(block["tx"][1]["vout"][1]["scriptPubKey"]["hex"])
            if self.is_p2pk(script):
                key_hash = native_hash160(script[1:-1])
            elif self.is_p2pkh(script):
                key_hash = script[3:23]
            else:
                raise RuntimeError(f"unsupported historical MPoS stake script at {height}")
            result.append(CScript([OP_DUP, OP_HASH160, key_hash, OP_EQUALVERIFY, OP_CHECKSIG]))
        return result

    def transaction_fees(self, transactions):
        total = 0
        for tx in transactions:
            input_value = 0
            for vin in tx.vin:
                outpoint = (f"{vin.prevout.hash:064x}", vin.prevout.n)
                if outpoint not in self.values:
                    coin = self.rig.nodes["P"].call("gettxout", outpoint[0], outpoint[1], False)
                    if coin is None:
                        raise RuntimeError("WP5 fixture input is not in the parent UTXO set")
                    self.values[outpoint] = round(coin["value"] * COIN)
                input_value += self.values[outpoint]
            total += input_value - sum(out.nValue for out in tx.vout)
        if total < 0:
            raise RuntimeError("negative synthetic fixture fee")
        return total

    def shared_clock_time(self):
        """Read the same accelerated clock that every WP5 node observes."""
        if self.rig.time_control != "fake":
            raise AgreementError("WP5 synthetic blocks require the shared fake clock")
        return fake_time_ns(
            time.time_ns(), self.rig.fake_real_anchor_ns,
            self.rig.fake_anchor_ns, self.rig.fake_scale) // 1_000_000_000

    def wait_for_shared_clock(self, timestamp, tag):
        """Wait a bounded interval instead of constructing a future block."""
        current = self.shared_clock_time()
        if current >= timestamp:
            return
        fake_lag = timestamp - current
        scale = self.rig.fake_scale
        # Four polling laps per wall second, plus two laps of rounding margin.
        # Cap even malformed far-future parents at forty minutes of wall time.
        laps = min(9600, max(1, (4 * fake_lag + scale - 1) // scale + 2))
        self.rig.log(f"WP5_CLOCK_WAIT tag={tag} timestamp={timestamp} "
                     f"shared_clock={current} laps={laps}")
        self.rig.wait_for(
            f"shared fake clock to reach {timestamp} for {tag}",
            lambda: self.shared_clock_time() >= timestamp, laps=laps, pause=0.25)

    @staticmethod
    def stake_pair(block):
        """Return the network-visible proof-of-stake identity for evidence."""
        txid, index, _ = block.stake
        return {"prevout": f"{txid}:{index}", "time": block.ntime}

    def record_invalid_pairs(self, bad, repairs):
        """Retain both sides of an invalid/repair sequence for its row result."""
        record = {
            "invalid": self.stake_pair(bad),
            "repairs": [self.stake_pair(block) for block in repairs],
        }
        if not hasattr(self, "invalid_pair_records"):
            self.invalid_pair_records = {}
        self.invalid_pair_records[bad.hash] = record
        return record

    def make_block(self, prev, tag, txs=(), kernel=None, extra=None,
                   input_overrides=None, coinstake_pq=False):
        node = self.rig.nodes["P"]
        parent = node.call("getblockheader", prev)
        height = parent["height"] + 1
        template = node.call("getblocktemplate", {"rules": ["segwit", "pqmldsa"]})
        base.POS_BITS = int(template["bits"], 16)
        # The parent's consensus floor and the current shared clock are the only
        # time sources. A previous invalid block or an old template/restart clock
        # must never push a repair into the future.
        first_time = aligned(max(self.shared_clock_time(), parent["time"] + 16,
                                 parent["mediantime"] + 16))
        transaction_inputs = {(f"{vin.prevout.hash:064x}", vin.prevout.n)
                              for tx in txs for vin in tx.vin}
        available = [coin for coin in base.stake_pool
                     if coin[:2] not in transaction_inputs]
        # Prefer the requested repair kernel at a later valid slot. If its
        # bounded search is exhausted, a different mature input avoids reusing
        # any (stake prevout, nTime) pair already sent by this driver.
        candidates = ([kernel] + [coin for coin in available
                                  if coin[:2] != kernel[:2]]
                      if kernel is not None else available)
        sent_stake_pairs = getattr(self, "sent_stake_pairs", set())
        selected = None
        now = first_time
        for candidate in candidates:
            for _ in range(96):
                pair = (candidate[0], candidate[1], now)
                unused = pair not in sent_stake_pairs
                if unused and self.kernel_ok(prev, now, candidate):
                    selected = candidate
                    break
                now += 16
            if selected is not None:
                break
            now = first_time
        if selected is None:
            raise RuntimeError(f"no unused WP5 synthetic kernel found for {tag}")
        if selected in base.stake_pool:
            base.stake_pool.remove(selected)
        self.select_key(selected)
        base.last_time = now
        self.wait_for_shared_clock(now, tag)
        construction_clock = self.shared_clock_time()
        if now != aligned(now) or now <= parent["mediantime"] or now > construction_clock:
            raise AgreementError(
                f"invalid WP5 block-time interval for {tag}: nTime={now}, "
                f"parent_median={parent['mediantime']}, shared_clock={construction_clock}")
        block = SyntheticPosBlock(
            prev, height, now, selected, list(txs), tag, False,
            self.scripts[selected[:2]], extra, input_overrides or {},
            bits=base.POS_BITS, fees=self.transaction_fees(txs),
            mpos_scripts=self.mpos_scripts(parent["height"]), chain=self.rig.spec.name,
        )
        if coinstake_pq:
            total = block.vtx[1].vout[1].nValue
            block.vtx[1].vout[1].nValue = 1
            block.vtx[1].vout.append(CTxOut(total - 1, cap.PQ_SCRIPT))
            self.seal(block)
        return block

    def seal(self, block):
        self.select_key(block.stake)
        block.vtx[0].rehash()
        self.sign_input(block.vtx[1], 0, self.scripts[block.stake[:2]])
        block.vtx[1].rehash()
        block.merkle = base.merkle([tx.sha256 for tx in block.vtx])
        header = (struct.pack("<i", block.version) + ser_uint256(block.prev) +
                  ser_uint256(block.merkle) + struct.pack("<III", block.ntime, block.bits, 0))
        txid, index, _ = block.stake
        stake = ser_uint256(int(txid, 16)) + struct.pack("<I", index)
        block.hash = hash256(header)[::-1].hex()
        signature = base.KEY.sign_ecdsa(hash256(header + stake))
        block.hex = (header + stake + ser_string(signature) + bytes([len(block.vtx)]) +
                     b"".join(tx.serialize_with_witness() for tx in block.vtx)).hex()
        return block

    def debug_path(self, name):
        node = self.rig.nodes[name]
        return node.datadir / ("regtest" if self.rig.spec.name == REGTEST.name else "") / "debug.log"

    def deliver(self, name, block):
        self.sync_nodes()
        base.NODES[name]["now"] = block.ntime
        pair = (block.stake[0], block.stake[1], block.ntime)
        if not hasattr(self, "sent_stake_pairs"):
            self.sent_stake_pairs = set()
        if pair not in self.sent_stake_pairs:
            self.rig.log(f"WP5_STAKE_PAIR tag={block.tag} "
                         f"prevout={block.stake[0]}:{block.stake[1]} time={block.ntime}")
        self.sent_stake_pairs.add(pair)
        outcome = base.deliver_block(name, block)
        # Invalid PoS headers can close the harness connection. The caller must
        # still inspect status/debug logs; valid rows separately require the tip.
        self.rig.log(f"P2P {name} {block.tag} outcome={outcome}")
        return outcome

    def status(self, name, block_hash):
        return base.block_status(name, block_hash)

    def require_p_repair_acceptance(self, block):
        """Never extend a repair that P rejected; preserve P's exact log text."""
        actual = self.rig.nodes["P"].call("getbestblockhash")
        if actual == block.hash:
            return
        debug = self.rig.debug_excerpt(self.rig.nodes["P"])
        raise AgreementError(
            f"P did not accept {block.tag} at height {block.height}: "
            f"best={actual}, expected={block.hash}; P debug: {debug}")

    def deliver_repair(self, block):
        for name in self.rig.nodes:
            self.deliver(name, block)
        self.require_p_repair_acceptance(block)

    def require_invalid_rejection(self, name, block, reason, best_before, text, outcome):
        """Prove rejection from this node's state and log, never its P2P outcome."""
        node = self.rig.nodes[name]
        tips = node.call("getchaintips")
        status = next((tip["status"] for tip in tips if tip["hash"] == block.hash),
                      "not-in-chain-tips")
        best_after = node.call("getbestblockhash")
        reason_lines = [line.strip() for line in text.splitlines()
                        if block.hash in line and reason in line]
        proof = {
            "event": "invalid-rejection", "node": name, "tag": block.tag,
            "height": block.height, "hash": block.hash, "reason": reason,
            "status": status, "best_before": best_before, "best_after": best_after,
            "p2p_outcome": outcome, "reject_log": reason_lines[0] if reason_lines else None,
        }
        if status != "invalid" or best_after != best_before or not reason_lines:
            proof["debug_tail"] = text[-2000:]
            raise AgreementError(
                f"{name} did not reject {block.tag} with {reason}: " +
                json.dumps(proof, sort_keys=True))
        self.rig.jsonl("rejections.jsonl", proof)
        return proof

    def deliver_invalid(self, name, block, reason, mandatory=False):
        """Deliver one invalid fixture and retain node-specific rejection evidence."""
        path = self.debug_path(name)
        offset = path.stat().st_size if path.exists() else 0
        best_before = self.rig.nodes[name].call("getbestblockhash")
        outcome = self.deliver(name, block)
        text = path.read_bytes()[offset:].decode(errors="replace") if path.exists() else ""
        if self.rig.spec.name == MAIN.name and name == "R":
            best_after = self.rig.nodes[name].call("getbestblockhash")
            proof = {
                "event": "temporary-acceptance", "node": name, "tag": block.tag,
                "height": block.height, "hash": block.hash, "reason": reason,
                "best_before": best_before, "best_after": best_after,
                "p2p_outcome": outcome,
            }
            if best_after != block.hash:
                proof["tips"] = self.rig.nodes[name].call("getchaintips")
                proof["debug"] = self.rig.debug_excerpt(self.rig.nodes[name])
                raise ChainRejected(json.dumps(proof, sort_keys=True))
            return proof
        proof = self.require_invalid_rejection(
            name, block, reason, best_before, text, outcome)
        if mandatory and "mandatory-script-verify-flag-failed" not in text:
            raise AgreementError(f"{name} rejection was not a mandatory script failure")
        return proof

    def require_reorganisation(self, bad, valid_tip):
        """Require R to leave the invalid block and return to P's valid chain."""
        p_best = self.rig.nodes["P"].call("getbestblockhash")
        r_best = self.rig.nodes["R"].call("getbestblockhash")
        status = self.status("R", bad.hash)
        proof = {
            "event": "reorganisation", "node": "R", "invalid_hash": bad.hash,
            "p_best": p_best, "r_best": r_best, "valid_tip": valid_tip,
            "invalid_status": status,
        }
        if p_best != valid_tip or r_best != p_best or status != "valid-fork":
            raise ChainRejected(
                "R did not reorganize the temporarily accepted invalid block: " +
                json.dumps(proof, sort_keys=True))
        self.rig.jsonl("rejections.jsonl", proof)
        return proof

    def invalid_block(self, prev, tag, reason, txs=(), mandatory=False, **kwargs):
        bad = self.make_block(prev, tag, txs, **kwargs)
        deliveries = [self.deliver_invalid(name, bad, reason, mandatory)
                      for name in ("P", "Q", "R")]
        self.rig.jsonl("invalid-blocks.jsonl", {
            "tag": tag, "height": bad.height, "hash": bad.hash, "reason": reason,
            "tips": {name: node.call("getchaintips") for name, node in self.rig.nodes.items()},
            "deliveries": deliveries,
            "old_role_temporarily_accepted": self.rig.spec.name == MAIN.name,
        })
        first = self.make_block(prev, tag + "-repair-1", kernel=bad.stake)
        self.deliver_repair(first)
        if self.rig.spec.name == REGTEST.name:
            self.rig.wait_for("P-only WP5 repair", lambda: all(
                node.call("getbestblockhash", quiet=True) == first.hash
                for node in self.rig.nodes.values()), laps=480, pause=0.25)
            if self.status("P", bad.hash) != "invalid":
                raise AgreementError("P lost the invalid marking after repair")
            self.record_invalid_pairs(bad, [first])
            return first.hash, bad.hash
        second = self.make_block(first.hash, tag + "-repair-2")
        self.deliver_repair(second)
        self.rig.wait_for("valid WP5 repair branch", lambda: all(
            node.call("getbestblockhash", quiet=True) == second.hash
            for node in self.rig.nodes.values()), laps=480, pause=0.25)
        if self.status("P", bad.hash) != "invalid":
            raise AgreementError("P lost the invalid marking after repair")
        self.require_reorganisation(bad, second.hash)
        self.record_invalid_pairs(bad, [first, second])
        return second.hash, bad.hash


class Driver:
    def __init__(self, args):
        self.args = args
        self.workdir = Path(args.workdir).resolve()
        self.spec = MAIN if args.mode == "main" else REGTEST
        validate_profile(self.spec.name, args.profile)
        self.rows = select_rows(args.rows)
        self.producer = "P"
        self.rig = None
        self.chain = None
        self.row_results = []

    def prepare(self):
        if str(self.workdir).startswith("/mnt/"):
            raise RuntimeError("WP5 node workdir must be outside /mnt")
        if self.workdir.exists() and any(item.name != "supervisor.lock"
                                         for item in self.workdir.iterdir()):
            raise RuntimeError("WP5 requires a new or empty workdir")
        self.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.rig = WP5Rig(self.args, self.spec)
        self.rig.check_isolation("wp5-start")
        ephemeral_range = isolate_wp5_ephemeral_range()
        self.rig.log(f"WP5-EPHEMERAL-RANGE {ephemeral_range}; fixed ports 39300-39399 excluded")
        self.rig.setup_assets()
        metadata = self.rig.load_snapshot(self.args.snapshot_source)
        if metadata.get("p_source_commit") != self.args.p_source_commit or \
                metadata.get("p_binary_sha256") != self.args.p_sha256:
            raise RuntimeError("snapshot and caller P identities differ")
        tip_time = metadata["tip_time"]
        self.rig.reset_fake_clock(tip_time)
        if self.args.profile == "mldsa44":
            for node in self.rig.nodes.values():
                node.extra_args.append("-reindex=1")
        self.rig.start_all()
        if self.args.profile == "mldsa44":
            self.rig.wait_for("initial ML-DSA-44 profile reindex", lambda: all(
                node.call("getbestblockhash", quiet=True) == metadata["bestblockhash"] and
                node.call("getblockcount", quiet=True) == metadata["height"]
                for node in self.rig.nodes.values()), laps=4800, pause=0.25)
            for node in self.rig.nodes.values():
                node.extra_args.remove("-reindex=1")
        states = self.rig.agreement("wp5-restored-actual-tip")
        actual = restored_tip(states, self.rig.nodes["P"].call(
            "getblockheader", states["P"]["bestblockhash"]))
        self.rig.jsonl("restored-tip.json", {
            "snapshot_metadata": {"height": metadata["height"],
                                  "bestblockhash": metadata["bestblockhash"],
                                  "tip_time": tip_time},
            "actual": actual,
        })
        if actual != {"height": metadata["height"],
                      "bestblockhash": metadata["bestblockhash"], "tip_time": tip_time}:
            self.rig.log("WP5-SNAPSHOT-METADATA-DIFFERS " + json.dumps({
                "metadata": {"height": metadata["height"],
                             "bestblockhash": metadata["bestblockhash"], "tip_time": tip_time},
                "actual": actual,
            }, sort_keys=True))
            self.rig.reset_fake_clock(actual["tip_time"])
            self.rig.restart_all()
        if self.args.expand_rehearsal:
            self.chain = SyntheticChain(self.rig, self.args.oqs_harness)
            self.expand_rehearsal()
        else:
            target_hash = actual["bestblockhash"]
            target_height = actual["height"]
            self.rig.wait_for("actual snapshot tip after optional profile reindex", lambda: all(
                node.call("getbestblockhash", quiet=True) == target_hash and
                node.call("getblockcount", quiet=True) == target_height
                for node in self.rig.nodes.values()), laps=4800, pause=0.25)
        self.rig.agreement("wp5-active-start")
        for name, node in self.rig.nodes.items():
            info = node.call("getblockchaininfo")
            validate_active_profile(info, self.args.profile,
                                    released_old=self.spec.name == MAIN.name and node.kind == "R")
        if self.chain is None:
            self.chain = SyntheticChain(self.rig, self.args.oqs_harness)
        self.chain.load_wallet_coins()
        if any(row == "valid-pq" or row in INVALID_ROWS for row in self.rows):
            self.prepare_fixtures()

    def expand_rehearsal(self):
        """Rebuild the copied regtest fixture with enough synthetic PoS kernels.

        This is P-only setup, never a main or released-R path. It starts from the
        supplied ACTIVE copy, discards its local branch after height 1, and uses
        the same regtest PoW cutoff and PQ activation windows with 109 P2PK coins.
        """
        if self.spec.name != REGTEST.name:
            raise RuntimeError("fixture expansion is rehearsal-only")
        self.chain.load_wallet_coins()
        for node in self.rig.nodes.values():
            while node.call("getblockcount") > 1:
                node.call("invalidateblock", node.call("getbestblockhash"))
        hashes = []
        for _ in range(109):
            key = ECKey()
            key.set(secrets.token_bytes(32), True)
            secret = key.get_bytes()
            wif = base58check(bytes([130]) + secret + b"\x01")
            self.rig.nodes["P"].call("importprivkey", wif, "wp5-expanded-kernel", False)
            public = key.get_pubkey().get_bytes()
            descriptor = self.rig.nodes["P"].call("getdescriptorinfo", f"pk({public.hex()})")["descriptor"]
            hashes.extend(self.rig.nodes["R"].call("generatetodescriptor", 1, descriptor, 10000000))
        if len(hashes) != 109:
            raise RuntimeError("regtest expansion did not generate 109 independent P2PK coinbases")
        self.rig.wait_for("expanded regtest PoW cutoff", lambda: all(
            node.call("getblockcount", quiet=True) == 110 and
            node.call("getbestblockhash", quiet=True) == hashes[-1]
            for node in self.rig.nodes.values()), laps=480, pause=0.25)
        self.rig.stake_one("R")
        self.rig.restart_all()
        self.chain.sync_nodes()
        while self.rig.nodes["P"].call("getblockcount") < self.rig.plan.active_since:
            self.rig.stake_one("P")
        self.rig.restart_all()
        self.chain.sync_nodes()
        self.rig.jsonl("rehearsal-expansion.json", {
            "source": "copy of ACTIVE regtest snapshot, locally invalidated to height 1",
            "new_p2pk_coinbases": 109, "last_pow": 110,
            "active_height": self.rig.plan.active_since,
            "bestblockhash": self.rig.nodes["P"].call("getbestblockhash"),
        })
        self.chain.load_wallet_coins()

    def stake(self, role=None):
        actual_role = role or self.producer
        row = self.rig.stake_one(actual_role)
        block = self.rig.nodes[actual_role].call("getblock", row["hash"], 2)
        staked = {(vin["txid"], vin["vout"]) for vin in block["tx"][1]["vin"]}
        base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in staked]
        # Leave no wallet staker running while later RPC/fixture steps execute.
        self.rig.restart_all()
        self.chain.sync_nodes()
        return row

    def prepare_fixtures(self):
        node = self.rig.nodes[self.producer]
        funding = max(node.call("listunspent", 100),
                      key=lambda item: item["amount"], default=None)
        if funding is None or funding["amount"] < 12:
            raise RuntimeError("P lacks a mature synthetic fixture funding output")
        coin = (funding["txid"], funding["vout"], round(funding["amount"] * COIN))
        script = CScript(bytes.fromhex(funding["scriptPubKey"]))
        self.chain.values[coin[:2]] = coin[2]
        key = self.chain.key_for_address(node, funding["address"])
        base.KEY = key
        # ML-DSA-44's smaller witnesses need roughly 98 equal-shape spends to
        # cross 400000 WU; ML-DSA-65 needs roughly 71. Keep the proven 65 fixture.
        native_count = 90 if self.args.profile == "mldsa65" else 110
        wrapped_count = 4
        value = COIN // 10
        outputs = [(value, cap.PQ_SCRIPT)] * native_count
        outputs += [(value, cap.WRAPPED_SCRIPT)] * wrapped_count
        outputs.append((coin[2] - (native_count + wrapped_count) * value - FEE, script))
        tx = base.make_tx([(coin[0], coin[1], script)], outputs)
        node.call("sendrawtransaction", ToHex(tx))
        self.stake()
        cap.NATIVE.extend(pq.outpoint(tx, index) for index in range(native_count))
        cap.WRAPPED.extend(pq.outpoint(tx, index) for index in range(native_count, native_count + wrapped_count))
        for outpoint in cap.NATIVE + cap.WRAPPED:
            self.chain.values[outpoint[:2]] = outpoint[2]
        if coin[:2] in base.stake_heights:
            base.stake_pool = [item for item in base.stake_pool if item[:2] != coin[:2]]
        self.rig.receipt("wp5-pq-fixtures", {"native_outputs": native_count,
                                             "wrapped_outputs": wrapped_count})
        self.rig.jsonl("fixtures.json", {"funding_txid": tx.hash, "native": native_count,
                                         "wrapped": wrapped_count, "amount_per_output": value})

    def confirm_transactions(self, tag, transactions, expected):
        transactions = list(transactions)
        if not transactions:
            transactions = []
            for txid in expected:
                raw = None
                for node in self.rig.nodes.values():
                    try:
                        raw = node.call("getrawtransaction", txid, quiet=True)
                        break
                    except Exception:
                        continue
                if raw is None:
                    raise AgreementError(f"no WP5 role exposes intended transaction {txid}")
                tx = FromHex(CTransaction(), raw)
                tx.rehash()
                transactions.append(tx)
        previous = self.rig.nodes["P"].call("getbestblockhash")
        block = self.chain.make_block(previous, "wp5-" + tag, transactions)
        for name in self.rig.nodes:
            self.chain.deliver(name, block)
        self.rig.wait_for(tag + " acceptance", lambda: all(
            node.call("getbestblockhash", quiet=True) == block.hash
            for node in self.rig.nodes.values()), laps=480, pause=0.25)
        spent = {(f"{vin.prevout.hash:064x}", vin.prevout.n)
                 for tx in transactions for vin in tx.vin}
        base.stake_pool = [coin for coin in base.stake_pool if coin[:2] not in spent]
        self.rig.tip_time = block.ntime
        data = self.rig.nodes["P"].call("getblock", block.hash, 2)
        present = {tx["txid"] for tx in data["tx"]}
        if not set(expected).issubset(present):
            raise AgreementError(f"{tag} did not confirm every intended transaction")
        return {"hash": block.hash, "height": block.height, "time": block.ntime,
                "construction": "signed synthetic PoS"}

    def valid_pq(self):
        old = self.rig.nodes["R"]
        # Funding was already confirmed by the raw ACTIVE fixture. This keeps
        # the row independent of legacy-wallet balance/coin-selection policy.
        funded = [(cap.NATIVE.pop(0), "native"), (cap.WRAPPED.pop(0), "wrapped")]
        spends = [cap.signed_spend(coin, form) for coin, form in funded]
        for tx in spends:
            observation = submit_valid_pq_spend(old, self.rig.nodes["P"], ToHex(tx), tx.hash)
            if observation is not None:
                self.rig.jsonl("policy-observations.jsonl", observation)
        block = self.confirm_transactions("native and wrapped PQ spends", spends,
                                          [tx.hash for tx in spends])
        self.rig.agreement("row-1-valid-pq")
        return {"funding": [coin[0] for coin, _ in funded],
                "spends": [tx.hash for tx in spends], "block": block["hash"]}

    def wallets(self):
        old = self.rig.nodes["R"]
        patched = self.rig.nodes[self.producer]
        if self.spec.name == REGTEST.name:
            # The ACTIVE rehearsal has only two mature P kernels and empty R/Q
            # wallets. Prove two P-built wallets in both directions with one
            # combined P payment (to Q and itself), then Q's confirmed payment.
            second = self.rig.nodes["Q"]
            q_address = second.call("getnewaddress", "wp5-q-receive", "legacy")
            p_address = patched.call("getnewaddress", "wp5-p-receive", "legacy")
            p_self = patched.call("getnewaddress", "wp5-p-self", "legacy")
            p_send = patched.call("sendmany", "", {q_address: 1, p_self: 1}, 1,
                                  "WP5 P-only wallet rehearsal")
            first_block = self.confirm_transactions("P to Q and itself", (), (p_send,))
            q_send = second.call("sendtoaddress", p_address, 0.5)
            second_block = self.confirm_transactions("Q to P", (), (q_send,))
            for name, txids in (("P", (p_send, q_send)), ("Q", (p_send, q_send))):
                for txid in txids:
                    if self.rig.nodes[name].call("gettransaction", txid).get("confirmations", 0) < 1:
                        raise AgreementError(f"{name} wallet did not confirm {txid}")
            self.rig.agreement("row-2-wallets")
            return {"blocks": [first_block["hash"], second_block["hash"]],
                    "p_to_q_and_self": p_send, "q_to_p": q_send,
                    "released_r_wallet_rehearsed": False}
        p_address = patched.call("getnewaddress", "wp5-p-receive", "legacy")
        r_address = old.call("getnewaddress", "wp5-r-receive", "legacy")
        r_to_p = old.call("sendtoaddress", p_address, 2)
        r_to_r = old.call("sendtoaddress", r_address, 1)
        first_block = self.confirm_transactions("R classical wallet funding", (), (r_to_p, r_to_r))
        # P must not rely on unrelated fixture change or spend R's unconfirmed
        # payment. Confirm two coins first, leaving room for the P->R fee.
        p_to_r = patched.call("sendtoaddress", r_address, 1)
        second_block = self.confirm_transactions("P classical wallet payment", (), (p_to_r,))
        for name, txids in (("R", (r_to_p, r_to_r, p_to_r)), ("P", (r_to_p, p_to_r))):
            for txid in txids:
                transaction = self.rig.nodes[name].call("gettransaction", txid)
                if transaction.get("confirmations", 0) < 1:
                    raise AgreementError(f"{name} wallet did not confirm {txid}")
        self.rig.agreement("row-2-wallets")
        return {"blocks": [first_block["hash"], second_block["hash"]], "r_to_p": r_to_p,
                "r_to_self": r_to_r, "p_to_r": p_to_r}

    def r_stake(self):
        role = "R"
        if self.spec.name == REGTEST.name and not self.rig.nodes["R"].call("listunspent", 100):
            role = "Q" if self.rig.nodes["Q"].call("listunspent", 100) else "P"
        row = self.stake(role)
        row["requested_role"] = "R"
        row["rehearsal_role_substitution"] = role != "R"
        self.rig.agreement("row-3-r-stake")
        return row

    def lifecycle(self):
        result = {}
        started = time.monotonic()
        self.rig.restart_all()
        self.chain.sync_nodes()
        self.rig.agreement("row-4-plain-restart")
        result["restart"] = self.rig.last_states["P"]
        result["restart_measurement"] = elapsed_measurement(started, self.rig.fake_scale)
        old = self.rig.nodes["R"]
        if self.spec.name == MAIN.name:
            started = time.monotonic()
            old.extra_args.append("-reindex=1")
            self.rig.restart_all()
            old.extra_args.remove("-reindex=1")
            self.chain.sync_nodes()
            tip = self.rig.nodes["P"].call("getblockchaininfo")
            reindex_ibd_after_tip = wait_for_tip_and_ibd(
                self.rig, "R reindex", tip, "R", laps=14400, pause=0.25)
            reindex_measurement = elapsed_measurement(started, self.rig.fake_scale)
            self.rig.agreement("row-4-reindex")
            result["reindex"] = self.rig.last_states["P"]
            result["reindex_measurement"] = reindex_measurement
            result["reindex_ibd_after_tip"] = reindex_ibd_after_tip
        else:
            tip = self.rig.nodes["P"].call("getblockchaininfo")

        self.rig.stop_all()
        original = self.rig.nodes
        fresh = WP5Node(self.rig, "fresh-R", "R" if self.spec.name == MAIN.name else "P-rehearsal", 3, 1)
        if fresh.datadir.exists():
            raise RuntimeError("fresh role datadir already exists")
        patched = original["P"]
        patched.connect = f"127.0.0.1:{fresh.p2p}"
        patched.connect_offset = 3
        self.rig.nodes = {"P": patched, "fresh-R": fresh}
        started = time.monotonic()
        self.rig.start_all()
        self.chain.sync_nodes()
        result["fresh_datadir_was_absent"] = True
        fresh_sync_ibd_after_tip = wait_for_tip_and_ibd(
            self.rig, "fresh sync from P alone", tip, "fresh-R", laps=7200, pause=0.5)
        fresh_sync_measurement = elapsed_measurement(started, self.rig.fake_scale)
        peers = fresh.call("getpeerinfo")
        if not peers or any(peer["addr"] != f"127.0.0.1:{patched.p2p}" and not peer["inbound"]
                            for peer in peers):
            raise AgreementError("fresh role synchronized from an unintended peer")
        self.rig.agreement("row-4-fresh-sync")
        result["fresh_sync"] = self.rig.last_states["P"]
        result["fresh_sync_measurement"] = fresh_sync_measurement
        result["fresh_sync_ibd_after_tip"] = fresh_sync_ibd_after_tip
        result["fresh_sync_estimate"] = fresh_sync_estimate()
        if self.spec.name == REGTEST.name:
            started = time.monotonic()
            # Reindex the fresh P-built datadir, which has no invalidated old
            # branch that could trigger the synchronized-checkpoint fork rule.
            fresh.extra_args.append("-reindex=1")
            self.rig.restart_all()
            fresh.extra_args.remove("-reindex=1")
            self.chain.sync_nodes()
            reindex_ibd_after_tip = wait_for_tip_and_ibd(
                self.rig, "fresh P reindex", tip, "fresh-R", laps=4800, pause=0.25)
            self.rig.agreement("row-4-reindex")
            result["reindex"] = self.rig.last_states["P"]
            result["reindex_measurement"] = elapsed_measurement(started, self.rig.fake_scale)
            result["reindex_ibd_after_tip"] = reindex_ibd_after_tip
            result["reindex_role"] = "fresh-R (P-built, after fresh sync)"

        # Restore the original R/P/Q ring for the invalid/reorg rows. The fresh
        # node is stopped cleanly and its independent datadir is retained.
        self.rig.stop_all()
        self.rig.nodes = original
        patched.connect = f"127.0.0.1:{original['Q'].p2p}"
        patched.connect_offset = 2
        self.rig.start_all()
        self.chain.sync_nodes()
        self.rig.agreement("row-4-restored-ring")
        return result

    def invalid(self, row):
        prev = self.rig.nodes["P"].call("getbestblockhash")
        if row == "invalid-signature":
            tx = cap.signed_spend(cap.NATIVE.pop(0), dummy=True)
            args = ((tx,), pq.ERR_SIGNATURE)
            kwargs = {"mandatory": True}
        elif row == "coinstake-output":
            args = ((), "bad-pqmldsa-coinstake-output")
            kwargs = {"coinstake_pq": True}
        elif row == "stake-input":
            coin = cap.NATIVE.pop(0)
            args = ((), "bad-pqmldsa-coinstake-input")
            kwargs = {"extra": coin, "input_overrides": {1: (None, [b"placeholder"])}}
        elif row == "over-cap":
            reference = cap.signed_spend(cap.NATIVE[0])
            count = over_cap_count(cap.weight(reference))
            transactions = [cap.signed_spend(cap.NATIVE.pop(0)) for _ in range(count)]
            if sum(cap.weight(tx) for tx in transactions) <= MAIN_CAP["weight_limit"]:
                raise RuntimeError("over-cap fixture does not exceed main 400000 WU")
            args = (transactions, "bad-pqcap-weight")
            kwargs = {}
        else:
            raise ValueError(row)
        if row == "stake-input":
            coin = kwargs["extra"]

            def prepare(block):
                coinstake = block.vtx[1]
                witness = cap.KEY.witness(coinstake, 1, cap.PQ_SCRIPT, coin[2])
                pq.set_witness(coinstake, 1, witness)
                self.chain.seal(block)

            kwargs["bad_prepare"] = prepare
        prepare = kwargs.pop("bad_prepare", None)
        # bad_prepare is applied explicitly so the extra PQ input has a valid
        # signature and the coinstake-input ban is the only expected failure.
        if prepare is None:
            tip, bad = self.chain.invalid_block(prev, "wp5-" + row, args[1], args[0], **kwargs)
        else:
            kernel = base.stake_pool.pop(0)
            bad = self.chain.make_block(prev, "wp5-" + row, args[0], kernel=kernel,
                                        extra=kwargs["extra"],
                                        input_overrides=kwargs["input_overrides"])
            prepare(bad)
            # Deliver the prepared block through the same rejection/repair path
            # by rebuilding only the valid repairs, not the prepared mutation.
            tip, bad_hash = self._prepared_invalid(prev, bad, args[1])
            bad = bad_hash
        self.rig.agreement("row-5-" + row)
        return {"invalid_block": bad, "valid_tip": tip, "reject_reason": args[1],
                "stake_pairs": self.chain.invalid_pair_records[bad]}

    def _prepared_invalid(self, prev, bad, reason):
        """Rejection/repair for an already signed extra-PQ-input fixture."""
        # Keep this path exactly equivalent to SyntheticChain.invalid_block.
        deliveries = [self.chain.deliver_invalid(name, bad, reason)
                      for name in ("P", "Q", "R")]
        self.rig.jsonl("invalid-blocks.jsonl", {
            "tag": bad.tag, "height": bad.height, "hash": bad.hash, "reason": reason,
            "tips": {name: node.call("getchaintips")
                     for name, node in self.rig.nodes.items()},
            "deliveries": deliveries,
            "old_role_temporarily_accepted": self.spec.name == MAIN.name,
        })
        first = self.chain.make_block(prev, bad.tag + "-repair-1", kernel=bad.stake)
        self.chain.deliver_repair(first)
        if self.spec.name == REGTEST.name:
            self.rig.wait_for("prepared P-only repair", lambda: all(
                node.call("getbestblockhash", quiet=True) == first.hash
                for node in self.rig.nodes.values()), laps=480, pause=0.25)
            self.chain.record_invalid_pairs(bad, [first])
            return first.hash, bad.hash
        second = self.chain.make_block(first.hash, bad.tag + "-repair-2")
        self.chain.deliver_repair(second)
        self.rig.wait_for("prepared invalid repair", lambda: all(
            node.call("getbestblockhash", quiet=True) == second.hash
            for node in self.rig.nodes.values()), laps=480, pause=0.25)
        self.chain.require_reorganisation(bad, second.hash)
        self.chain.record_invalid_pairs(bad, [first, second])
        return second.hash, bad.hash

    def run(self):
        # The one-shot lock lives inside the workdir, so create its parent before
        # acquiring it; prepare() retains the new-or-empty validation.
        self.workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with SupervisorLock(self.workdir / "supervisor.lock"):
            try:
                self.prepare()
                for row in self.rows:
                    started = time.monotonic()
                    producer = self.rig.nodes["P"]
                    tip_time_start = producer.call("getblockheader", producer.call("getbestblockhash"))["time"]
                    if row == "valid-pq":
                        result = self.valid_pq()
                    elif row == "wallets":
                        result = self.wallets()
                    elif row == "r-stake":
                        result = self.r_stake()
                    elif row == "lifecycle":
                        result = self.lifecycle()
                    else:
                        result = self.invalid(row)
                    tip_time_end = producer.call("getblockheader", producer.call("getbestblockhash"))["time"]
                    measurement = elapsed_measurement(started, self.rig.fake_scale)
                    item = {"row": row, "outcome": "PASS", "chain": self.spec.name,
                            "profile": self.args.profile, "cap": MAIN_CAP,
                            "elapsed_seconds": measurement["wall_seconds"],
                            "fake_elapsed_seconds": measurement["fake_elapsed_seconds"],
                            "tip_time_start": tip_time_start, "tip_time_end": tip_time_end,
                            "tip_time_delta": tip_time_end - tip_time_start, "result": result}
                    self.rig.jsonl("wp5-rows.jsonl", item)
                    self.row_results.append(item)
                    self.rig.log(f"WP5-ROW {row} PASS elapsed={item['elapsed_seconds']:.3f}s")
                self.rig.check_isolation("wp5-before-cleanup")
                self.rig.stop_all()
                self.rig.check_isolation("wp5-after-cleanup")
                self.copy_evidence()
                return 0
            except ChainRejected:
                self.log("STOP / RELEASED BINARY REJECTS")
                self.log(traceback.format_exc())
                self.cleanup_after_error()
                return 3
            except Exception:
                self.log(traceback.format_exc())
                self.cleanup_after_error()
                return 1

    def log(self, message):
        if self.rig is None:
            print(message, flush=True)
        else:
            self.rig.log(message)

    def cleanup_after_error(self):
        if self.rig is not None and self.rig.started:
            try:
                self.rig.stop_all()
                self.rig.check_isolation("wp5-error-cleanup")
            except Exception:
                self.rig.log("ERROR-CLEANUP " + traceback.format_exc())
        self.copy_evidence()

    def copy_evidence(self):
        if not self.args.evidence_copy or self.rig is None:
            return
        destination = Path(self.args.evidence_copy).resolve()
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in ("harness.log", "receipts.jsonl", "isolation.jsonl", "peers.jsonl",
                     "agreement.jsonl", "clock-anchors.jsonl", "pos.jsonl", "wp5-rows.jsonl",
                     "fixtures.json", "restored-tip.json", "rehearsal-expansion.json", "invalid-blocks.jsonl",
                     "policy-observations.jsonl", "rejections.jsonl"):
            source = self.rig.evidence / name
            if source.exists():
                temporary = destination / (name + ".tmp")
                shutil.copyfile(source, temporary)
                os.replace(temporary, destination / name)


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    result.add_argument("--mode", choices=("main", "rehearsal"), required=True)
    result.add_argument("--workdir", required=True)
    result.add_argument("--snapshot-source", required=True)
    result.add_argument("--evidence-copy")
    result.add_argument("--release-root")
    result.add_argument("--release-zip")
    result.add_argument("--wine-root")
    result.add_argument("--wine-prefix-template")
    result.add_argument("--p-daemon", required=True)
    result.add_argument("--p-cli", required=True)
    result.add_argument("--p-source-commit", required=True)
    result.add_argument("--p-sha256", required=True)
    result.add_argument("--oqs-harness", required=True)
    result.add_argument("--fake-library", required=True)
    result.add_argument("--fake-scale", type=int, default=2)
    result.add_argument("--port-base", type=int, default=39300)
    result.add_argument("--profile", choices=sorted(pq.PROFILES), default=MAIN_PROFILE)
    result.add_argument("--expand-rehearsal", action="store_true",
                        help="P-only: rebuild the copied regtest fixture with 109 synthetic P2PK kernels")
    result.add_argument("--rows", default="all")
    return result


def main():
    args = parser().parse_args()
    if not 39300 <= args.port_base <= 39386:
        raise SystemExit("WP5 ports must leave base+13 inside 39300-39399")
    if args.fake_scale < 1:
        raise SystemExit("fake scale must be positive")
    if args.expand_rehearsal and args.mode != "rehearsal":
        raise SystemExit("fixture expansion is allowed only in P-only rehearsal mode")
    args.time_control = "fake"
    args.mocktime = None
    args.r_src = None
    args.resume_workdir = False
    if args.mode == "main" and not all((args.release_root, args.release_zip,
                                        args.wine_root, args.wine_prefix_template)):
        raise SystemExit("main mode requires all release and Wine inputs")
    return Driver(args).run()


if __name__ == "__main__":
    sys.exit(main())
