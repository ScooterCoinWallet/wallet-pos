#!/usr/bin/env python3
"""Supervise the detached WP3 private main-parameter PoW run.

R remains the checksum-verified released Windows daemon under Wine. P is a
flagged pq-wallet-dev build. Nodes exist only in one loopback-only namespace;
external control commands exchange files with the supervisor in its run dir.
"""

import argparse
import fcntl
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mainparams import (  # noqa: E402
    ExternalMiner,
    GENESIS_TIME,
    LAST_POW,
    MainParamsRig,
    Node,
    POWLIMIT_DEVIATION,
    RPC_MAX_ATTEMPTS,
    RPCError,
    R_P2P,
    R_RPC,
    R_SRC_P2P,
    R_SRC_RPC,
    SPACING,
    ChainRejected,
    command,
    sha256,
)
from releasenet.releasenet_common import (  # noqa: E402
    RELEASE_CLI_SHA256,
    RELEASE_DAEMON_SHA256,
    RELEASE_SOURCE_COMMIT,
    RELEASE_ZIP_SHA256,
    verify_release,
)

FORMAT = 1
FIRST_CHECKPOINT = 5000
CHECKPOINT_INTERVAL = 25000
LEGACY_SEGMENT_BLOCKS = 64  # Optional WP3a mode: 9600 s < effective nMaxTipAge 12000 s.
CHECKPOINT_RESTARTS = 0  # Default: keep latched-out-of-IBD nodes running between checkpoints.
MILESTONES = frozenset((100000, LAST_POW))
STOP_HEADING = "STOP / RELEASED BINARY REJECTS"
DISAGREEMENT_HEADING = "STOP / R-P STATE DISAGREEMENT"
CONTROL_CONFIG = "control-config.json"
STATUS = "status.json"
STOP_REQUEST = "STOP.request"
DETACHED_STARTUP_TIMEOUT = 180
# Exit 5 is a non-failure: the supervisor is alive but startup is still in progress.
DETACHED_STILL_STARTING_EXIT = 5


class AgreementError(RuntimeError):
    pass


class StopRequested(RuntimeError):
    pass


def next_checkpoint(height):
    """Return the next pause height, including the low first and final PoW tips."""
    if height < FIRST_CHECKPOINT:
        return FIRST_CHECKPOINT
    if height >= LAST_POW:
        return None
    candidate = (height // CHECKPOINT_INTERVAL + 1) * CHECKPOINT_INTERVAL
    return min(candidate, LAST_POW)


def segment_target(height, checkpoint, segment_blocks=CHECKPOINT_RESTARTS):
    """Select the next clean stop; zero means the checkpoint itself.

    The default relies on the node's latched successful IBD exit, not on a
    future startup mock time. The optional 64-block mode retains WP3a behavior.
    """
    if segment_blocks < 0:
        raise ValueError("segment block count cannot be negative")
    return checkpoint if segment_blocks == CHECKPOINT_RESTARTS else min(height + segment_blocks, checkpoint)


def startup_mocktime_for_height(startup_tip_height):
    """Return the recent node time derived from the persisted chain tip."""
    return GENESIS_TIME + startup_tip_height * SPACING + 16


def normalized_state(info, utxo):
    serialized = utxo.get("hash_serialized", utxo.get("hash_serialized_2"))
    if serialized is None:
        raise AgreementError("node exposes no serialized UTXO hash")
    return {
        "height": info["blocks"],
        "bestblockhash": info["bestblockhash"],
        "chainwork": info["chainwork"],
        "utxo_hash": serialized,
        "total_amount": str(utxo["total_amount"]),
        "transactions": utxo["transactions"],
        "txouts": utxo["txouts"],
        "initialblockdownload": info["initialblockdownload"],
        "pq_mldsa": info.get("softforks", {}).get("pqmldsa", "not-reported-by-release"),
    }


def compare_states(rows):
    """Fail closed on every chain or UTXO difference; return the compared rows."""
    keys = ("height", "bestblockhash", "chainwork", "utxo_hash", "total_amount",
            "transactions", "txouts")
    differences = {key: {"R": rows["R"][key], "P": rows["P"][key]}
                   for key in keys if rows["R"][key] != rows["P"][key]}
    if differences:
        raise AgreementError("R/P chain or UTXO state differs: " +
                             json.dumps(differences, sort_keys=True))
    return rows


def snapshot_retention(heights):
    """Return heights to delete: milestones and the latest two periodic ones stay."""
    unique = sorted(set(heights))
    periodic = [height for height in unique if height not in MILESTONES]
    keep = MILESTONES.union(periodic[-2:])
    return [height for height in unique if height not in keep]


class SupervisorLock:
    def __init__(self, path):
        self.path = Path(path)
        self.stream = None

    def acquire(self):
        self.stream = self.path.open("a+")
        try:
            fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.stream.close()
            self.stream = None
            raise RuntimeError("another long-run supervisor holds the lock")
        self.stream.seek(0)
        self.stream.truncate()
        self.stream.write(str(os.getpid()) + "\n")
        self.stream.flush()
        return self

    def release(self):
        if self.stream is not None:
            fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
            self.stream.close()
            self.stream = None

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *_):
        self.release()


def lock_held(path):
    stream = Path(path).open("a+")
    try:
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        return False
    finally:
        stream.close()


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        return default


def atomic_json(path, row):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def snapshot_path(workdir, height):
    return Path(workdir) / f"snapshot-{height:06d}"


def valid_snapshot(path, require_p=True):
    metadata = read_json(Path(path) / "snapshot.json")
    if not metadata or metadata.get("format") != FORMAT or metadata.get("chain") != "main-private":
        raise RuntimeError(f"unsupported main-parameter snapshot: {path}")
    if metadata.get("difficulty_mode") != "powlimit":
        raise RuntimeError("long-run snapshots must use powlimit mode")
    if metadata.get("state", {}).get("height") is None and "R" not in metadata.get("state", {}):
        raise RuntimeError("snapshot has no final state")
    if require_p and not (Path(path) / "P").is_dir():
        raise RuntimeError("long-run snapshot has no P datadir")
    if require_p and (metadata.get("clean_shutdown") is not True or
                      metadata.get("agreement", {}).get("agreement") is not True):
        raise RuntimeError("long-run snapshot lacks clean-shutdown R/P agreement")
    return metadata


def restore_snapshot(source, workdir, initial=False):
    """Copy a clean snapshot into an empty nodes directory; never overlay one."""
    source = Path(source).resolve()
    workdir = Path(workdir)
    metadata = valid_snapshot(source, require_p=not initial)
    nodes = workdir / "nodes"
    if nodes.exists():
        raise RuntimeError("refusing to overlay an existing nodes directory")
    nodes.mkdir(mode=0o700, parents=True)
    shutil.copytree(source / "R", nodes / "R", symlinks=True)
    if (source / "P").is_dir():
        shutil.copytree(source / "P", nodes / "P", symlinks=True)
    shutil.copyfile(source / "private-seed", workdir / "private-seed")
    (workdir / "private-seed").chmod(0o600)
    return metadata


def reset_block_rows_for_snapshot(workdir, height):
    """Keep discarded-attempt rows, but do not count them as the resumed chain."""
    path = Path(workdir) / "evidence" / "blocks.jsonl"
    if not path.exists():
        return
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if not any(row["height"] > height for row in rows):
        return
    backup = path.with_name(f"blocks-unclean-{int(time.time())}.jsonl")
    shutil.copyfile(path, backup)
    retained = [row for row in rows if row["height"] <= height]
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in retained))
    os.replace(temporary, path)


def latest_snapshot(workdir):
    candidates = []
    for path in Path(workdir).glob("snapshot-*"):
        if not path.is_dir():
            continue
        try:
            metadata = valid_snapshot(path)
            state = metadata["state"]["R"]
            candidates.append((state["height"], path))
        except (KeyError, RuntimeError):
            continue
    return max(candidates, default=(None, None), key=lambda item: item[0] or -1)


class PNode(Node):
    def __init__(self, rig, mocktime):
        super().__init__(rig, "P", "P", R_SRC_P2P, R_SRC_RPC,
                         False, False, mocktime, f"127.0.0.1:{R_P2P}")

    def arguments(self):
        return super().arguments() + ["-pqprivatemainparams"]

    def option_reasons(self):
        original = self.argv
        try:
            self.argv = [arg for arg in original if not arg.startswith("-pqprivatemainparams")]
            result = super().option_reasons()
        finally:
            self.argv = original
        result["-pqprivatemainparams"] = (
            "explicit private-chain opt-in required by the test-only WP2 main-parameter schedule"
        )
        return result

    def start(self):
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("P is already running")
        self.rig.check_isolation("before-start-p")
        self.rig.verify_p()
        self.write_config()
        self.argv = [str(self.rig.p_daemon)] + self.arguments()
        env = os.environ.copy()
        for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                    "DISPLAY", "WAYLAND_DISPLAY"):
            env.pop(key, None)
        self.rig.log(f"START P kind=P mocktime={self.mocktime}")
        with (self.datadir / "console.log").open("ab") as output:
            self.process = subprocess.Popen(
                self.argv, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                preexec_fn=lambda: os.nice(10),
            )
        time.sleep(5)
        try:
            self.rig.wait_for("P RPC", self.ready, laps=960, pause=0.25)
        except RuntimeError as error:
            raise RuntimeError(f"{error}; debug={self.rig.debug_excerpt(self)}") from error
        self.sample_resources()
        network = self.call("getnetworkinfo")
        if "pqmainsched" not in network.get("subversion", ""):
            raise RuntimeError("P user agent lacks the pqmainsched test-only marker")
        self.rig.check_isolation("after-start-p")


class LongRunRig(MainParamsRig):
    def redact(self, value):
        text = super().redact(value)
        home = str(Path.home())
        wine_home = "Z:" + home.replace("/", "\\")
        text = text.replace(wine_home.replace("\\", "\\\\"), "<HOME>")
        user = Path.home().name
        for prefix in ("C:\\users\\", "C:\\Users\\"):
            profile = prefix + user
            text = text.replace(profile.replace("\\", "\\\\"), "<HOME>")
            text = text.replace(profile, "<HOME>")
        return text

    def log(self, message=""):
        # A detached progress log must not contain repeated identical lines.
        self.progress_sequence = getattr(self, "progress_sequence", 0) + 1
        super().log(f"{self.progress_sequence:08d} {message}")

    def wait_for(self, description, predicate, laps=240, pause=0.25):
        # The WP1 bounded helper polls tightly; a multi-day supervisor must not
        # spin while waiting for RPC startup or a peer.
        for _ in range(laps):
            if predicate():
                return
            time.sleep(pause)
        raise RuntimeError(f"timeout waiting for {description}")

    def verify_p(self):
        actual = sha256(self.p_daemon)
        if actual != self.args.p_sha256:
            raise RuntimeError("P binary identity mismatch")
        if not re.fullmatch(r"[0-9a-f]{40}", self.args.p_source_commit):
            raise RuntimeError("a full P source commit is required")
        return actual

    def identity(self, node):
        if node.kind == "R":
            return super().identity(node)
        return {
            "role": "P", "binary_sha256": self.verify_p(),
            "source_commit": self.args.p_source_commit,
            "wp2_mainparams_option": "on",
            "configure_option": "--enable-pq-mainparams-schedule",
        }


class LongRun:
    def __init__(self, args):
        self.args = args
        self.workdir = Path(args.workdir).resolve()
        self.evidence_copy = Path(args.evidence_copy).resolve() if args.evidence_copy else None
        self.status_path = self.workdir / STATUS
        self.stop_request = self.workdir / STOP_REQUEST
        self.rig = None
        self.r = None
        self.p = None
        self.miner = None
        self.last_checkpoint = None
        self.last_agreement = None
        self.started_monotonic = time.monotonic()
        self.clean_shutdown = False
        self.startup_mocktime = None
        self.max_block_time_lead = 0

    def status(self, state, error=None, **extra):
        previous = read_json(self.status_path, {})
        row = {
            "format": FORMAT, "state": state, "updated_unix": int(time.time()),
            "supervisor_pid_in_namespace": os.getpid(),
            "height": previous.get("height", 0),
            "bestblockhash": previous.get("bestblockhash"),
            "last_checkpoint": self.last_checkpoint or previous.get("last_checkpoint"),
            "last_agreement": self.last_agreement or previous.get("last_agreement"),
            "last_error": error,
            "clean_shutdown": self.clean_shutdown,
            "difficulty_mode": "powlimit", "deviation": POWLIMIT_DEVIATION,
            "workers": self.args.workers, "ports": {"R_p2p": R_P2P, "R_rpc": R_RPC,
                                                     "P_p2p": R_SRC_P2P, "P_rpc": R_SRC_RPC},
            "segment_blocks": self.args.segment_blocks,
            "startup_mocktime": self.startup_mocktime or previous.get("startup_mocktime"),
            "max_observed_block_time_lead_seconds": max(
                self.max_block_time_lead,
                previous.get("max_observed_block_time_lead_seconds", 0)),
        }
        if self.r is not None:
            r_live = self.r.process is not None and self.r.process.poll() is None
            p_live = (self.p is not None and self.p.process is not None and
                      self.p.process.poll() is None)
            row["pids"] = {"R_wine": self.r.process.pid if r_live else None,
                           "P": self.p.process.pid if p_live else None}
            if r_live:
                try:
                    info = self.r.call("getblockchaininfo", quiet=True)
                    row["height"] = info["blocks"]
                    row["bestblockhash"] = info["bestblockhash"]
                except Exception:
                    # Status persistence must still work during a failed startup/stop.
                    pass
        if self.miner is not None and self.miner.rows:
            rows = self.miner.rows
            recent = rows[-1000:]
            mining = sum(item["miner_wall_seconds"] for item in recent)
            combined = sum(item["total_seconds"] for item in recent)
            hashes = sum(item["hashes"] for item in recent)
            row["hashes_per_second"] = hashes / mining if mining else 0.0
            row["seconds_per_block_combined"] = combined / len(recent) if combined else None
            row["eta_seconds"] = ((LAST_POW - row["height"]) * combined / len(recent)
                                  if combined else None)
            row["measured_rows"] = len(rows)
        row.update(extra)
        atomic_json(self.status_path, row)
        self.copy_public_evidence(status_only=True)
        return row

    def copy_public_evidence(self, status_only=False):
        if self.evidence_copy is None or self.rig is None:
            return
        self.evidence_copy.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not status_only:
            names = ("harness.log", "receipts.jsonl", "isolation.jsonl", "peers.jsonl",
                     "agreement.jsonl", "blocks.jsonl", "rejections.jsonl", "rpc-retries.jsonl")
            for name in names:
                source = self.rig.evidence / name
                if source.exists():
                    temporary = self.evidence_copy / (name + ".tmp")
                    shutil.copyfile(source, temporary)
                    os.replace(temporary, self.evidence_copy / name)
        if self.status_path.exists():
            row = read_json(self.status_path)
            atomic_json(self.evidence_copy / STATUS, self.rig.sanitize(row))

    def check_stop(self):
        if self.stop_request.exists():
            raise StopRequested("operator requested a clean stop")

    def prepare_rig(self):
        self.rig = LongRunRig(self.args)
        self.rig.p_daemon = Path(self.args.p_daemon).resolve()
        self.rig.check_isolation("longrun-start")
        self.rig.setup_assets()
        self.rig.verify_p()
        version = command([str(self.rig.p_daemon), "-version"], timeout=60)
        if version.returncode or "pqmainsched" not in version.stdout:
            raise RuntimeError("P -version lacks the pqmainsched test-only marker")
        self.rig.build_miner()
        self.r = self.rig.add_r(False, False, 0, f"127.0.0.1:{R_SRC_P2P}")
        self.p = PNode(self.rig, 0)
        self.rig.nodes["P"] = self.p
        self.miner = ExternalMiner(self.rig, self.r, self.args.workers)
        # PoW has no future-drift rejection in either validated source tree.
        # The default checkpoint policy deliberately lets block times advance
        # beyond the fixed startup mock time after both nodes latch out of IBD.
        self.miner.allow_future_pow = self.args.segment_blocks == CHECKPOINT_RESTARTS

    def wait_for_stopped_listeners(self):
        ports = (R_P2P, R_SRC_P2P, R_RPC, R_SRC_RPC)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            listeners = command(["ss", "-ltn"])
            if listeners.returncode:
                raise RuntimeError("cannot inspect private namespace listeners")
            busy = [port for port in ports
                    if re.search(rf":{port}(?:\s|$)", listeners.stdout)]
            if not busy:
                return
            time.sleep(0.25)
        raise RuntimeError("previous R/P listeners did not release their fixed ports")

    def start_nodes(self, startup_tip_height):
        self.wait_for_stopped_listeners()
        mocktime = startup_mocktime_for_height(startup_tip_height)
        self.startup_mocktime = mocktime
        self.max_block_time_lead = 0
        self.r.mocktime = mocktime
        self.p.mocktime = mocktime
        self.rig.started = True
        self.clean_shutdown = False
        for attempt in range(1, 9):
            try:
                self.r.start()
                break
            except RuntimeError as error:
                text = str(error)
                if ("Unable to bind any endpoint for RPC server" not in text and
                        "Binding RPC on address" not in text):
                    raise
                if attempt == 8:
                    raise
                self.rig.log(f"RETRY-R-RPC-BIND attempt={attempt} delay=5s")
                time.sleep(5)
                self.wait_for_stopped_listeners()
        self.p.start()
        self.rig.wait_for("two intended outbound loopback peers", lambda: (
            any(not peer["inbound"] for peer in self.r.call("getpeerinfo", quiet=True)) and
            any(not peer["inbound"] for peer in self.p.call("getpeerinfo", quiet=True))),
            laps=240, pause=0.25)
        self.rig.check_peers("longrun-connected")
        network = self.p.call("getnetworkinfo")
        self.receipt("longrun-start", {"startup_tip_height": startup_tip_height,
                                       "p_subversion": network["subversion"]})

    def receipt(self, moment, extra=None):
        row = {
            "startup_mocktime": self.startup_mocktime,
            "max_observed_block_time_lead_seconds": self.max_block_time_lead,
            "segment_blocks": self.args.segment_blocks,
            "restart_policy": ("checkpoint-only" if self.args.segment_blocks == CHECKPOINT_RESTARTS
                               else "bounded-segments"),
        }
        if extra:
            row.update(extra)
        return self.rig.receipt(moment, row)

    def assert_out_of_ibd(self, height):
        states = {name: node.call("getblockchaininfo") for name, node in (("R", self.r), ("P", self.p))}
        if any(info["initialblockdownload"] for info in states.values()):
            detail = {"height": height, "states": states,
                      "startup_mocktime": self.startup_mocktime,
                      "max_observed_block_time_lead_seconds": self.max_block_time_lead}
            self.rig.jsonl("rejections.jsonl", detail)
            raise AgreementError("R or P re-entered IBD: " + json.dumps(detail, sort_keys=True))

    def wait_for_p(self, block_hash, height):
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if self.p.call("getbestblockhash", quiet=True) == block_hash:
                if self.p.call("getblockcount", quiet=True) != height:
                    raise AgreementError("P best hash matches but its height differs")
                return
            time.sleep(0.1)
        detail = {"producer": "R", "observer": "P", "height": height, "hash": block_hash,
                  "observer_tips": self.p.call("getchaintips", quiet=True),
                  "observer_debug": self.rig.debug_excerpt(self.p)}
        self.rig.jsonl("rejections.jsonl", detail)
        raise AgreementError(json.dumps(detail, sort_keys=True))

    def agreement(self, moment):
        r_info = self.r.call("getblockchaininfo")
        p_info = self.p.call("getblockchaininfo")
        rows = {"R": normalized_state(r_info, self.r.call("gettxoutsetinfo")),
                "P": normalized_state(p_info, self.p.call("gettxoutsetinfo"))}
        compare_states(rows)
        self.last_agreement = {"moment": moment, "height": rows["R"]["height"],
                               "bestblockhash": rows["R"]["bestblockhash"],
                               "utxo_hash": rows["R"]["utxo_hash"], "agreement": True}
        self.rig.jsonl("agreement.jsonl", self.last_agreement | {"states": rows})
        return rows

    def stop_nodes(self):
        self.rig.stop_all()
        verify_release(self.rig.release_root, self.rig.release_zip)
        self.rig.verify_p()
        self.clean_shutdown = True

    def stop_after_error(self):
        if not self.rig.started:
            return
        try:
            self.stop_nodes()
        except Exception:
            self.clean_shutdown = False
            self.rig.log("ERROR-CLEANUP " + traceback.format_exc())

    def save_snapshot(self, height, states):
        destination = snapshot_path(self.workdir, height)
        if destination.exists():
            raise RuntimeError(f"snapshot destination already exists: {destination}")
        destination.mkdir(mode=0o700)
        for name in ("R", "P"):
            shutil.copytree(self.rig.nodes[name].datadir, destination / name, symlinks=True)
        shutil.copyfile(self.workdir / "private-seed", destination / "private-seed")
        (destination / "private-seed").chmod(0o600)
        metadata = {
            "format": FORMAT, "chain": "main-private", "difficulty_mode": "powlimit",
            "deviation": POWLIMIT_DEVIATION, "mocktime": self.r.mocktime,
            "startup_mocktime": self.startup_mocktime,
            "max_observed_block_time_lead_seconds": self.max_block_time_lead,
            "segment_blocks": self.args.segment_blocks,
            "state": states, "seed_sha256": sha256(self.workdir / "private-seed"),
            "time_rule": "nTime = 1477265354 + height * 150",
            "options": ["-assumevalid=0", "-checkpoints=0", "-minimumchainwork=0"],
            "release_zip_sha256": RELEASE_ZIP_SHA256,
            "release_daemon_sha256": RELEASE_DAEMON_SHA256,
            "release_cli_sha256": RELEASE_CLI_SHA256,
            "release_source_commit": RELEASE_SOURCE_COMMIT,
            "p_binary_sha256": self.args.p_sha256,
            "p_source_commit": self.args.p_source_commit,
            "wp2_mainparams_option": "on", "clean_shutdown": True,
            "agreement": self.last_agreement,
            "miner_source_sha256": sha256(HERE / "scrypt_miner.c"),
            "miner_binary_sha256": sha256(self.rig.miner_binary),
        }
        atomic_json(destination / "snapshot.json", metadata)
        self.rig.log(f"SNAPSHOT height={height} tip={states['R']['bestblockhash']}")
        for old_height in snapshot_retention(
                int(path.name.split("-", 1)[1]) for path in self.workdir.glob("snapshot-*")
                if path.is_dir() and path.name.split("-", 1)[1].isdigit()):
            if old_height != height:
                shutil.rmtree(snapshot_path(self.workdir, old_height))
                self.rig.log(f"SNAPSHOT-RETENTION removed periodic height={old_height}")

    def run(self):
        with SupervisorLock(self.workdir / "supervisor.lock"):
            self.status("starting")
            self.prepare_rig()
            try:
                current = read_json(self.status_path, {}).get("height", 0)
                while True:
                    self.check_stop()
                    target = next_checkpoint(current)
                    if target is None:
                        self.status("completed")
                        return 0
                    # Always start at the persisted tip's recent mock time. R can
                    # then serve a fresh P and both nodes latch out of IBD. Only
                    # the optional WP3a mode restarts a fresh P at a segment's
                    # future mock time; checkpoint mode never needs that restart.
                    fresh_p = not (self.workdir / "nodes" / "P").exists()
                    target_for_segment = segment_target(current, target, self.args.segment_blocks)
                    self.start_nodes(current)
                    self.miner.ensure_wallet_key()
                    self.wait_for_p(self.r.call("getbestblockhash"), self.r.call("getblockcount"))
                    states = self.agreement("initial-tip" if fresh_p else "resume-tip")
                    self.assert_out_of_ibd(current)
                    if fresh_p and self.args.segment_blocks != CHECKPOINT_RESTARTS:
                        self.stop_nodes()
                        self.start_nodes(target_for_segment)
                        self.wait_for_p(self.r.call("getbestblockhash"),
                                        self.r.call("getblockcount"))
                        states = self.agreement("initial-segment-tip")
                    current = states["R"]["height"]
                    self.status("running", resume_agreement=self.last_agreement,
                                segment_target=target_for_segment)
                    self.receipt("longrun-resume-agreement", {"agreement": self.last_agreement})
                    while current < target_for_segment:
                        self.check_stop()
                        row = self.miner.mine_one()
                        current = row["height"]
                        self.max_block_time_lead = max(self.max_block_time_lead,
                                                       row["time"] - self.startup_mocktime)
                        self.wait_for_p(row["hash"], current)
                        self.assert_out_of_ibd(current)
                        if current % 100 == 0 or current == target_for_segment:
                            self.rig.log(f"LONG-BLOCK height={current} hashes={row['hashes']} "
                                         f"mine={row['miner_elapsed_seconds']:.4f}s "
                                         f"submit={row['submitblock_seconds']:.4f}s")
                        if current % 250 == 0 or current == target_for_segment:
                            self.rig.check_peers(f"longrun-height-{current}")
                            self.receipt(f"longrun-height-{current}")
                            self.copy_public_evidence()
                        self.status("running")
                    if current < target:
                        self.stop_nodes()
                        self.status("segment-stopped", segment_height=current)
                        continue
                    states = self.agreement(f"checkpoint-{current}")
                    if any(states[name]["initialblockdownload"] for name in ("R", "P")):
                        raise AgreementError("R or P is still in IBD at a checkpoint")
                    self.last_checkpoint = current
                    self.receipt(f"checkpoint-{current}", {"agreement": self.last_agreement})
                    self.status("checkpoint", checkpoint_agreement=self.last_agreement)
                    self.stop_nodes()
                    self.save_snapshot(current, states)
                    self.status("checkpoint-saved")
                    if current == LAST_POW:
                        self.status("completed")
                        self.rig.log("LONG-RUN COMPLETE at last PoW height; no staking performed")
                        return 0
            except StopRequested as error:
                self.status("stopping", error=None)
                self.stop_after_error()
                if not self.clean_shutdown:
                    self.status("error", error="clean stop failed")
                    return 1
                self.status("stopped", error=None, stop_reason=str(error))
                return 0
            except (ChainRejected, AgreementError) as error:
                heading = STOP_HEADING if isinstance(error, ChainRejected) else DISAGREEMENT_HEADING
                self.rig.log(heading)
                self.rig.log(traceback.format_exc())
                self.stop_after_error()
                self.status("error", error=heading + ": " + str(error),
                            terminal_rejection=isinstance(error, ChainRejected))
                return 3
            except Exception as error:
                self.rig.log(traceback.format_exc())
                self.stop_after_error()
                self.status("error", error=str(error))
                return 1
            finally:
                self.copy_public_evidence()
                self.rig.close()


def control_config_from_args(args):
    names = ("release_root", "release_zip", "wine_root", "wine_prefix_template",
             "p_daemon", "p_source_commit", "p_sha256", "snapshot_source", "evidence_copy")
    row = {name: getattr(args, name) for name in names}
    row.update({"workers": args.workers, "segment_blocks": args.segment_blocks,
                "difficulty_mode": "powlimit", "resume_workdir": True,
                "snapshot_out": None, "r_src": None})
    return row


def load_control_config(workdir):
    row = read_json(Path(workdir) / CONTROL_CONFIG)
    if not row:
        raise RuntimeError("run directory has no control configuration")
    return row


def namespace_for_supervisor():
    raised = command(["ip", "link", "set", "lo", "up"])
    if raised.returncode:
        raise RuntimeError("cannot raise the supervisor namespace loopback")
    links = command(["ip", "-o", "link", "show"])
    if links.returncode or "<LOOPBACK,UP" not in links.stdout:
        raise RuntimeError("supervisor namespace loopback is unavailable")
    # The complete fail-closed check runs in LongRunRig before assets or nodes.
    return True


def wait_for_detached_startup(process, workdir, deadline):
    """Wait until startup finishes, fails, or the live supervisor reaches deadline."""
    workdir = Path(workdir)
    while True:
        row = read_json(workdir / STATUS, {})
        if row.get("state") in ("running", "error", "completed"):
            print(json.dumps(row, sort_keys=True))
            return 0 if row.get("state") != "error" else 1
        exited = process.poll()
        if exited is not None:
            raise RuntimeError(f"supervisor exited during startup with {exited}; "
                               f"see {workdir / 'detached.log'}")
        if time.monotonic() >= deadline:
            print(json.dumps({
                "result": "still-starting",
                "pid": process.pid,
                "status": row,
                "hint": "supervisor is alive; check progress with --action status",
            }, sort_keys=True))
            return DETACHED_STILL_STARTING_EXIT
        time.sleep(0.5)


def detached_start(args, resume=False):
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if lock_held(workdir / "supervisor.lock"):
        print(json.dumps({"result": "already-running", "status": read_json(workdir / STATUS)},
                         sort_keys=True))
        return 0
    previous = read_json(workdir / STATUS, {})
    if previous.get("state") == "completed":
        print(json.dumps(previous, sort_keys=True))
        return 0
    if previous.get("terminal_rejection"):
        raise RuntimeError("refusing automatic resume after a released-binary rejection")
    reuse_datadirs = previous.get("state") == "stopped" or (
        previous.get("state") == "error" and previous.get("clean_shutdown") is True and
        not str(previous.get("last_error") or "").startswith("STOP /"))
    if not (workdir / CONTROL_CONFIG).exists():
        required = ("release_root", "release_zip", "wine_root", "wine_prefix_template",
                    "p_daemon", "p_source_commit", "p_sha256", "snapshot_source")
        missing = [name for name in required if not getattr(args, name)]
        if missing:
            raise RuntimeError("fresh long run lacks: " + ", ".join(missing))
        atomic_json(workdir / CONTROL_CONFIG, control_config_from_args(args))
        restore_snapshot(args.snapshot_source, workdir, initial=True)
        atomic_json(workdir / STATUS, {"format": FORMAT, "state": "prepared", "height": 2500,
                                       "clean_shutdown": False, "last_error": None})
    elif not reuse_datadirs:
        height, snapshot = latest_snapshot(workdir)
        initial_recovery = snapshot is None
        if initial_recovery:
            config = load_control_config(workdir)
            snapshot = config["snapshot_source"]
            height = valid_snapshot(snapshot, require_p=False)["state"]["height"]
        nodes = workdir / "nodes"
        if nodes.exists():
            preserved = workdir / ("unclean-" + str(int(time.time())))
            os.replace(nodes, preserved)
        restore_snapshot(snapshot, workdir, initial=initial_recovery)
        reset_block_rows_for_snapshot(workdir, height)
        atomic_json(workdir / STATUS, {"format": FORMAT, "state": "prepared", "height": height,
                                       "clean_shutdown": False, "last_error": None})
    config = load_control_config(workdir)
    argv = [sys.executable, "-B", str(Path(__file__).resolve()), "--action", "supervise",
            "--workdir", str(workdir)]
    for name, value in config.items():
        if name in ("resume_workdir",):
            argv.append("--resume-workdir")
        elif name in ("snapshot_out", "r_src") or value is None:
            continue
        else:
            argv.extend(["--" + name.replace("_", "-"), str(value)])
    # Recovery replaces the pre-crash status with the restored snapshot's
    # prepared status. Clean reuse leaves that file untouched and preserves it.
    launching = read_json(workdir / STATUS, {})
    launching.update({"format": FORMAT, "state": "launching", "clean_shutdown": False,
                      "last_error": None})
    atomic_json(workdir / STATUS, launching)
    (workdir / STOP_REQUEST).unlink(missing_ok=True)
    output = (workdir / "detached.log").open("ab")
    process = subprocess.Popen(
        ["unshare", "-Urnpf", "--mount-proc"] + argv,
        stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    output.close()
    atomic_json(workdir / "launcher.json", {"pid": process.pid, "started_unix": int(time.time()),
                                             "resume": resume})
    deadline = time.monotonic() + DETACHED_STARTUP_TIMEOUT
    return wait_for_detached_startup(process, workdir, deadline)


def control_stop(workdir):
    workdir = Path(workdir).resolve()
    if not lock_held(workdir / "supervisor.lock"):
        row = read_json(workdir / STATUS, {})
        print(json.dumps(row, sort_keys=True))
        return 0
    (workdir / STOP_REQUEST).write_text(str(int(time.time())) + "\n")
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        if not lock_held(workdir / "supervisor.lock"):
            row = read_json(workdir / STATUS, {})
            if row.get("state") != "stopped":
                raise RuntimeError("supervisor stopped without a clean stopped status: " + repr(row))
            print(json.dumps(row, sort_keys=True))
            return 0
        time.sleep(0.5)
    raise RuntimeError("timeout waiting for clean supervisor stop")


def self_tests():
    class Tests(unittest.TestCase):
        def test_checkpoint_selection(self):
            self.assertEqual(next_checkpoint(2500), 5000)
            self.assertEqual(next_checkpoint(5000), 25000)
            self.assertEqual(next_checkpoint(99999), 100000)
            self.assertEqual(next_checkpoint(100000), 125000)
            self.assertEqual(next_checkpoint(375000), LAST_POW)
            self.assertIsNone(next_checkpoint(LAST_POW))

        def test_segment_selection(self):
            self.assertEqual(segment_target(2500, 5000), 5000)
            self.assertEqual(segment_target(5000, 25000), 25000)
            self.assertEqual(segment_target(24999, 25000), 25000)
            self.assertEqual(segment_target(385000, LAST_POW), LAST_POW)

        def test_legacy_segment_selection(self):
            self.assertEqual(segment_target(2500, 5000, LEGACY_SEGMENT_BLOCKS), 2564)
            self.assertEqual(segment_target(4992, 5000, LEGACY_SEGMENT_BLOCKS), 5000)
            self.assertEqual(segment_target(385000, LAST_POW, LEGACY_SEGMENT_BLOCKS), LAST_POW)
            with self.assertRaises(ValueError):
                segment_target(2500, 5000, -1)

        def test_checkpoint_mode_allows_only_pow_future_lead(self):
            class Tip:
                mocktime = GENESIS_TIME + 5000 * SPACING + 16

                def call(self, method, *params):
                    if method == "getbestblockhash":
                        return "ab" * 32
                    if method == "getblockheader":
                        return {"height": 5000, "time": GENESIS_TIME + 5000 * SPACING,
                                "mediantime": GENESIS_TIME + 4999 * SPACING,
                                "bits": "1f0fffff"}
                    raise AssertionError((method, params))

            miner = ExternalMiner.__new__(ExternalMiner)
            miner.node = Tip()
            miner.seed = bytes(range(32))
            miner.script_pubkey = b"\x51"
            miner.difficulty_mode = "powlimit"
            miner.allow_future_pow = True
            height, block_time, _, _, _ = miner.assemble()
            self.assertEqual(height, 5001)
            self.assertGreater(block_time, miner.node.mocktime + 15)
            miner.allow_future_pow = False
            with self.assertRaisesRegex(RuntimeError, "startup-mocktime window"):
                miner.assemble()

        def states(self):
            row = {"height": 5000, "bestblockhash": "ab" * 32, "chainwork": "cd" * 32,
                   "utxo_hash": "ef" * 32, "total_amount": "875000.0",
                   "transactions": 5000, "txouts": 5000, "initialblockdownload": False,
                   "pq_mldsa": {}}
            return {"R": dict(row), "P": dict(row)}

        def test_agreement_green(self):
            self.assertEqual(compare_states(self.states()), self.states())

        def test_best_hash_disagreement_red(self):
            rows = self.states()
            rows["P"]["bestblockhash"] = "00" * 32
            with self.assertRaises(AgreementError):
                compare_states(rows)

        def test_utxo_disagreement_red(self):
            rows = self.states()
            rows["P"]["utxo_hash"] = "00" * 32
            with self.assertRaises(AgreementError):
                compare_states(rows)

        def test_retention(self):
            self.assertEqual(snapshot_retention([5000, 25000, 50000]), [5000])
            self.assertEqual(snapshot_retention([5000, 100000, 125000, 150000]), [5000])
            self.assertEqual(snapshot_retention([350000, 375000, LAST_POW]), [])

        def test_lock_excludes_second_supervisor(self):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "lock"
                with SupervisorLock(path):
                    with self.assertRaises(RuntimeError):
                        SupervisorLock(path).acquire()
                self.assertFalse(lock_held(path))

        def test_unclean_rows_are_preserved_but_not_counted(self):
            with tempfile.TemporaryDirectory() as directory:
                evidence = Path(directory) / "evidence"
                evidence.mkdir()
                path = evidence / "blocks.jsonl"
                path.write_text('{"height": 2500}\n{"height": 2501}\n')
                reset_block_rows_for_snapshot(directory, 2500)
                self.assertEqual(path.read_text(), '{"height": 2500}\n')
                backups = list(evidence.glob("blocks-unclean-*.jsonl"))
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_text(), '{"height": 2500}\n{"height": 2501}\n')

        def test_snapshot_restore_never_overlays(self):
            with tempfile.TemporaryDirectory() as directory:
                nodes = Path(directory) / "nodes"
                nodes.mkdir()
                with self.assertRaises(RuntimeError):
                    restore_snapshot(Path(directory) / "missing", directory)

        def write_control_config(self, workdir):
            atomic_json(Path(workdir) / CONTROL_CONFIG, {
                "resume_workdir": True, "snapshot_out": None, "r_src": None,
                "workers": 4, "segment_blocks": 0, "difficulty_mode": "powlimit",
            })

        def write_valid_snapshot(self, workdir, height):
            snapshot = snapshot_path(workdir, height)
            (snapshot / "R").mkdir(parents=True)
            (snapshot / "P").mkdir()
            (snapshot / "private-seed").write_bytes(bytes(range(32)))
            atomic_json(snapshot / "snapshot.json", {
                "format": FORMAT, "chain": "main-private", "difficulty_mode": "powlimit",
                "state": {"R": {"height": height, "bestblockhash": "cd" * 32}},
                "clean_shutdown": True, "agreement": {"agreement": True},
            })

        def fake_supervisor(self, returncode=None):
            class FakeSupervisor:
                pid = 4321

                def __init__(self):
                    self.returncode = returncode

                def poll(self):
                    return self.returncode

            return FakeSupervisor()

        def test_detached_startup_live_supervisor_returns_still_starting(self):
            with tempfile.TemporaryDirectory() as directory:
                workdir = Path(directory)
                atomic_json(workdir / STATUS, {"format": FORMAT, "state": "launching"})
                process = self.fake_supervisor()
                try:
                    with mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                        result = wait_for_detached_startup(process, workdir, time.monotonic() - 1)
                except RuntimeError as error:
                    self.fail(f"live supervisor startup raised: {error}")
                self.assertEqual(result, DETACHED_STILL_STARTING_EXIT)
                row = json.loads(output.getvalue())
                self.assertEqual(row["result"], "still-starting")
                self.assertEqual(row["pid"], process.pid)
                self.assertEqual(row["status"]["state"], "launching")
                self.assertIn("--action status", row["hint"])

        def test_detached_startup_dead_supervisor_names_exit_code(self):
            with tempfile.TemporaryDirectory() as directory:
                workdir = Path(directory)
                atomic_json(workdir / STATUS, {"format": FORMAT, "state": "launching"})
                process = self.fake_supervisor(returncode=17)
                with self.assertRaisesRegex(
                        RuntimeError, "supervisor exited during startup with 17;.*detached.log"):
                    wait_for_detached_startup(process, workdir, time.monotonic() + 1)

        def test_detached_startup_running_returns_zero(self):
            with tempfile.TemporaryDirectory() as directory:
                workdir = Path(directory)
                atomic_json(workdir / STATUS, {"format": FORMAT, "state": "running"})
                with mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                    result = wait_for_detached_startup(
                        self.fake_supervisor(), workdir, time.monotonic() - 1)
                self.assertEqual(result, 0)
                self.assertEqual(json.loads(output.getvalue())["state"], "running")

        def detached_launch_status(self, workdir):
            class RunningSupervisor:
                launch_status = None

                def __init__(self, *_args, **_kwargs):
                    self.pid = 1234
                    self.returncode = None
                    type(self).launch_status = read_json(Path(workdir) / STATUS)
                    # Let the controller return immediately without starting a process.
                    atomic_json(Path(workdir) / STATUS,
                                dict(self.launch_status, state="running"))

                def poll(self):
                    return None

            with mock.patch.object(subprocess, "Popen", RunningSupervisor):
                args = types.SimpleNamespace(workdir=str(workdir))
                self.assertEqual(detached_start(args, resume=True), 0)
            self.assertIsNotNone(RunningSupervisor.launch_status)
            return RunningSupervisor.launch_status

        def test_unclean_resume_launches_at_restored_snapshot(self):
            with tempfile.TemporaryDirectory() as directory:
                workdir = Path(directory)
                snapshot_height = 250000
                crash_height = 263586
                stale_hash = "ab" * 32
                (workdir / "nodes" / "R").mkdir(parents=True)
                (workdir / "nodes" / "R" / "stale").write_text("unclean")
                self.write_valid_snapshot(workdir, snapshot_height)
                self.write_control_config(workdir)
                atomic_json(workdir / STATUS, {
                    "format": FORMAT, "state": "error", "clean_shutdown": False,
                    "height": crash_height, "bestblockhash": stale_hash,
                    "last_checkpoint": snapshot_height,
                    "last_agreement": {"height": crash_height, "agreement": True},
                    "startup_mocktime": startup_mocktime_for_height(crash_height),
                    "max_observed_block_time_lead_seconds": 17,
                    "last_error": "synthetic unclean interruption",
                })

                launching = self.detached_launch_status(workdir)

                self.assertEqual(launching["height"], snapshot_height)
                self.assertNotEqual(launching["height"], crash_height)
                self.assertNotIn("bestblockhash", launching)
                self.assertNotEqual(launching.get("bestblockhash"), stale_hash)
                self.assertEqual(
                    startup_mocktime_for_height(launching["height"]),
                    GENESIS_TIME + snapshot_height * SPACING + 16)
                self.assertNotIn("last_checkpoint", launching)
                self.assertNotIn("last_agreement", launching)
                self.assertNotIn("startup_mocktime", launching)
                self.assertTrue((workdir / "nodes" / "R").is_dir())
                self.assertFalse((workdir / "nodes" / "R" / "stale").exists())

        def test_clean_resume_preserves_previous_status(self):
            with tempfile.TemporaryDirectory() as directory:
                workdir = Path(directory)
                previous = {
                    "format": FORMAT, "state": "stopped", "clean_shutdown": True,
                    "height": 263586, "bestblockhash": "ab" * 32,
                    "last_checkpoint": 250000,
                    "last_agreement": {"height": 263586, "agreement": True},
                    "startup_mocktime": startup_mocktime_for_height(263586),
                    "max_observed_block_time_lead_seconds": 17,
                    "last_error": None,
                }
                atomic_json(workdir / STATUS, previous)
                self.write_control_config(workdir)
                (workdir / "nodes" / "R").mkdir(parents=True)
                (workdir / "nodes" / "R" / "retained").write_text("clean")

                launching = self.detached_launch_status(workdir)

                self.assertEqual(launching["state"], "launching")
                self.assertFalse(launching["clean_shutdown"])
                for key in ("height", "bestblockhash", "last_checkpoint", "last_agreement",
                            "startup_mocktime", "max_observed_block_time_lead_seconds"):
                    self.assertEqual(launching[key], previous[key])
                self.assertTrue((workdir / "nodes" / "R" / "retained").exists())
                self.assertEqual(list(workdir.glob("unclean-*")), [])

        def rpc_node(self, rpc_port):
            class Rig:
                def __init__(self):
                    self.logs = []
                    self.rows = []

                def log(self, message):
                    self.logs.append(str(message))

                def jsonl(self, name, row):
                    self.rows.append((name, row))

            node = Node.__new__(Node)
            node.rig = Rig()
            node.name = "R"
            node.rpc_port = rpc_port
            node.password = "synthetic-test-only"
            node.process = None
            node.rpc_timeout = 2
            node.rpc_retry_backoff = (0, 0, 0, 0)
            node.rpc_retries = []
            node.rpc_retry_sequence = 0
            return node

        def rpc_server(self, callback):
            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    request = json.loads(self.rfile.read(length))
                    self.server.requests.append(request)
                    self.server.client_ports.append(self.client_address[1])
                    action, value = callback(self.server, request, len(self.server.requests))
                    self.close_connection = True
                    if action == "close":
                        try:
                            self.connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        self.connection.close()
                        return
                    response = {"result": None, "error": None, "id": request.get("id")}
                    if action == "error":
                        response["error"] = value
                    else:
                        response["result"] = value
                    raw = json.dumps(response).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.daemon_threads = True
            server.requests = []
            server.client_ports = []
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def cleanup():
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

            self.addCleanup(cleanup)
            return server

        def test_rpc_transport_retry_succeeds_with_fresh_connections(self):
            def callback(_server, _request, ordinal):
                return ("close", None) if ordinal <= 2 else ("result", 7)

            server = self.rpc_server(callback)
            node = self.rpc_node(server.server_port)
            self.assertEqual(node.call("getblockcount"), 7)
            self.assertEqual(len(server.requests), 3)
            self.assertEqual(len(set(server.client_ports)), 3)
            self.assertEqual([event["next_attempt"] for event in node.rpc_retries], [2, 3])
            self.assertEqual(len([line for line in node.rig.logs if line.startswith("RPC-RETRY")]), 2)
            self.assertEqual(len(set(node.rig.logs)), len(node.rig.logs))

        def test_rpc_transport_retries_are_bounded(self):
            server = self.rpc_server(lambda _server, _request, _ordinal: ("close", None))
            node = self.rpc_node(server.server_port)
            with self.assertRaises(http.client.RemoteDisconnected):
                node.call("getbestblockhash")
            self.assertEqual(len(server.requests), RPC_MAX_ATTEMPTS)
            self.assertEqual(len(node.rpc_retries), RPC_MAX_ATTEMPTS - 1)

        def test_rpc_json_error_is_never_retried(self):
            server = self.rpc_server(lambda _server, _request, _ordinal: (
                "error", {"code": -1, "message": "synthetic RPC failure"}))
            node = self.rpc_node(server.server_port)
            with self.assertRaises(RPCError):
                node.call("getblockcount")
            self.assertEqual(len(server.requests), 1)
            self.assertEqual(node.rpc_retries, [])

        def test_rpc_exited_process_is_not_retried(self):
            class Exited:
                @staticmethod
                def poll():
                    return 0

            server = self.rpc_server(lambda _server, _request, _ordinal: ("close", None))
            node = self.rpc_node(server.server_port)
            node.process = Exited()
            with self.assertRaises(http.client.RemoteDisconnected):
                node.call("getblockcount")
            self.assertEqual(len(server.requests), 1)
            self.assertEqual(node.rpc_retries, [])

        def test_submitblock_disconnect_after_accept_checks_tip_without_resubmit(self):
            block_hash = "ab" * 32

            def callback(server, request, _ordinal):
                if request["method"] == "submitblock":
                    server.tip = block_hash
                    return ("close", None)
                self.assertEqual(request["method"], "getbestblockhash")
                return ("result", server.tip)

            server = self.rpc_server(callback)
            node = self.rpc_node(server.server_port)
            self.assertIsNone(node.submit_block("00", block_hash, 7))
            self.assertEqual([request["method"] for request in server.requests],
                             ["submitblock", "getbestblockhash"])
            self.assertEqual(len(node.rpc_retries), 1)

        def test_submitblock_duplicate_requires_the_exact_tip(self):
            block_hash = "cd" * 32

            def callback(server, request, _ordinal):
                if request["method"] == "submitblock":
                    return ("result", "duplicate")
                return ("result", server.tip)

            server = self.rpc_server(callback)
            server.tip = block_hash
            node = self.rpc_node(server.server_port)
            self.assertIsNone(node.submit_block("00", block_hash, 7))
            server.tip = "00" * 32
            self.assertEqual(node.submit_block("00", block_hash, 8), "duplicate")
            self.assertEqual([request["method"] for request in server.requests],
                             ["submitblock", "getbestblockhash", "submitblock", "getbestblockhash"])
            self.assertEqual(node.rpc_retries, [])

        def test_submitblock_rejection_is_not_retried(self):
            server = self.rpc_server(lambda _server, _request, _ordinal: ("result", "bad-test-block"))
            node = self.rpc_node(server.server_port)
            self.assertEqual(node.submit_block("00", "ef" * 32, 7), "bad-test-block")
            self.assertEqual(len(server.requests), 1)
            self.assertEqual(node.rpc_retries, [])

        def test_rpc_retries_are_carried_by_the_next_receipt(self):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                node = self.rpc_node(39020)
                node.kind = "test"
                node.argv = []
                node.datadir = root
                node.max_rss_kib = 0
                node.nice_level = 10
                node.state = lambda: None
                node.option_reasons = lambda: {}
                node.sample_resources = lambda: 0
                event = {"node": "R", "method": "getbestblockhash", "failed_attempt": 1,
                         "next_attempt": 2, "error_type": "RemoteDisconnected"}
                node.rpc_retries = [event]
                rig = MainParamsRig.__new__(MainParamsRig)
                rig.args = types.SimpleNamespace(difficulty_mode="powlimit")
                rig.workdir = root
                rig.evidence = root / "evidence"
                rig.evidence.mkdir()
                rig._log = io.StringIO()
                rig.redact = lambda value: str(value)
                rig.identity = lambda _node: {"role": "test"}
                rig.nodes = {"R": node}
                rig.step = 0
                first = rig.receipt("retry-receipt")
                self.assertEqual(first["rpc_retries"], {"R": [event]})
                second = rig.receipt("next-receipt")
                self.assertEqual(second["rpc_retries"], {"R": []})

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    result.add_argument("--action", choices=("start", "resume", "status", "stop", "supervise"),
                        default="start")
    result.add_argument("--workdir", required=False)
    result.add_argument("--release-root")
    result.add_argument("--release-zip")
    result.add_argument("--wine-root")
    result.add_argument("--wine-prefix-template")
    result.add_argument("--p-daemon")
    result.add_argument("--p-source-commit")
    result.add_argument("--p-sha256")
    result.add_argument("--snapshot-source")
    result.add_argument("--evidence-copy")
    result.add_argument("--workers", type=int, default=4)
    result.add_argument("--segment-blocks", type=int, default=CHECKPOINT_RESTARTS,
                        help="clean-stop segment size; 0 restarts only at checkpoints (default)")
    result.add_argument("--difficulty-mode", default="powlimit")
    result.add_argument("--resume-workdir", action="store_true")
    result.add_argument("--snapshot-out")
    result.add_argument("--r-src")
    result.add_argument("--self-test", choices=("unit",))
    return result


def main():
    args = parser().parse_args()
    if args.self_test:
        return self_tests()
    if not args.workdir:
        raise RuntimeError("--workdir is required")
    if not 1 <= args.workers <= 4:
        raise RuntimeError("long-run miner uses one to four cores")
    if args.segment_blocks < 0:
        raise RuntimeError("--segment-blocks cannot be negative")
    if args.difficulty_mode != "powlimit":
        raise RuntimeError("WP3 longrun deliberately uses powlimit mode")
    if args.action == "status":
        row = read_json(Path(args.workdir).resolve() / STATUS)
        if row is None:
            raise RuntimeError("status file does not exist")
        print(json.dumps(row, sort_keys=True))
        return 0
    if args.action == "stop":
        return control_stop(args.workdir)
    if args.action in ("start", "resume"):
        return detached_start(args, resume=args.action == "resume")
    namespace_for_supervisor()
    return LongRun(args).run()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"longrun control error: {error}", file=sys.stderr)
        sys.exit(2)
