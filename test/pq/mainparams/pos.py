#!/usr/bin/env python3
"""PoS and versionbits primitives for the isolated main-parameter R/P/Q rig.

R is the pinned released Windows daemon under Wine on main parameters. P and Q
use the same flagged pq-wallet-dev binary. Regtest rehearsals deliberately label
all three roles as P-built controls and never claim released-binary coverage.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from mainparams import (
    GENESIS_TIME,
    LAST_POW,
    MainParamsRig,
    Node,
    POWLIMIT_DEVIATION,
    SPACING,
    ChainRejected,
    command,
    sha256,
)
from longrun import AgreementError, compare_states, normalized_state
from releasenet.releasenet_common import verify_release

FORMAT = 2
PQ_BIT = 3
PQ_MASK = 1 << PQ_BIT
VERSIONBITS_TOP = 0x20000000
STAKE_GRANULARITY = 16
STAKE_LOOKAHEAD = 48
MAIN_STAKER_POLL_SECONDS = 5
REGTEST_STAKER_POLL_SECONDS = 30
PORT_MIN = 39200
PORT_MAX = 39299


@dataclass(frozen=True)
class ChainSpec:
    name: str
    last_pow: int
    window: int
    threshold: int
    first_mpos: int
    pow_spacing: int
    genesis_time: int

    @property
    def first_pos(self):
        return self.last_pow + 1


MAIN = ChainSpec("main-private", LAST_POW, 576, 432, 385131, SPACING, GENESIS_TIME)
# PQ uses its own four-block regtest window, not the general 144-block window.
REGTEST = ChainSpec("regtest", 110, 4, 3, 5000, 180, 1596107187)


@dataclass(frozen=True)
class ActivationPlan:
    partial_start: int
    partial_end: int
    partial_pos_blocks: int
    full_start: int
    full_end: int
    locked_in_since: int
    active_since: int
    locked_observation_tip: int
    active_observation_tip: int

    @property
    def pos_to_observe_locked(self):
        return self.locked_observation_tip - self.partial_start + 1

    @property
    def pos_to_observe_active(self):
        return self.active_observation_tip - self.partial_start + 1

    @property
    def pos_including_first_active(self):
        return self.active_since - self.partial_start + 1


def window_start(height, window):
    if height < 1 or window < 1:
        raise ValueError("height and window must be positive")
    return (height // window) * window


def activation_plan(spec=MAIN):
    partial_start = spec.first_pos
    partial_end = window_start(spec.last_pow, spec.window) + spec.window - 1
    full_start = partial_end + 1
    full_end = full_start + spec.window - 1
    locked_in_since = full_end + 1
    active_since = locked_in_since + spec.window
    return ActivationPlan(
        partial_start, partial_end, partial_end - partial_start + 1,
        full_start, full_end, locked_in_since, active_since,
        full_end, active_since - 1,
    )


def threshold_reached(signals, elapsed, window, threshold):
    if not 0 <= signals <= elapsed <= window or threshold > window:
        raise ValueError("invalid signalling counts")
    return signals >= threshold


def lock_still_possible(signals, elapsed, window, threshold):
    if not 0 <= signals <= elapsed <= window or threshold > window:
        raise ValueError("invalid signalling counts")
    return signals + window - elapsed >= threshold


def aligned(value):
    return int(value) // STAKE_GRANULARITY * STAKE_GRANULARITY


def next_mocktime(current, previous_tip_time):
    """Advance one slot and never produce a non-monotone PoS candidate."""
    return aligned(max(current + STAKE_GRANULARITY,
                       previous_tip_time + STAKE_GRANULARITY))


def fake_time_ns(real_ns, real_anchor_ns, fake_anchor_ns, scale):
    if scale < 1 or real_anchor_ns < 0 or fake_anchor_ns < 0:
        raise ValueError("invalid fake-clock specification")
    return fake_anchor_ns + (real_ns - real_anchor_ns) * scale


def expected_version(role, status):
    version = VERSIONBITS_TOP
    if role == "P" and status in ("started", "locked_in"):
        version |= PQ_MASK
    return version


def first_mpos_candidate(spec=MAIN):
    # Both wallet and consensus compare nFirstMPoSBlock with the parent height.
    return spec.first_mpos + 1


def first_pos_height(spec, role):
    if role == "R":
        return spec.first_pos
    if role == "P":
        return spec.first_pos + (1 if spec.name == "regtest" else 100)
    raise ValueError(f"unknown first-PoS role: {role}")


def stake_wait_laps(spec):
    # A valid kernel is probabilistic and the maturity bridge initially leaves
    # P with only one output. Allow 30 minutes at the 250 ms RPC cadence.
    return 720 if spec.name == "regtest" else 7200


def validate_port_base(port_base):
    if not PORT_MIN <= port_base <= PORT_MAX - 12:
        raise ValueError(f"port base must leave P2P/RPC ports inside {PORT_MIN}-{PORT_MAX}")


def pq_status(info):
    deployment = info.get("softforks", {}).get("pqmldsa", "not-reported-by-release")
    if not isinstance(deployment, dict):
        return {"status": deployment}
    bip9 = deployment.get("bip9", {})
    return {
        "status": bip9.get("status"),
        "since": bip9.get("since"),
        "statistics": bip9.get("statistics"),
        "deployment": deployment,
    }


def pow_submit_bytes(raw):
    """Convert CBlock PoW bytes returned by getblock to CBlockPoW submitblock form."""
    if len(raw) < 117:
        raise ValueError("short PoW block serialization")
    if raw[116] != 0:
        raise ValueError("PoW block unexpectedly carries a signature")
    return raw[:80] + raw[117:]


def compare_all_states(rows):
    """Reuse the long-run R/P comparison and apply the same rules to Q."""
    compare_states({"R": rows["R"], "P": rows["P"]})
    keys = ("height", "bestblockhash", "chainwork", "utxo_hash", "total_amount",
            "transactions", "txouts")
    differences = {key: {"R": rows["R"][key], "Q": rows["Q"][key]}
                   for key in keys if rows["R"][key] != rows["Q"][key]}
    if differences:
        raise AgreementError("R/Q chain or UTXO state differs: " +
                             json.dumps(differences, sort_keys=True))
    return rows


class PosNode(Node):
    rpc_ready_laps = 960

    def __init__(self, rig, name, kind, port_offset, connect_offset):
        p2p = rig.port_base + port_offset
        rpc_port = rig.port_base + 10 + port_offset
        connect = f"127.0.0.1:{rig.port_base + connect_offset}"
        super().__init__(rig, name, kind, p2p, rpc_port, False, False,
                         rig.mocktime, connect)
        self.connect_offset = connect_offset
        self.staking = False

    def arguments(self):
        args = [
            f"-datadir={self.datadir}", f"-conf={self.datadir / 'scootercoin.conf'}",
            "-server=1", "-listen=1", "-dnsseed=0", "-discover=0", "-upnp=0",
            "-listenonion=0", "-onlynet=ipv4", "-keypool=16",
            f"-bind=127.0.0.1:{self.p2p}", f"-port={self.p2p}",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}",
            "-par=1", "-txindex=1", "-persistmempool=0", "-printtoconsole=0",
            "-logtimemicros=1", f"-staking={int(self.staking)}", "-wallet=",
            "-fallbackfee=0.0001", "-assumevalid=0", "-debug=net",
            "-debug=validation", "-debug=bench", "-debug=mempoolrej",
            "-debug=coinstake", f"-connect={self.connect}",
        ]
        if self.rig.spec.name == "regtest":
            args.append("-regtest")
        else:
            args.extend(["-checkpoints=0", "-minimumchainwork=0"])
            if self.kind == "P":
                args.append("-pqprivatemainparams")
        if self.rig.time_control == "mock":
            args.append(f"-mocktime={self.mocktime}")
        return args

    def option_reasons(self):
        reasons = {
            "-datadir": "fresh private synthetic datadir outside /mnt",
            "-conf": "private synthetic RPC credentials",
            "-server": "RPC control and chain measurements",
            "-listen": "allow only the explicit private ring peers",
            "-dnsseed": "disable public peer discovery",
            "-discover": "disable external address discovery",
            "-upnp": "disable router changes and external mapping",
            "-listenonion": "disable onion listening",
            "-onlynet": "IPv4 loopback only",
            "-keypool": "bounded synthetic wallet",
            "-bind": "fixed non-default loopback P2P port",
            "-port": "fixed non-default loopback P2P port",
            "-rpcbind": "RPC on loopback only",
            "-rpcallowip": "RPC from loopback only",
            "-rpcport": "fixed non-default loopback RPC port",
            "-par": "one validation worker on the shared machine",
            "-txindex": "support chain and coinstake measurements",
            "-persistmempool": "do not retain synthetic mempool state",
            "-printtoconsole": "write diagnostics to the private debug log",
            "-logtimemicros": "retain precise fake-clock and restart measurements",
            "-staking": "exactly the selected wallet stakes; all others are idle",
            "-wallet": "fresh or snapshot-provided synthetic default wallet",
            "-fallbackfee": "synthetic-wallet operation only",
            "-assumevalid": "validate every script; never use historical assume-valid",
            "-debug": "retain validation, network, timing and staking evidence",
            "-connect": "one intended loopback peer in the R/P/Q ring",
            "-regtest": "P-only functional rehearsal; never a released-R claim",
            "-checkpoints": "private chain differs at historical checkpoint height 2",
            "-minimumchainwork": "private chain cannot reach historical work threshold",
            "-pqprivatemainparams": "explicit opt-in required by the WP2 test-only schedule",
            "-mocktime": "16-second-aligned stepped startup clock; no libfaketime",
        }
        return {arg.split("=", 1)[0]: reasons[arg.split("=", 1)[0]]
                for arg in self.argv if arg.startswith("-")}

    def start(self):
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError(f"{self.name} is already running")
        self.rig.check_isolation(f"before-start-{self.name.lower()}")
        self.rig.verify_identity(self)
        self.write_config()
        self.mocktime = self.rig.mocktime
        args = self.arguments()
        if self.kind == "R":
            env = self.rig.wine_release.environment()
            argv = [str(self.rig.wine), self.rig.release_exe_windows] + \
                self.rig.wine_release.translated(args, env)
        else:
            env = os.environ.copy()
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                        "DISPLAY", "WAYLAND_DISPLAY"):
                env.pop(key, None)
            argv = [str(self.rig.p_daemon)] + args
        env = self.rig.apply_fake_clock(env)
        self.argv = argv
        self.rig.log(f"START {self.name} kind={self.kind} staking={int(self.staking)} "
                     f"time_control={self.rig.time_control} mocktime={self.mocktime}")
        with (self.datadir / "console.log").open("ab") as output:
            self.process = subprocess.Popen(
                argv, env=env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=output,
                preexec_fn=lambda: os.setpriority(os.PRIO_PROCESS, 0, 10))
        time.sleep(2)
        try:
            self.rig.wait_for(f"{self.name} RPC", self.ready,
                              laps=self.rpc_ready_laps, pause=0.25)
        except RuntimeError as error:
            raise RuntimeError(f"{error}; debug={self.rig.debug_excerpt(self)}") from error
        self.sample_resources()
        if self.kind == "P" and self.rig.spec.name == "main-private":
            network = self.call("getnetworkinfo")
            if "pqmainsched" not in network.get("subversion", ""):
                raise RuntimeError("P user agent lacks the pqmainsched test-only marker")
        self.rig.check_isolation(f"after-start-{self.name.lower()}")


class PosRig(MainParamsRig):
    def __init__(self, args, spec=MAIN):
        control_workdir = Path(args.workdir).resolve()
        args.workdir = str(control_workdir / "runtime")
        args.resume_workdir = (Path(args.workdir) / "nodes" / "R").is_dir()
        if spec.name == "regtest":
            args.release_root = args.release_root or "."
            args.release_zip = args.release_zip or "."
            args.wine_root = args.wine_root or "."
        args.r_src = None
        args.difficulty_mode = "powlimit" if spec.name == "main-private" else "regtest"
        super().__init__(args)
        self.spec = spec
        self.plan = activation_plan(spec)
        self.port_base = args.port_base
        validate_port_base(self.port_base)
        self.p_daemon = Path(args.p_daemon).resolve()
        self.p_cli = Path(args.p_cli).resolve() if args.p_cli else None
        self.p_commit = args.p_source_commit
        self.p_sha256 = args.p_sha256
        self.time_control = args.time_control
        self.fake_scale = args.fake_scale
        self.fake_library = Path(args.fake_library).resolve() if args.fake_library else None
        self.fake_real_anchor_ns = None
        self.fake_anchor_ns = None
        self.mocktime = aligned(args.mocktime or int(time.time()))
        self.staking_role = None
        self.last_states = None
        self.tip_time = None
        self.replay_transactions = []
        # One outbound edge per node gives every wallet two connections.
        self.nodes = {
            "R": PosNode(self, "R", "R" if spec.name == "main-private" else "P-rehearsal", 0, 1),
            "P": PosNode(self, "P", "P", 1, 2),
            "Q": PosNode(self, "Q", "P", 2, 0),
        }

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

    def wait_for(self, description, predicate, laps=240, pause=0.25):
        for _ in range(laps):
            if predicate():
                return
            time.sleep(pause)
        raise RuntimeError(f"timeout waiting for {description}")

    def verify_identity(self, node):
        if node.kind == "R":
            return verify_release(self.release_root, self.release_zip)
        if not re.fullmatch(r"[0-9a-f]{40}", self.p_commit or ""):
            raise RuntimeError("a full P source commit is required")
        actual = sha256(self.p_daemon)
        if actual != self.p_sha256:
            raise RuntimeError(f"{node.name} P binary identity mismatch")
        return actual

    def setup_assets(self):
        if self.spec.name == "main-private":
            super().setup_assets()
            self.release_hashes = verify_release(self.release_root, self.release_zip)
        if not self.p_daemon.is_file():
            raise RuntimeError("P daemon is not a regular file")
        self.verify_identity(self.nodes["P"])
        if self.time_control == "fake":
            if self.fake_library is None or not self.fake_library.is_file():
                raise RuntimeError("fake time control requires a private libfakeclock.so")
            if os.environ.get("LD_PRELOAD"):
                raise RuntimeError("an inherited LD_PRELOAD is not allowed")
        elif self.time_control != "mock":
            raise RuntimeError("time control must be mock or fake")
        self.log(f"ASSETS P sha256={self.p_sha256} commit={self.p_commit} "
                 f"time_control={self.time_control}")

    def identity(self, node):
        if node.kind == "R":
            current = verify_release(self.release_root, self.release_zip)
            return {
                "role": "R", "asset": "scootercoin-0.20.1-win64.zip",
                "zip_sha256": current["zip"], "binary_sha256": current["daemon"],
                "cli_sha256": current["cli"],
                "source_commit": "82ff8754c25d549ad866a3bcbe9116f93919ea76",
                "wine_version": self.wine_version, "wp2_mainparams_option": "not-applicable",
                "released_binary": True,
            }
        return {
            "role": node.name, "binary_sha256": self.verify_identity(node),
            "source_commit": self.p_commit,
            "wp2_mainparams_option": "on",
            "configure_option": "--enable-pq-mainparams-schedule",
            "released_binary": False,
            "rehearsal_only": self.spec.name == "regtest",
        }

    def receipt(self, moment, extra=None):
        self.step += 1
        row = {
            "step": self.step, "moment": moment, "chain": self.spec.name,
            "difficulty_mode": "powlimit" if self.spec.name == "main-private" else "regtest",
            "deviation": POWLIMIT_DEVIATION if self.spec.name == "main-private" else "not-applicable",
            "time_control": self.time_control,
            "time_control_reason": (
                "identical accelerated user-space clock for R Wine tree, P and Q"
                if self.time_control == "fake" else
                "clean-stop restart with identical 16-second-aligned startup -mocktime"),
            "mocktime": self.mocktime if self.time_control == "mock" else None,
            "fake_scale": self.fake_scale if self.time_control == "fake" else None,
            "nodes": {},
        }
        private = dict(row)
        private["nodes"] = {}
        for name, node in self.nodes.items():
            item = self.identity(node)
            item["argv"] = [self.redact(arg) for arg in node.argv]
            item["option_reasons"] = node.option_reasons()
            item["state"] = node.state()
            item["rss_kib"] = node.sample_resources()
            item["nice_level"] = node.nice_level
            item["max_rss_kib"] = node.max_rss_kib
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
                "ibd": item["state"]["initialblockdownload"],
            } for name, item in row["nodes"].items()}, sort_keys=True))
        return row

    def apply_fake_clock(self, env):
        if self.time_control != "fake":
            return env
        if self.fake_real_anchor_ns is None or self.fake_anchor_ns is None:
            raise RuntimeError("fake clock anchors are not initialized")
        env = env.copy()
        env["LD_PRELOAD"] = str(self.fake_library)
        env["PQ_FAKE_REAL_NS"] = str(self.fake_real_anchor_ns)
        env["PQ_FAKE_EPOCH_NS"] = str(self.fake_anchor_ns)
        env["PQ_FAKE_SCALE"] = str(self.fake_scale)
        return env

    def reset_fake_clock(self, tip_time, minimum_time=None, minimum_anchor=None):
        # A restored chain can have a median time past newer than another node's
        # best header. WP5 supplies that floor so no restart moves any node
        # backwards in time; existing callers retain the tip+16 behaviour.
        median_floor = 0 if minimum_time is None else minimum_time
        anchor = aligned(max(tip_time + 16, median_floor + 16))
        # The clock observed immediately before a clean stop is an exact floor,
        # not another timestamp that needs a slot margin or aligned rounding.
        if minimum_anchor is not None:
            anchor = max(anchor, int(minimum_anchor))
        self.fake_real_anchor_ns = time.time_ns()
        self.fake_anchor_ns = anchor * 1_000_000_000
        self.mocktime = anchor

    def wait_for_stopped_listeners(self, nodes=None):
        nodes = list(nodes or self.nodes.values())
        ports = {port for node in nodes for port in (node.p2p, node.rpc_port)}
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            # Listening sockets alone miss TIME_WAIT and other transient fixed-port
            # ownership left by a cleanly stopped node, which can make a later
            # native P2P bind fail after its lengthy block-index load.
            listeners = command(["ss", "-tan"])
            if listeners.returncode:
                raise RuntimeError("cannot inspect private namespace sockets")
            busy = [port for port in ports
                    if re.search(rf":{port}(?:\s|$)", listeners.stdout)]
            if not busy:
                return
            time.sleep(0.25)
        raise RuntimeError("previous node sockets did not release their fixed ports")

    def clock_reanchor_required(self):
        return False

    def anchor_clock_before_start(self):
        """Anchor from a prior agreement, if this rig has one, without RPC."""
        return False

    def reanchor_clock(self):
        raise RuntimeError("this rig has no restored-chain clock anchor")

    def suspend_one_shot_options(self):
        """Remove one-shot node options for a clock-bootstrap start."""
        return None

    def restore_one_shot_options(self, saved):
        """Restore options before the measured start that follows bootstrap."""

    def start_all(self, staking_role=None, _clock_anchored=False):
        anchored = not _clock_anchored and self.anchor_clock_before_start()
        reanchor = not _clock_anchored and not anchored and self.clock_reanchor_required()
        # Never let a wallet stake during the non-staking bootstrap pass. The
        # actual restored headers, rather than a stale snapshot timestamp, set
        # the shared clock before the requested staker is enabled. A prior
        # agreement instead anchors the clock above before any process starts.
        active_staking = None if reanchor else staking_role
        self.staking_role = active_staking
        self.wait_for_stopped_listeners()
        self.started = True
        saved_options = self.suspend_one_shot_options() if reanchor else None
        try:
            for name, node in self.nodes.items():
                node.staking = name == active_staking
                # A bind failure is a rig shutdown/synchronization defect. Never
                # hide it behind ad-hoc retries; WP5 waits for Wine during stop_all.
                node.start()
        finally:
            if reanchor:
                self.restore_one_shot_options(saved_options)
        self.started = True
        if reanchor:
            self.reanchor_clock()
            self.stop_all()
            return self.start_all(staking_role, _clock_anchored=True)
        self.wait_for("two intended ring connections per node", lambda: all(
            len(node.call("getpeerinfo", quiet=True)) == 2 for node in self.nodes.values()),
            laps=480, pause=0.25)
        self.check_peers("ring-connected")
        self.replay_pending_transactions()
        self.receipt("ring-connected", {"staking_role": staking_role})

    def replay_pending_transactions(self):
        for item in self.replay_transactions:
            for name, node in self.nodes.items():
                if item["txid"] in node.call("getrawmempool", quiet=True):
                    continue
                try:
                    node.call("sendrawtransaction", item["hex"])
                except Exception as error:
                    text = str(error).lower()
                    if "already" not in text and "known" not in text:
                        raise
            for name, node in self.nodes.items():
                txid = item["txid"]

                def visible_or_confirmed(node=node, txid=txid):
                    if txid in node.call("getrawmempool", quiet=True):
                        return True
                    # The selected wallet can stake as soon as the ring connects.
                    # That block may confirm funding before this post-start check.
                    transaction = node.call("gettransaction", txid, quiet=True)
                    return transaction.get("confirmations", 0) > 0

                self.wait_for(f"{name} replayed funding transaction in mempool or chain",
                              visible_or_confirmed, laps=40, pause=0.25)

    def check_peers(self, moment):
        rows = {}
        for name, node in self.nodes.items():
            peers = node.call("getpeerinfo")
            expected_outbound = {f"127.0.0.1:{self.port_base + node.connect_offset}"}
            outbound = {peer["addr"] for peer in peers if not peer["inbound"]}
            if outbound != expected_outbound or len(peers) != 2:
                raise AgreementError(f"{name} ring peers differ: outbound={sorted(outbound)} "
                                     f"expected={sorted(expected_outbound)} total={len(peers)}")
            for peer in peers:
                if not peer["addr"].startswith("127.0.0.1:"):
                    raise AgreementError(f"non-loopback peer: {peer}")
                if peer["inbound"] and peer.get("addrbind") != f"127.0.0.1:{node.p2p}":
                    raise AgreementError(f"unexpected inbound peer: {peer}")
            rows[name] = [{"addr": peer["addr"], "addrbind": peer.get("addrbind"),
                           "inbound": peer["inbound"], "subver": peer.get("subver", "")}
                          for peer in peers]
        self.jsonl("peers.jsonl", {"moment": moment, "peers": rows})
        self.log(f"PEERS {moment} verified R/P/Q ring")

    def stop_all(self):
        super().stop_all()
        if self.spec.name == "main-private":
            verify_release(self.release_root, self.release_zip)
        self.verify_identity(self.nodes["P"])

    def restart_all(self, staking_role=None):
        self.stop_all()
        self.start_all(staking_role)

    def debug_excerpt(self, node, maximum=8000):
        if self.spec.name == "regtest":
            path = node.datadir / "regtest" / "debug.log"
            if not path.exists():
                return "debug.log not present"
            return self.redact(path.read_bytes()[-maximum:].decode(errors="replace"))
        return super().debug_excerpt(node, maximum)

    def actual_tip(self, states):
        """Return bookkeeping from the agreed R tip, including its real header time."""
        state = states["R"]
        header = self.nodes["R"].call("getblockheader", state["bestblockhash"])
        if header["height"] != state["height"]:
            raise AgreementError("R tip header height differs from the agreed state")
        self.tip_time = header["time"]
        return {"height": state["height"], "bestblockhash": state["bestblockhash"],
                "tip_time": header["time"]}

    def agreement(self, moment, allow_ibd=False):
        rows = {}
        for name, node in self.nodes.items():
            rows[name] = normalized_state(node.call("getblockchaininfo"),
                                          node.call("gettxoutsetinfo"))
        compare_all_states(rows)
        if not allow_ibd and any(row["initialblockdownload"] for row in rows.values()):
            raise AgreementError("a node is still in IBD at an agreement checkpoint")
        self.last_states = rows
        summary = {
            "moment": moment, "height": rows["R"]["height"],
            "bestblockhash": rows["R"]["bestblockhash"],
            "chainwork": rows["R"]["chainwork"], "utxo_hash": rows["R"]["utxo_hash"],
            "agreement": True,
            "pq_mldsa": {name: pq_status(node.call("getblockchaininfo"))
                         for name, node in self.nodes.items()},
        }
        self.jsonl("agreement.jsonl", summary | {"states": rows})
        self.receipt(moment, {"agreement": summary})
        return rows

    def sync(self, producer, target_hash, target_height, submit=False):
        if submit:
            raw = self.nodes[producer].call("getblock", target_hash, 0)
            raw = pow_submit_bytes(bytes.fromhex(raw)).hex()
            for name, node in self.nodes.items():
                if name == producer or node.call("getbestblockhash", quiet=True) == target_hash:
                    continue
                try:
                    rejection = node.call("submitblock", raw)
                except Exception as error:
                    rejection = repr(error)
                if rejection == "duplicate":
                    rejection = None
                if rejection is not None:
                    details = {"producer": producer, "observer": name, "height": target_height,
                               "hash": target_hash, "submitblock": rejection,
                               "observer_tips": node.call("getchaintips", quiet=True),
                               "observer_debug": self.debug_excerpt(node)}
                    self.jsonl("rejections.jsonl", details)
                    if name == "R" and self.spec.name == "main-private":
                        raise ChainRejected(json.dumps(details, sort_keys=True))
                    raise AgreementError(json.dumps(details, sort_keys=True))
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if all(node.call("getbestblockhash", quiet=True) == target_hash and
                   node.call("getblockcount", quiet=True) == target_height
                   for node in self.nodes.values()):
                return
            time.sleep(0.1)
        details = {"producer": producer, "height": target_height, "hash": target_hash,
                   "tips": {}, "debug": {}}
        for name, node in self.nodes.items():
            details["tips"][name] = node.call("getchaintips", quiet=True)
            details["debug"][name] = self.debug_excerpt(node)
        self.jsonl("rejections.jsonl", details)
        if (self.spec.name == "main-private" and producer != "R" and
                self.nodes["R"].call("getbestblockhash", quiet=True) != target_hash):
            raise ChainRejected(json.dumps(details, sort_keys=True))
        raise AgreementError(json.dumps(details, sort_keys=True))

    def stake_one(self, role, maximum_restarts=120):
        target_height = self.nodes[role].call("getblockcount") + 1
        status_before = pq_status(self.nodes["P"].call("getblockchaininfo"))["status"]
        started = time.monotonic()
        attempts = 0
        while True:
            attempts += 1
            if self.time_control == "mock":
                if attempts > maximum_restarts:
                    raise RuntimeError(f"{role} did not stake within {maximum_restarts} restarts")
                tip = self.nodes[role].call("getblockheader",
                                            self.nodes[role].call("getbestblockhash"))
                self.mocktime = next_mocktime(self.mocktime, tip["time"])
                self.restart_all(role)
            elif self.staking_role != role:
                tip = self.nodes[role].call("getblockheader",
                                            self.nodes[role].call("getbestblockhash"))
                self.reset_fake_clock(tip["time"])
                self.restart_all(role)
            laps = stake_wait_laps(self.spec)
            try:
                self.wait_for(f"{role} wallet PoS block {target_height}",
                              lambda: self.nodes[role].call("getblockcount", quiet=True) == target_height,
                              laps=laps, pause=0.25)
            except RuntimeError:
                if self.time_control == "mock":
                    continue
                raise
            tip_hash = self.nodes[role].call("getbestblockhash")
            if self.nodes[role].call("getblockcount") != target_height:
                raise AgreementError("staking overshot the requested single block")
            self.sync(role, tip_hash, target_height)
            block = self.nodes[role].call("getblock", tip_hash, 2)
            header = self.nodes[role].call("getblockheader", tip_hash)
            previous = self.nodes[role].call("getblockheader", header["previousblockhash"])
            if block.get("flags") != "proof-of-stake":
                raise RuntimeError(f"{role} did not create PoS: {block}")
            if header["time"] % 16 or header["time"] <= previous["time"]:
                raise RuntimeError(f"invalid PoS timestamp progression: {header}")
            if header["time"] <= previous.get("mediantime", 0):
                raise RuntimeError("PoS timestamp is not above the previous median")
            status_after = pq_status(self.nodes["P"].call("getblockchaininfo"))["status"]
            expected = expected_version(role, status_before)
            if role == "P" and header["version"] != expected:
                raise RuntimeError(f"P version {header['version']:#x} != {expected:#x} at {status_before}")
            if role == "R" and self.spec.name == "main-private" and header["version"] != VERSIONBITS_TOP:
                raise RuntimeError("R produced an unexpected non-default block version")
            coinstake = block["tx"][1]
            wallet_tx = self.nodes[role].call("gettransaction", coinstake["txid"])
            elapsed = time.monotonic() - started
            row = {
                "role": role, "height": target_height, "hash": tip_hash,
                "time": header["time"], "version": header["version"],
                "version_hex": f"{header['version']:08x}", "bits": header["bits"],
                "previous": header["previousblockhash"], "coinstake_txid": coinstake["txid"],
                "coinstake_outputs": len(coinstake["vout"]), "attempts": attempts,
                "elapsed_seconds": elapsed, "time_control": self.time_control,
                "mocktime": self.mocktime if self.time_control == "mock" else None,
                "fake_scale": self.fake_scale if self.time_control == "fake" else None,
                "pq_status_before_block": status_before,
                "pq_status_after_tip": status_after,
                "wallet_transaction_seen": bool(wallet_tx),
                "mpos_candidate": target_height >= first_mpos_candidate(self.spec),
            }
            self.tip_time = header["time"]
            self.jsonl("pos.jsonl", row)
            self.log(f"POS role={role} height={target_height} hash={tip_hash} "
                     f"version={row['version_hex']} elapsed={elapsed:.3f}s")
            return row

    def save_snapshot(self, destination, states=None, clean_shutdown=True):
        if self.started:
            raise RuntimeError("snapshots require clean RPC shutdown")
        destination = Path(destination).resolve()
        if destination.exists():
            raise RuntimeError("snapshot destination must not exist")
        destination.mkdir(mode=0o700, parents=True)
        for name, node in self.nodes.items():
            shutil.copytree(node.datadir, destination / name, symlinks=True)
        if (self.workdir / "private-seed").exists():
            shutil.copyfile(self.workdir / "private-seed", destination / "private-seed")
            (destination / "private-seed").chmod(0o600)
        states = states or self.last_states
        if states is None:
            raise RuntimeError("snapshot lacks a final agreement state")
        metadata = {
            "format": FORMAT, "chain": self.spec.name,
            "difficulty_mode": "powlimit" if self.spec.name == "main-private" else "regtest",
            "deviation": POWLIMIT_DEVIATION if self.spec.name == "main-private" else "not-applicable",
            "state": states, "height": states["R"]["height"],
            "bestblockhash": states["R"]["bestblockhash"], "mocktime": self.mocktime,
            "tip_time": self.tip_time,
            "time_control": self.time_control, "fake_scale": self.fake_scale,
            "options": ["-assumevalid=0"] + (
                ["-checkpoints=0", "-minimumchainwork=0"] if self.spec.name == "main-private" else []),
            "release_zip_sha256": self.release_hashes["zip"] if self.spec.name == "main-private" else None,
            "release_daemon_sha256": self.release_hashes["daemon"] if self.spec.name == "main-private" else None,
            "release_cli_sha256": self.release_hashes["cli"] if self.spec.name == "main-private" else None,
            "p_binary_sha256": self.p_sha256, "p_source_commit": self.p_commit,
            "wp2_mainparams_option": "on", "clean_shutdown": clean_shutdown,
            "agreement": {"agreement": True, "height": states["R"]["height"],
                          "bestblockhash": states["R"]["bestblockhash"]},
        }
        (destination / "snapshot.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        self.log(f"SNAPSHOT height={states['R']['height']} tip={states['R']['bestblockhash']}")
        return metadata

    def load_snapshot(self, source):
        source = Path(source).resolve()
        metadata = json.loads((source / "snapshot.json").read_text())
        if metadata.get("chain") != self.spec.name or metadata.get("format") not in (1, 2):
            raise RuntimeError("unsupported or wrong-chain snapshot")
        if self.spec.name == "main-private" and metadata.get("difficulty_mode") != "powlimit":
            raise RuntimeError("PoS driver requires the recorded powlimit construction")
        if metadata.get("format") == 1 and self.spec.name == "main-private":
            state = metadata.get("state", {})
            if "R" in state:
                height = state["R"]["height"]
            else:
                height = state.get("height")
            if metadata.get("clean_shutdown") is False:
                raise RuntimeError("refusing an unclean snapshot")
        else:
            height = metadata.get("height")
            if metadata.get("clean_shutdown") is not True:
                raise RuntimeError("PoS snapshot lacks clean shutdown")
        if not isinstance(height, int):
            raise RuntimeError("snapshot has no integer height")
        for name in ("R", "P", "Q"):
            source_dir = source / name
            if name == "Q" and not source_dir.is_dir() and (source / "P").is_dir():
                # Q is an idle second validator. Reuse only the same clean,
                # synthetic P snapshot, never a live directory or a real wallet.
                source_dir = source / "P"
            target = self.nodes[name].datadir
            if target.exists():
                raise RuntimeError("refusing to overlay an existing datadir")
            if source_dir.is_dir():
                shutil.copytree(source_dir, target, symlinks=True)
            elif name != "Q" and not (name == "P" and metadata.get("format") == 1):
                raise RuntimeError(f"snapshot lacks {name} datadir")
        if (source / "private-seed").exists():
            shutil.copyfile(source / "private-seed", self.workdir / "private-seed")
            (self.workdir / "private-seed").chmod(0o600)
        self.mocktime = aligned(max(self.mocktime, metadata.get("mocktime", 0)))
        self.jsonl("loaded-snapshot.json", metadata)
        self.log(f"SNAPSHOT loaded height={height}")
        return metadata
