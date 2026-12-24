#!/usr/bin/env python3
"""Unit tests for the WP5 post-activation driver; no node is started."""

import copy
import hashlib
from pathlib import Path
import subprocess
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

import pos as pos_module
import postactivation
from longrun import AgreementError
from mainparams import ChainRejected, RPCError, wif_for_seed
from pos import MAIN, REGTEST, PosNode, PosRig
from test_framework.key import ECKey
from postactivation import (
    COMPARE_KEYS,
    INVALID_ROWS,
    MAIN_CAP,
    R_HASHES,
    ROWS,
    SyntheticChain,
    SyntheticPosBlock,
    WP5Node,
    WP5Rig,
    compare_state_rows,
    decode_wif,
    elapsed_measurement,
    fresh_sync_estimate,
    isolate_wp5_ephemeral_range,
    native_hash160,
    over_cap_count,
    restored_tip,
    select_rows,
    submit_valid_pq_spend,
    subsidy,
    validate_active_profile,
    validate_profile,
    validate_receipt,
    wait_for_tip_and_ibd,
)


def state(**changes):
    row = {
        "height": 386500,
        "bestblockhash": "11" * 32,
        "chainwork": "22" * 32,
        "utxo_hash": "33" * 32,
        "total_amount": "123.0",
        "transactions": 100,
        "txouts": 120,
        "initialblockdownload": False,
        "pq_mldsa": {"bip9": {"status": "active"}},
    }
    row.update(changes)
    return row


def chain_info(ibd=False, **changes):
    info = {
        "blocks": 386500,
        "bestblockhash": "11" * 32,
        "chainwork": "22" * 32,
        "initialblockdownload": ibd,
        "softforks": {"pqmldsa": {"bip9": {"status": "active"}}},
    }
    info.update(changes)
    return info


class AgreementNode:
    def __init__(self, *infos):
        self.infos = list(infos) or [chain_info()]
        self.info_calls = 0
        self.calls = []

    def call(self, method, *args, **kwargs):
        self.calls.append((method, args, kwargs))
        if method == "getblockchaininfo":
            index = min(self.info_calls, len(self.infos) - 1)
            self.info_calls += 1
            return copy.deepcopy(self.infos[index])
        if method == "gettxoutsetinfo":
            return {
                "hash_serialized_2": "33" * 32,
                "total_amount": 123.0,
                "transactions": 100,
                "txouts": 120,
            }
        if method == "getblockheader":
            info = self.infos[min(self.info_calls, len(self.infos) - 1)]
            return {
                "hash": args[0], "height": info["blocks"],
                "time": 1535089952, "mediantime": 1535087728,
            }
        raise AssertionError((method, args, kwargs))


def receipt():
    common = {
        "argv": ["daemon", "-assumevalid=0", "-connect=127.0.0.1:39301"],
        "option_reasons": {"-assumevalid": "validate scripts", "-connect": "private peer"},
        "state": state(),
    }
    r = dict(common, role="R", released_binary=True, **R_HASHES)
    p = dict(common, role="P", binary_sha256="a" * 64, source_commit="b" * 40,
             wp2_mainparams_option="on")
    return {"chain": "main-private", "moment": "unit", "nodes": {"R": r, "P": p}}


class ClockStartNode:
    def __init__(self, name, tip_time, median_time, extra_args=None):
        self.name = name
        self.tip_time = tip_time
        self.median_time = median_time
        self.extra_args = list(extra_args or [])
        self.staking = False
        self.start_staking = []
        self.start_args = []
        self.calls = []

    def start(self):
        self.start_staking.append(self.staking)
        self.start_args.append(list(self.extra_args))

    def call(self, method, *args, **kwargs):
        self.calls.append((method, args))
        if method == "getblockchaininfo":
            return {"blocks": 386502, "bestblockhash": "2d" * 32}
        if method == "getblockheader":
            return {"height": 386502, "time": self.tip_time,
                    "mediantime": self.median_time}
        if method == "getpeerinfo":
            return [{}, {}]
        raise AssertionError((method, args, kwargs))


class PostActivationTests(unittest.TestCase):
    def make_clock_rig(self, tip_time, medians, previous_age,
                       prior_agreement=False, one_shot=False):
        rig = WP5Rig.__new__(WP5Rig)
        rig.spec = MAIN
        rig.time_control = "fake"
        rig.fake_scale = 2
        rig.fake_anchor_ns = (tip_time + previous_age) * 1_000_000_000
        rig.fake_real_anchor_ns = 1
        rig.mocktime = tip_time + previous_age
        extra = ["-reindex=1"] if one_shot else None
        rig.nodes = {name: ClockStartNode(name, tip_time, median, extra)
                     for name, median in medians.items()}
        rig.last_clock_anchor = None
        rig.last_clock_state = None
        rig.recorded_clock_tips = {}
        rig.last_stop_clock_time = None
        if prior_agreement:
            median_values = dict(medians)
            rig.last_clock_state = {
                "agreement_moment": "unit-agreement",
                "reference_node": "P",
                "height": 386502,
                "bestblockhash": "2d" * 32,
                "tip_time": tip_time,
                "median_time_past": median_values,
                "median_time_floor": max(median_values.values()),
                "headers": {name: {"height": 386502, "time": tip_time,
                                   "mediantime": median}
                            for name, median in medians.items()},
            }
        rig.wait_for_stopped_listeners = lambda: None
        rig.check_peers = lambda moment: None
        rig.replay_pending_transactions = lambda: None
        anchors = []
        receipts = []
        stops = []
        rig.jsonl = lambda name, row: anchors.append((name, row))
        rig.log = lambda message: None
        rig.stop_all = lambda: stops.append("stop")
        rig.receipt = lambda moment, extra: receipts.append((moment, extra))
        return rig, anchors, receipts, stops

    def build_synthetic_block(self, anchor, parent_time, median_time, advance_to=None,
                              kernel=None, sent_stake_pairs=(), stake_pool=(),
                              kernel_ok=None):
        """Build one block without a node, retaining control of the fake clock."""
        chain = SyntheticChain.__new__(SyntheticChain)
        kernel = kernel or ("33" * 32, 0, 100 * postactivation.COIN)
        real_anchor = 100_000_000_000

        class Node:
            def call(self, method, *args, **kwargs):
                if method == "getblockheader":
                    return {"height": 386500, "time": parent_time,
                            "mediantime": median_time}
                if method == "getblocktemplate":
                    # A stale/future template value must not be a time source.
                    return {"bits": "207fffff", "curtime": 1535100000}
                raise AssertionError((method, args, kwargs))

        rig = SimpleNamespace(
            nodes={"P": Node()}, spec=MAIN, time_control="fake", fake_scale=2,
            fake_anchor_ns=anchor * 1_000_000_000,
            fake_real_anchor_ns=real_anchor, log=Mock(), wait_for=Mock(),
            reset_fake_clock=Mock(), restart_all=Mock(),
        )
        chain.rig = rig
        rig.wait_observations = []
        if advance_to is not None:
            def advance_clock(description, predicate, laps, pause):
                rig.wait_observations.append((description, laps, pause))
                self.assertFalse(predicate())
                rig.fake_anchor_ns = advance_to * 1_000_000_000
                self.assertTrue(predicate())

            rig.wait_for.side_effect = advance_clock
        chain.sent_stake_pairs = set(sent_stake_pairs)
        chain.scripts = {coin[:2]: postactivation.CScript([])
                         for coin in [kernel] + list(stake_pool)}
        chain.select_key = Mock()
        chain.kernel_ok = (Mock(return_value=True) if kernel_ok is None
                           else Mock(side_effect=kernel_ok))
        chain.transaction_fees = Mock(return_value=0)
        chain.mpos_scripts = Mock(return_value=[])
        constructed = SimpleNamespace(ntime=None, stake=None, tag=None)

        def construct(*args, **kwargs):
            constructed.ntime = args[2]
            constructed.stake = args[3]
            constructed.tag = args[5]
            return constructed

        with patch.object(postactivation.time, "time_ns", return_value=real_anchor), \
                patch.object(postactivation.base, "last_time", 1535100000), \
                patch.object(postactivation.base, "stake_pool", list(stake_pool)), \
                patch.object(postactivation, "SyntheticPosBlock", side_effect=construct):
            block = chain.make_block("22" * 32, "unit-repair", kernel=kernel)
        return block, chain, rig

    def run_clock_restart(self, tip_time, medians, previous_age,
                          prior_agreement=False, one_shot=False):
        rig, anchors, receipts, stops = self.make_clock_rig(
            tip_time, medians, previous_age, prior_agreement, one_shot)
        rig.start_all("R")
        return rig, anchors, receipts, stops

    def test_row_selection_order_and_invalid_group(self):
        self.assertEqual(select_rows("all"), list(ROWS))
        self.assertEqual(select_rows("invalid"), list(ROWS[4:]))
        self.assertEqual(select_rows("over-cap,wallets,invalid-signature"),
                         ["wallets", "invalid-signature", "over-cap"])
        self.assertEqual(select_rows("valid-pq"), ["valid-pq"])
        with self.assertRaises(ValueError):
            select_rows("not-a-row")
        with self.assertRaises(ValueError):
            select_rows("valid-pq,not-a-row")

    def test_main_and_rehearsal_profile_rules(self):
        self.assertEqual(validate_profile("main-private", "mldsa65"), "mldsa65")
        self.assertEqual(validate_profile("regtest", "mldsa44"), "mldsa44")
        with self.assertRaises(ValueError):
            validate_profile("main-private", "mldsa44")
        with self.assertRaises(ValueError):
            validate_profile("testnet", "mldsa65")
        with self.assertRaises(ValueError):
            validate_profile("regtest", "unknown")

    def test_agreement_includes_every_consensus_and_utxo_field(self):
        rows = {"R": state(), "P": state(), "Q": state()}
        self.assertIs(compare_state_rows(rows), rows)
        for key in COMPARE_KEYS:
            changed = copy.deepcopy(rows)
            changed["Q"][key] = "different"
            with self.subTest(key=key), self.assertRaises(AgreementError):
                compare_state_rows(changed)
        with self.assertRaises(AgreementError):
            compare_state_rows({"P": state()})
        with self.assertRaises(AgreementError):
            compare_state_rows({"R": state(), "Q": state()})

    def test_agreement_waits_for_transient_ibd_and_records_each_delay(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.nodes = {
            "R": AgreementNode(chain_info(True), chain_info(False)),
            "P": AgreementNode(),
            "Q": AgreementNode(chain_info(True), chain_info(True), chain_info(False)),
        }
        rig.fake_scale = 2
        jsonl = []
        receipts = []
        rig.jsonl = lambda name, row: jsonl.append((name, row))
        rig.receipt = lambda moment, extra: receipts.append((moment, extra)) or {"valid": True}
        with patch.object(postactivation.time, "monotonic", side_effect=[20.0, 22.0, 25.0]), \
                patch.object(postactivation.time, "sleep", return_value=None) as sleep, \
                patch.object(postactivation, "validate_receipt", return_value=True):
            rows = rig.agreement("unit-transient-ibd")
        self.assertFalse(any(row["initialblockdownload"] for row in rows.values()))
        expected = {
            "R": {"wall_seconds": 2.0, "fake_elapsed_seconds": 4.0},
            "P": {"wall_seconds": 0.0, "fake_elapsed_seconds": 0.0},
            "Q": {"wall_seconds": 5.0, "fake_elapsed_seconds": 10.0},
        }
        self.assertEqual(receipts[0][1]["agreement"]["ibd_clear_delays"], expected)
        self.assertEqual(jsonl[0][1]["ibd_clear_delays"], expected)
        self.assertEqual(rig.last_clock_state["agreement_moment"], "unit-transient-ibd")
        self.assertEqual(rig.last_clock_state["reference_node"], "P")
        self.assertEqual(rig.last_clock_state["tip_time"], 1535089952)
        self.assertEqual(rig.last_clock_state["median_time_floor"], 1535087728)
        self.assertEqual(sleep.call_count, 1)

    def test_agreement_ibd_timeout_names_node_and_last_chain_info(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.nodes = {
            "R": AgreementNode(chain_info(True)),
            "P": AgreementNode(),
            "Q": AgreementNode(),
        }
        rig.fake_scale = 2
        rig.ibd_clear_laps = 2
        rig.ibd_clear_pause = 0.25
        with patch.object(postactivation.time, "monotonic", return_value=20.0), \
                patch.object(postactivation.time, "sleep", return_value=None) as sleep:
            with self.assertRaises(AgreementError) as caught:
                rig.agreement("unit-ibd-timeout")
        message = str(caught.exception)
        self.assertIn("timeout waiting for WP5 IBD clearance at unit-ibd-timeout: node R", message)
        self.assertIn('"initialblockdownload": true', message)
        self.assertIn("11" * 32, message)
        self.assertEqual(rig.nodes["R"].info_calls, 3)
        self.assertEqual(sleep.call_count, 1)

    def test_agreement_mismatch_fails_without_ibd_wait(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.nodes = {
            "R": AgreementNode(chain_info(True)),
            "P": AgreementNode(),
            "Q": AgreementNode(chain_info(True, blocks=386501)),
        }
        rig.fake_scale = 2
        with patch.object(postactivation.time, "monotonic") as monotonic, \
                patch.object(postactivation.time, "sleep") as sleep:
            with self.assertRaisesRegex(AgreementError, "WP5 chain or UTXO state differs"):
                rig.agreement("unit-immediate-mismatch")
        monotonic.assert_not_called()
        sleep.assert_not_called()
        self.assertTrue(all(node.info_calls == 1 for node in rig.nodes.values()))

    def test_restart_after_max_tip_age_uses_agreement_before_any_start(self):
        tip_time = 1535094992
        rig, anchors, receipts, stops = self.run_clock_restart(
            tip_time, {"R": 1535088800, "P": 1535088800, "Q": 1535088800},
            14400, prior_agreement=True)
        anchor = rig.last_clock_anchor
        self.assertEqual(anchor["previous_anchor"] - tip_time, 14400)
        self.assertLess(anchor["tip_age_seconds"], 12000)
        self.assertEqual(anchor["tip_age_seconds"], 16)
        self.assertEqual(anchor["anchor_time"], rig.fake_anchor_ns // 1_000_000_000)
        self.assertEqual(anchor["source"],
                         "last-agreed-p-header-with-all-node-median-floor")
        self.assertEqual(stops, [])
        self.assertEqual(anchors[0][0], "clock-anchors.jsonl")
        self.assertEqual(anchors[0][1]["source"], anchor["source"])
        self.assertEqual(receipts[0][0], "ring-connected")
        for node in rig.nodes.values():
            self.assertEqual(node.start_staking, [node is rig.nodes["R"]])
            self.assertFalse(any(method in ("getblockchaininfo", "getblockheader")
                                 for method, _ in node.calls))

    def test_first_start_without_agreement_uses_nonstaking_bootstrap(self):
        tip_time = 1535094992
        rig, _, _, stops = self.run_clock_restart(
            tip_time, {"R": 1535088800, "P": 1535088800, "Q": 1535088800}, 14400)
        self.assertEqual(rig.last_clock_anchor["source"],
                         "initial-live-bootstrap-with-all-node-median-floor")
        self.assertEqual(stops, ["stop"])
        for node in rig.nodes.values():
            self.assertEqual(node.start_staking, [False, node is rig.nodes["R"]])

    def test_restart_anchor_never_precedes_any_agreed_median_time_past(self):
        tip_time = 1535094992
        medians = {"R": tip_time - 32, "P": tip_time, "Q": tip_time - 80}
        rig, _, _, _ = self.run_clock_restart(
            tip_time, medians, 14400, prior_agreement=True)
        anchor = rig.last_clock_anchor
        self.assertGreaterEqual(anchor["anchor_time"], max(medians.values()))
        self.assertEqual(anchor["median_time_floor"], medians["P"])
        self.assertEqual(anchor["tip_age_seconds"], 16)

    def test_bootstrap_never_carries_one_shot_reindex(self):
        tip_time = 1535094992
        rig, _, _, stops = self.run_clock_restart(
            tip_time, {"R": 1535088800, "P": 1535088800, "Q": 1535088800},
            14400, one_shot=True)
        self.assertEqual(stops, ["stop"])
        for node in rig.nodes.values():
            self.assertEqual(node.start_args, [[], ["-reindex=1"]])
            self.assertEqual(node.extra_args, ["-reindex=1"])

    def test_reindex_restart_never_queries_r_tip_and_reindexes_exactly_once(self):
        tip_time = 1535094992
        rig, _, _, stops = self.run_clock_restart(
            tip_time, {"R": 1535088800, "P": 1535088800, "Q": 1535088800},
            14400, prior_agreement=True, one_shot=True)
        self.assertEqual(stops, [])
        for node in rig.nodes.values():
            self.assertEqual(node.start_args, [["-reindex=1"]])
            self.assertFalse(any(method in ("getblockchaininfo", "getblockheader")
                                 for method, _ in node.calls))
        self.assertEqual(sum(args.count("-reindex=1")
                             for node in rig.nodes.values() for args in node.start_args), 3)
        self.assertEqual(sum(args.count("-reindex=1")
                             for args in rig.nodes["R"].start_args), 1)

    def test_fixture_block_after_agreement_raises_next_restart_anchor(self):
        tip_time = 1535094992
        fixture_time = tip_time + 320
        rig, anchors, _, stops = self.make_clock_rig(
            tip_time, {"R": 1535088800, "P": 1535088800, "Q": 1535088800},
            64, prior_agreement=True)
        for node in rig.nodes.values():
            node.tip_time = fixture_time
            node.median_time = fixture_time - 32
        rig.started = True
        with patch.object(postactivation.time, "time_ns", return_value=1):
            self.assertTrue(rig._record_clock_before_stop())
        for node in rig.nodes.values():
            node.calls.clear()
        rig.start_all()
        anchor = rig.last_clock_anchor
        self.assertEqual(anchor["tip_time"], fixture_time)
        self.assertEqual(anchor["anchor_time"], fixture_time + 16)
        self.assertGreater(anchor["anchor_time"], tip_time + 16)
        self.assertEqual(anchor["source"],
                         "last-stopped-node-tips-with-median-floor")
        self.assertEqual(anchor["margin_seconds"], 16)
        self.assertEqual(anchor["newest_tip_per_node"]["P"]["time"], fixture_time)
        self.assertEqual(stops, [])
        self.assertEqual(anchors[-1][1]["newest_tip_per_node"], anchor["headers"])
        self.assertFalse(any(method in ("getblockchaininfo", "getblockheader")
                             for node in rig.nodes.values() for method, _ in node.calls))

    def test_restart_anchor_covers_every_stopped_tip_without_stop_clock_floor(self):
        tip_time = 1535094992
        rig, _, _, _ = self.make_clock_rig(
            tip_time, {"R": tip_time + 32, "P": tip_time + 96, "Q": tip_time},
            400, prior_agreement=True)
        rig.nodes["R"].tip_time = tip_time + 64
        rig.nodes["P"].tip_time = tip_time + 128
        rig.nodes["Q"].tip_time = tip_time + 32
        rig.started = True
        with patch.object(postactivation.time, "time_ns", return_value=1):
            rig._record_clock_before_stop()
        rig.start_all()
        anchor = rig.last_clock_anchor
        self.assertEqual(anchor["reference_node"], "P")
        self.assertEqual(anchor["tip_time"], tip_time + 128)
        self.assertEqual(anchor["anchor_time"], tip_time + 144)
        self.assertEqual(anchor["tip_age_seconds"], 16)
        self.assertEqual(anchor["stop_clock_time"], tip_time + 400)
        self.assertNotIn("stop_clock_used", anchor)
        for header in anchor["newest_tip_per_node"].values():
            self.assertGreaterEqual(anchor["anchor_time"], header["time"])

    def test_restart_after_long_reindex_reanchors_inside_r_max_tip_age(self):
        tip_time = 1535094992
        rig, _, _, stops = self.make_clock_rig(
            tip_time, {"R": 1535088800, "P": 1535088800, "Q": 1535088800},
            20000, prior_agreement=True, one_shot=True)
        rig.started = True
        with patch.object(postactivation.time, "time_ns", return_value=1):
            rig._record_clock_before_stop()
        for node in rig.nodes.values():
            node.calls.clear()
        rig.start_all("R")
        anchor = rig.last_clock_anchor
        self.assertEqual(anchor["tip_age_seconds"], 16)
        self.assertNotIn("stop_clock_used", anchor)
        self.assertEqual(anchor["stop_clock_age_seconds"], 20000)
        self.assertEqual(stops, [])
        for node in rig.nodes.values():
            self.assertEqual(node.start_args, [["-reindex=1"]])
            self.assertFalse(any(method in ("getblockchaininfo", "getblockheader")
                                 for method, _ in node.calls))

    def test_rerun15_stop_clock_does_not_age_out_newest_tip(self):
        newest_tip = 1535089920
        rig, _, _, stops = self.make_clock_rig(
            newest_tip, {"R": 1535087728, "P": 1535087728, "Q": 1535087728},
            11221, prior_agreement=True)
        rig.started = True
        with patch.object(postactivation.time, "time_ns", return_value=1):
            rig._record_clock_before_stop()
        self.assertEqual(rig.last_stop_clock_time, 1535101141)
        rig.start_all()
        anchor = rig.last_clock_anchor
        self.assertEqual(anchor["stop_clock_time"], 1535101141)
        self.assertEqual(anchor["stop_clock_age_seconds"], 11221)
        self.assertEqual(anchor["tip_time"], newest_tip)
        self.assertEqual(anchor["anchor_time"], 1535089936)
        self.assertEqual(anchor["tip_age_seconds"], 16)
        self.assertEqual(anchor["margin_seconds"], 16)
        self.assertEqual(anchor["source"], "last-stopped-node-tips-with-median-floor")
        self.assertEqual(stops, [])

    def test_rerun16_repair_time_never_exceeds_reanchored_shared_clock(self):
        anchor = 1535091104
        block, chain, rig = self.build_synthetic_block(
            anchor, parent_time=anchor - 16, median_time=anchor - 32)
        self.assertEqual(block.ntime, anchor)
        self.assertGreater(block.ntime, anchor - 32)
        self.assertEqual(block.ntime % 16, 0)
        self.assertLessEqual(block.ntime, chain.shared_clock_time())
        rig.wait_for.assert_not_called()
        rig.reset_fake_clock.assert_not_called()
        rig.restart_all.assert_not_called()

    def test_empty_block_time_interval_waits_for_shared_clock(self):
        anchor = 1535091104
        target = anchor + 16
        block, chain, rig = self.build_synthetic_block(
            anchor, parent_time=anchor, median_time=anchor - 16, advance_to=target)
        self.assertEqual(block.ntime, target)
        self.assertEqual(block.ntime % 16, 0)
        self.assertLessEqual(block.ntime, chain.shared_clock_time())
        self.assertEqual(len(rig.wait_observations), 1)
        self.assertGreater(rig.wait_observations[0][1], 0)
        self.assertLessEqual(rig.wait_observations[0][1], 9600)
        self.assertEqual(rig.wait_observations[0][2], 0.25)
        rig.reset_fake_clock.assert_not_called()
        rig.restart_all.assert_not_called()

    def test_rerun18_repair_uses_new_time_and_records_both_stake_pairs(self):
        invalid_time = 1535091264
        stake = ("c6163257d9" + "0" * 54, 1, 100 * postactivation.COIN)
        invalid_pair = (stake[0], stake[1], invalid_time)
        bad = SimpleNamespace(
            hash="b56f3d976176621835e06f956570b15d3dde68a89cc5c53e1bf1dbf0fa9b26a1",
            stake=stake, ntime=invalid_time)
        block, chain, rig = self.build_synthetic_block(
            invalid_time, parent_time=invalid_time - 16, median_time=invalid_time - 32,
            advance_to=invalid_time + 16, kernel=stake,
            sent_stake_pairs={invalid_pair})
        repair_pair = (block.stake[0], block.stake[1], block.ntime)
        self.assertNotEqual(repair_pair, invalid_pair)
        self.assertEqual(block.stake[:2], stake[:2])
        self.assertEqual(block.ntime, invalid_time + 16)
        self.assertLessEqual(block.ntime, chain.shared_clock_time())
        self.assertEqual(len(rig.wait_observations), 1)
        chain.kernel_ok.assert_called_once_with("22" * 32, invalid_time + 16, stake)

        record = chain.record_invalid_pairs(bad, [block])
        self.assertEqual(record, {
            "invalid": {"prevout": stake[0] + ":1", "time": invalid_time},
            "repairs": [{"prevout": stake[0] + ":1", "time": invalid_time + 16}],
        })

    def test_repair_falls_back_to_a_different_mature_stake_input(self):
        timestamp = 1535091264
        primary = ("c6163257d9" + "0" * 54, 1, 100 * postactivation.COIN)
        alternate = ("44" * 32, 2, 100 * postactivation.COIN)
        block, _, rig = self.build_synthetic_block(
            timestamp, parent_time=timestamp - 16, median_time=timestamp - 32,
            kernel=primary, sent_stake_pairs={(primary[0], primary[1], timestamp)},
            stake_pool=[alternate],
            kernel_ok=lambda _prev, _time, candidate: candidate == alternate)
        self.assertEqual(block.stake, alternate)
        self.assertEqual(block.ntime, timestamp)
        self.assertNotEqual((block.stake[0], block.stake[1], block.ntime),
                            (primary[0], primary[1], timestamp))
        rig.wait_for.assert_not_called()

    def test_delivery_records_a_sent_stake_pair_once_across_nodes(self):
        chain = SyntheticChain.__new__(SyntheticChain)
        chain.sent_stake_pairs = set()
        chain.sync_nodes = Mock()
        chain.rig = SimpleNamespace(log=Mock())
        block = SimpleNamespace(
            stake=("55" * 32, 3, 100 * postactivation.COIN),
            ntime=1535091280, tag="wp5-unit")
        nodes = {name: {"now": None} for name in ("P", "Q", "R")}
        with patch.object(postactivation.base, "NODES", nodes), \
                patch.object(postactivation.base, "deliver_block", return_value="ok") as send:
            for name in nodes:
                chain.deliver(name, block)
        self.assertEqual(chain.sent_stake_pairs,
                         {(block.stake[0], block.stake[1], block.ntime)})
        self.assertEqual(send.call_count, 3)
        self.assertEqual(sum(call.args[0].startswith("WP5_STAKE_PAIR")
                             for call in chain.rig.log.call_args_list), 1)

    def test_invalid_row_result_contains_invalid_and_repair_stake_pairs(self):
        invalid_hash = "aa" * 32
        pairs = {
            "invalid": {"prevout": "55" * 32 + ":3", "time": 1535091264},
            "repairs": [{"prevout": "55" * 32 + ":3", "time": 1535091280}],
        }
        driver = postactivation.Driver.__new__(postactivation.Driver)
        driver.rig = SimpleNamespace(
            nodes={"P": SimpleNamespace(call=Mock(return_value="11" * 32))},
            agreement=Mock())
        driver.chain = SimpleNamespace(
            invalid_block=Mock(return_value=("cc" * 32, invalid_hash)),
            invalid_pair_records={invalid_hash: pairs})
        result = driver.invalid("coinstake-output")
        self.assertEqual(result["invalid_block"], invalid_hash)
        self.assertEqual(result["valid_tip"], "cc" * 32)
        self.assertEqual(result["stake_pairs"], pairs)
        driver.rig.agreement.assert_called_once_with("row-5-coinstake-output")

    def test_repair_requires_p_acceptance_before_next_block(self):
        bad = SimpleNamespace(
            hash="aa" * 32, height=386501, tag="wp5-unit",
            stake=("33" * 32, 0, 100 * postactivation.COIN))
        first = SimpleNamespace(
            hash="bb" * 32, height=386502, tag="wp5-unit-repair-1")
        exact_rejection = (
            "ERROR: AcceptBlockHeader: Consensus::ContextualCheckBlockHeader: "
            + first.hash + ", time-too-new, block timestamp too far in the future")

        class Node:
            def __init__(self, name):
                self.name = name

            def call(self, method, *args, **kwargs):
                if method == "getbestblockhash":
                    return bad.hash
                if method == "getchaintips":
                    return [{"hash": bad.hash, "status": "invalid"}]
                raise AssertionError((self.name, method, args, kwargs))

        chain = SyntheticChain.__new__(SyntheticChain)
        chain.rig = SimpleNamespace(
            spec=MAIN, nodes={name: Node(name) for name in ("P", "Q", "R")},
            jsonl=Mock(),
            debug_excerpt=lambda node: exact_rejection if node.name == "P" else "",
        )
        chain.make_block = Mock(side_effect=[bad, first])
        chain.status = Mock(return_value="invalid")
        reason = "bad-pqmldsa-coinstake-output"
        with tempfile.TemporaryDirectory() as temporary:
            paths = {name: Path(temporary) / (name + ".log") for name in chain.rig.nodes}
            for path in paths.values():
                path.write_text("")
            chain.debug_path = lambda name: paths[name]

            def deliver(name, block):
                if block is bad and name in ("P", "Q"):
                    with paths[name].open("a") as stream:
                        stream.write(f"BlockChecked: block hash={bad.hash} state={reason}\n")

            chain.deliver = Mock(side_effect=deliver)
            with self.assertRaises(AgreementError) as caught:
                chain.invalid_block("11" * 32, "wp5-unit", reason)
        self.assertIn(exact_rejection, str(caught.exception))
        self.assertEqual(chain.make_block.call_count, 2)
        self.assertEqual(chain.make_block.call_args_list[-1].args[1],
                         "wp5-unit-repair-1")

    def deliver_rejection_fixture(self, best_after=None, status="invalid",
                                  logged_reason="bad-pqmldsa-coinstake-input"):
        previous = "11" * 32
        bad = SimpleNamespace(
            hash="dac7a132e3d0c974bf412912f4bb377788b98604714aae9a0f7325bbd30c9cba",
            height=386503, tag="wp5-stake-input")
        reason = "bad-pqmldsa-coinstake-input"

        class Node:
            def __init__(self):
                self.best_calls = 0

            def call(self, method, *args, **kwargs):
                if method == "getbestblockhash":
                    self.best_calls += 1
                    return previous if self.best_calls == 1 else (best_after or previous)
                if method == "getchaintips":
                    return [{"hash": bad.hash, "status": status}]
                raise AssertionError((method, args, kwargs))

        node = Node()
        chain = SyntheticChain.__new__(SyntheticChain)
        chain.rig = SimpleNamespace(spec=MAIN, nodes={"Q": node}, jsonl=Mock())
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "Q.log"
            path.write_text("")

            def deliver(_name, _block):
                path.write_text(f"BlockChecked: block hash={bad.hash} state={logged_reason}\n")
                return "processed (pong received)"

            chain.deliver = Mock(side_effect=deliver)
            chain.debug_path = lambda _name: path
            proof = chain.deliver_invalid("Q", bad, reason)
        return proof, chain

    def test_rejection_without_disconnect_uses_node_state_and_exact_log(self):
        proof, chain = self.deliver_rejection_fixture()
        self.assertEqual(proof["status"], "invalid")
        self.assertEqual(proof["best_after"], proof["best_before"])
        self.assertEqual(proof["p2p_outcome"], "processed (pong received)")
        self.assertIn("state=bad-pqmldsa-coinstake-input", proof["reject_log"])
        chain.rig.jsonl.assert_called_once_with("rejections.jsonl", proof)

    def test_invalid_status_with_moved_best_is_not_rejection(self):
        bad_hash = "dac7a132e3d0c974bf412912f4bb377788b98604714aae9a0f7325bbd30c9cba"
        with self.assertRaises(AgreementError) as caught:
            self.deliver_rejection_fixture(best_after=bad_hash)
        self.assertIn('"best_after": "' + bad_hash + '"', str(caught.exception))
        self.assertIn('"best_before": "' + "11" * 32 + '"', str(caught.exception))

    def test_rejection_reason_must_be_in_delivered_nodes_log(self):
        with self.assertRaises(AgreementError) as caught:
            self.deliver_rejection_fixture(logged_reason="bad-pqmldsa-coinstake-output")
        self.assertIn('"reject_log": null', str(caught.exception))
        self.assertIn("bad-pqmldsa-coinstake-input", str(caught.exception))

    def test_r_reorganisation_requires_return_to_p_chain(self):
        bad = SimpleNamespace(hash="aa" * 32)
        valid_tip = "cc" * 32
        nodes = {
            "P": SimpleNamespace(call=Mock(return_value=valid_tip)),
            "R": SimpleNamespace(call=Mock(return_value=valid_tip)),
        }
        chain = SyntheticChain.__new__(SyntheticChain)
        chain.rig = SimpleNamespace(nodes=nodes, jsonl=Mock())
        chain.status = Mock(return_value="valid-fork")
        proof = chain.require_reorganisation(bad, valid_tip)
        self.assertEqual(proof["r_best"], proof["p_best"])
        chain.rig.jsonl.assert_called_once_with("rejections.jsonl", proof)

        nodes["R"].call = Mock(return_value=bad.hash)
        with self.assertRaises(ChainRejected) as caught:
            chain.require_reorganisation(bad, valid_tip)
        self.assertIn('"r_best": "' + bad.hash + '"', str(caught.exception))

    def test_fresh_sync_start_uses_p_agreement_not_empty_fresh_r_tip(self):
        tip_time = 1535094992
        rig, _, _, stops = self.make_clock_rig(
            tip_time, {"P": tip_time, "fresh-R": 0}, 14400,
            prior_agreement=True)
        rig.start_all()
        self.assertEqual(stops, [])
        self.assertEqual(rig.last_clock_anchor["reference_node"], "P")
        self.assertEqual(rig.last_clock_anchor["bestblockhash"], "2d" * 32)
        self.assertEqual(rig.last_clock_anchor["height"], 386502)
        self.assertEqual(rig.last_clock_anchor["median_time_floor"], tip_time)
        for node in rig.nodes.values():
            self.assertEqual(node.start_staking, [False])
            self.assertFalse(any(method in ("getblockchaininfo", "getblockheader")
                                 for method, _ in node.calls))

    def test_ring_connected_receipt_records_clock_anchor_and_tip_age(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.nodes = {"R": AgreementNode(), "P": AgreementNode(), "Q": AgreementNode()}
        rig.fake_scale = 2
        rig.last_clock_anchor = {
            "source": "actual-r-best-header-with-all-node-median-floor",
            "anchor_time": 1535095008,
            "tip_time": 1535094992,
            "tip_age_seconds": 16,
            "r_max_tip_age_seconds": 12000,
        }
        with patch.object(PosRig, "receipt", return_value={"valid": True}) as base_receipt:
            WP5Rig.receipt(rig, "ring-connected", {"staking_role": None})
        extra = base_receipt.call_args.args[1]
        self.assertEqual(extra["clock_anchor"], rig.last_clock_anchor)
        self.assertEqual(extra["clock_anchor"]["tip_age_seconds"], 16)

    def test_ring_connected_receipt_waits_for_matching_ibd_only(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.nodes = {"R": AgreementNode(chain_info(True), chain_info(False)),
                     "P": AgreementNode()}
        rig.fake_scale = 2
        with patch.object(PosRig, "receipt", return_value={"valid": True}) as base_receipt, \
                patch.object(postactivation.time, "monotonic", side_effect=[20.0, 21.0]), \
                patch.object(postactivation.time, "sleep", return_value=None):
            WP5Rig.receipt(rig, "ring-connected", {"staking_role": None})
        extra = base_receipt.call_args.args[1]
        self.assertEqual(extra["ibd_clear_delays"]["R"],
                         {"wall_seconds": 1.0, "fake_elapsed_seconds": 2.0})
        self.assertEqual(extra["ibd_clear_delays"]["P"],
                         {"wall_seconds": 0.0, "fake_elapsed_seconds": 0.0})

        mismatched = WP5Rig.__new__(WP5Rig)
        mismatched.nodes = {
            "R": AgreementNode(chain_info(True, blocks=1, bestblockhash="aa" * 32,
                                          chainwork="bb" * 32)),
            "P": AgreementNode(),
        }
        with patch.object(PosRig, "receipt", return_value={"valid": True}) as base_receipt, \
                patch.object(postactivation.time, "monotonic") as monotonic, \
                patch.object(postactivation.time, "sleep") as sleep:
            WP5Rig.receipt(mismatched, "ring-connected", {"staking_role": None})
        self.assertEqual(base_receipt.call_args.args[1], {"staking_role": None})
        monotonic.assert_not_called()
        sleep.assert_not_called()

    def test_restored_tip_uses_actual_header_and_rejects_disagreement(self):
        states = {"R": state(), "P": state(), "Q": state()}
        header = {"height": 386500, "hash": "11" * 32, "time": 1535088960}
        self.assertEqual(restored_tip(states, header), {
            "height": 386500, "bestblockhash": "11" * 32, "tip_time": 1535088960,
        })
        changed = copy.deepcopy(states)
        changed["Q"]["height"] += 1
        with self.assertRaises(AgreementError):
            restored_tip(changed, header)
        with self.assertRaises(AgreementError):
            restored_tip(states, dict(header, time="not-an-integer"))

    def test_profile_option_is_regtest_only(self):
        node = WP5Node.__new__(WP5Node)
        node.kind = "P"
        node.extra_args = []
        with patch.object(PosNode, "arguments", side_effect=lambda: ["daemon"]):
            for spec, profile, expected in (
                    (MAIN, "mldsa65", False), (REGTEST, "mldsa44", True),
                    (REGTEST, "mldsa65", True)):
                with self.subTest(chain=spec.name, profile=profile):
                    node.rig = SimpleNamespace(spec=spec, profile=profile)
                    arguments = node.arguments()
                    self.assertEqual(f"-pqprofile={profile}" in arguments, expected)
            node.rig = SimpleNamespace(spec=MAIN, profile="mldsa65")
            self.assertNotIn("-checkpoints=0", node.arguments())

    def test_wp5_ephemeral_range_excludes_fixed_ports_without_touching_safe_ranges(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ip_local_port_range"
            path.write_text("32768 60999\n")
            self.assertEqual(isolate_wp5_ephemeral_range(path), "39400 60999")
            self.assertEqual(path.read_text(), "39400 60999\n")
            for safe in ("32768 39299\n", "40000 60999\n"):
                path.write_text(safe)
                self.assertEqual(isolate_wp5_ephemeral_range(path), safe.strip())
                self.assertEqual(path.read_text(), safe)
            path.write_text("39300 39399\n")
            with self.assertRaises(RuntimeError):
                isolate_wp5_ephemeral_range(path)
            path.write_text("invalid\n")
            with self.assertRaises(RuntimeError):
                isolate_wp5_ephemeral_range(path)

    def test_wp5_readiness_is_one_extended_wait_not_a_start_retry(self):
        self.assertEqual(PosNode.rpc_ready_laps, 960)
        self.assertEqual(WP5Node.rpc_ready_laps, 4800)
        self.assertEqual(WP5Node.rpc_ready_laps * 0.25, 1200)

    def test_native_hash160_uses_pinned_probe_and_known_empty_vector(self):
        expected = bytes.fromhex("b472a266d0bd89c13706a4132ccfb16f7c3b9fcb")
        with patch.object(postactivation.pq, "VERIFY_BENCH", Path("/private/pq-verify-bench")), \
                patch.object(postactivation.subprocess, "check_output",
                             return_value="a914" + expected.hex() + "87\n") as probe:
            self.assertEqual(native_hash160(b""), expected)
        probe.assert_called_once_with(
            ["/private/pq-verify-bench", "--p2sh", ""], text=True, timeout=20)
        with patch.object(postactivation.subprocess, "check_output", return_value="00"):
            with self.assertRaises(RuntimeError):
                native_hash160(b"invalid-probe-output")

    def test_coinstake_signature_covers_final_mpos_outputs(self):
        key = ECKey()
        key.set(hashlib.sha256(b"WP5 main MPoS signing regression").digest(), True)
        public = key.get_pubkey().get_bytes()
        kernel_script = postactivation.CScript([public, postactivation.OP_CHECKSIG])
        mpos_script = postactivation.CScript([
            postactivation.OP_DUP, postactivation.OP_HASH160, b"\x11" * 20,
            postactivation.OP_EQUALVERIFY, postactivation.OP_CHECKSIG,
        ])
        old_key = postactivation.base.KEY
        old_p2pk = postactivation.base.P2PK
        try:
            postactivation.base.KEY = key
            postactivation.base.P2PK = kernel_script
            block = SyntheticPosBlock(
                "22" * 32, 386500, 1535089008, ("33" * 32, 0, 100 * postactivation.COIN),
                [], "unit-main-mpos", False, kernel_script, None, {}, bits=0x207FFFFF,
                fees=0, mpos_scripts=[mpos_script], chain=MAIN.name,
            )
        finally:
            postactivation.base.KEY = old_key
            postactivation.base.P2PK = old_p2pk
        coinstake = block.vtx[1]
        self.assertEqual(coinstake.vout[-1].scriptPubKey, mpos_script)
        signature = list(coinstake.vin[0].scriptSig)[0]
        self.assertEqual(signature[-1], postactivation.SIGHASH_ALL)
        sighash, error = postactivation.LegacySignatureHash(
            kernel_script, coinstake, 0, postactivation.SIGHASH_ALL)
        self.assertIsNone(error)
        self.assertTrue(key.get_pubkey().verify_ecdsa(signature[:-1], sighash))

    def test_valid_pq_policy_refusal_uses_p_without_hiding_other_errors(self):
        expected = "non-mandatory-script-verify-flag (Witness version reserved for soft-fork upgrades)"

        class Node:
            def __init__(self, result):
                self.result = result
                self.calls = []

            def call(self, method, serialized):
                self.calls.append((method, serialized))
                if isinstance(self.result, Exception):
                    raise self.result
                return self.result

        old = Node(RPCError({"code": -26, "message": expected}))
        patched = Node("ab" * 32)
        observation = submit_valid_pq_spend(old, patched, "raw-tx", "ab" * 32)
        self.assertIn(expected, observation["old_role_policy_rejection"])
        self.assertEqual(patched.calls, [("sendrawtransaction", "raw-tx")])
        with self.assertRaises(RPCError):
            submit_valid_pq_spend(Node(RPCError({"code": -26, "message": "other policy"})),
                                  Node("ab" * 32), "raw-tx", "ab" * 32)

    def test_main_wallets_confirm_r_funding_before_p_spends(self):
        events = []

        class Node:
            def __init__(self, name):
                self.name = name

            def call(self, method, *params):
                if method == "getnewaddress":
                    return self.name + "-receive"
                if method == "sendtoaddress":
                    address, amount = params
                    txid = ("r-to-r" if self.name == "R" and address == "R-receive" else
                            "r-to-p" if self.name == "R" else "p-to-r")
                    events.append(("send", self.name, amount, txid))
                    return txid
                if method == "gettransaction":
                    return {"confirmations": 1}
                raise AssertionError((self.name, method, params))

        driver = postactivation.Driver.__new__(postactivation.Driver)
        driver.spec = MAIN
        driver.producer = "P"
        driver.rig = SimpleNamespace(nodes={"R": Node("R"), "P": Node("P")})
        driver.rig.agreement = lambda moment: events.append(("agreement", moment))
        driver.confirm_transactions = lambda tag, transactions, expected: (
            events.append(("confirm", expected)) or {"hash": "block-" + str(len(expected))})
        result = driver.wallets()
        self.assertEqual(events[:5], [
            ("send", "R", 2, "r-to-p"), ("send", "R", 1, "r-to-r"),
            ("confirm", ("r-to-p", "r-to-r")), ("send", "P", 1, "p-to-r"),
            ("confirm", ("p-to-r",)),
        ])
        self.assertEqual(result["blocks"], ["block-2", "block-1"])
        self.assertIn(("agreement", "row-2-wallets"), events)

    def test_tip_wait_keeps_waiting_for_ibd_and_measures_r_delay(self):
        tip = {"blocks": 7, "bestblockhash": "ab" * 32}

        def info(ibd, blocks=7):
            return {"blocks": blocks, "bestblockhash": tip["bestblockhash"],
                    "initialblockdownload": ibd}

        class Node:
            def __init__(self, responses):
                self.responses = responses
                self.calls = 0

            def call(self, method, **kwargs):
                self.assert_method(method, kwargs)
                index = min(self.calls, len(self.responses) - 1)
                self.calls += 1
                return self.responses[index]

            @staticmethod
            def assert_method(method, kwargs):
                assert method == "getblockchaininfo"
                assert kwargs == {"quiet": True}

        old = Node([info(True, 6), info(True), info(True), info(False)])
        patched = Node([info(False)])
        rig = SimpleNamespace(nodes={"R": old, "P": patched}, fake_scale=2)
        with patch.object(postactivation.time, "monotonic", side_effect=[20.0, 23.0]), \
                patch.object(postactivation.time, "sleep", return_value=None) as sleep:
            measurement = wait_for_tip_and_ibd(rig, "R reindex", tip, "R", 4, 0.25)
        self.assertEqual(measurement, {"wall_seconds": 3.0, "fake_elapsed_seconds": 6.0})
        self.assertEqual(old.calls, 4)
        self.assertEqual(patched.calls, 4)
        self.assertEqual(sleep.call_count, 3)

    def test_tip_wait_timeout_names_node_and_last_chain_info(self):
        tip = {"blocks": 7, "bestblockhash": "ab" * 32}
        old_info = dict(tip, initialblockdownload=True)
        patched_info = dict(tip, initialblockdownload=False)

        class Node:
            def __init__(self, info):
                self.info = info
                self.calls = 0

            def call(self, method, **kwargs):
                assert method == "getblockchaininfo"
                assert kwargs == {"quiet": True}
                self.calls += 1
                return self.info

        old = Node(old_info)
        rig = SimpleNamespace(nodes={"R": old, "P": Node(patched_info)}, fake_scale=2)
        with patch.object(postactivation.time, "monotonic", return_value=20.0), \
                patch.object(postactivation.time, "sleep", return_value=None) as sleep:
            with self.assertRaises(AgreementError) as caught:
                wait_for_tip_and_ibd(rig, "R reindex", tip, "R", 2, 0.25)
        message = str(caught.exception)
        self.assertIn("timeout waiting for R reindex: node R", message)
        self.assertIn('"initialblockdownload": true', message)
        self.assertIn(tip["bestblockhash"], message)
        self.assertEqual(old.calls, 2)
        self.assertEqual(sleep.call_count, 1)

    def test_active_profile_check_exempts_only_released_old_rpc(self):
        deployment = {
            "bip9": {"status": "active"}, "pq_cap": MAIN_CAP,
            "pq_profiles": [{"name": "mldsa65"}],
        }
        info = {"softforks": {"pqmldsa": deployment}}
        self.assertTrue(validate_active_profile(info, "mldsa65"))
        self.assertTrue(validate_active_profile({"softforks": {}}, "mldsa65",
                                                released_old=True))
        with self.assertRaises(RuntimeError):
            validate_active_profile({"softforks": {}}, "mldsa65")
        with self.assertRaises(RuntimeError):
            validate_active_profile(info, "mldsa44")
        inactive = copy.deepcopy(info)
        inactive["softforks"]["pqmldsa"]["bip9"]["status"] = "locked_in"
        with self.assertRaises(RuntimeError):
            validate_active_profile(inactive, "mldsa65")

    def test_wp5_stop_waits_for_private_wineserver(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.spec = MAIN
        rig.wine_root = Path("/private/wine")
        rig.wine_release = SimpleNamespace(environment=lambda: {"WINEPREFIX": "/private/prefix"})
        with tempfile.TemporaryDirectory() as temporary:
            rig.wine_prefix = Path(temporary)
            with patch.object(PosRig, "stop_all", return_value=None), \
                    patch.object(postactivation.subprocess, "run") as run:
                WP5Rig.stop_all(rig)
        run.assert_called_once_with(
            ["/private/wine/usr/lib/wine/wineserver64", "-w"],
            env={"WINEPREFIX": "/private/prefix"}, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90, check=True,
        )

    def test_pre_start_waits_for_every_fixed_port_socket_state(self):
        rig = WP5Rig.__new__(WP5Rig)
        rig.nodes = {"Q": SimpleNamespace(p2p=39322, rpc_port=39332)}
        responses = [
            SimpleNamespace(returncode=0, stdout="TIME-WAIT 127.0.0.1:39322 127.0.0.1:50000"),
            SimpleNamespace(returncode=0, stdout=""),
        ]
        with patch.object(pos_module, "command", side_effect=responses) as command, \
                patch.object(pos_module.time, "sleep", return_value=None):
            WP5Rig.wait_for_stopped_listeners(rig)
        self.assertEqual(command.call_count, 2)
        command.assert_called_with(["ss", "-tan"])

    def test_wp5_bind_failure_is_not_retried(self):
        class BindFailure:
            def __init__(self):
                self.calls = 0
                self.staking = False

            def start(self):
                self.calls += 1
                raise RuntimeError("Unable to bind RPC: Windows error 10013")

        rig = WP5Rig.__new__(WP5Rig)
        rig.spec = REGTEST
        rig.time_control = "mock"
        node = BindFailure()
        rig.nodes = {"R": node}
        rig.wait_for_stopped_listeners = lambda: None
        with self.assertRaisesRegex(RuntimeError, "10013"):
            WP5Rig.start_all(rig)
        self.assertEqual(node.calls, 1)

    def test_new_workdir_exists_before_supervisor_lock(self):
        entered = []

        class Lock:
            def __init__(self, path):
                self.path = path

            def __enter__(self):
                entered.append(self.path.parent.is_dir())
                return self

            def __exit__(self, *args):
                return False

        with tempfile.TemporaryDirectory() as temporary:
            workdir = Path(temporary) / "new-workdir"
            args = SimpleNamespace(workdir=workdir, mode="rehearsal",
                                   profile="mldsa65", rows="valid-pq", evidence_copy=None)
            driver = postactivation.Driver(args)
            driver.log = lambda _message: None
            with patch.object(postactivation, "SupervisorLock", Lock), \
                    patch.object(postactivation.Driver, "prepare",
                                 side_effect=RuntimeError("stop after lock")):
                self.assertEqual(driver.run(), 1)
        self.assertEqual(entered, [True])

    def test_receipt_requires_identities_reasons_state_and_active(self):
        row = receipt()
        self.assertTrue(validate_receipt(row))
        missing_reason = receipt()
        del missing_reason["nodes"]["P"]["option_reasons"]["-connect"]
        with self.assertRaises(ValueError):
            validate_receipt(missing_reason)
        wrong_r = receipt()
        wrong_r["nodes"]["R"]["binary_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            validate_receipt(wrong_r)
        inactive = receipt()
        inactive["nodes"]["P"]["state"]["pq_mldsa"]["bip9"]["status"] = "locked_in"
        with self.assertRaises(ValueError):
            validate_receipt(inactive)
        missing_work = receipt()
        del missing_work["nodes"]["R"]["state"]["chainwork"]
        with self.assertRaises(ValueError):
            validate_receipt(missing_work)

    def test_over_cap_arithmetic_exact_and_rounded(self):
        self.assertEqual(over_cap_count(5000, 400000), 81)
        self.assertEqual(over_cap_count(5650, 400000), 71)
        self.assertEqual(over_cap_count(1, 1), 2)
        for weight in (1, 4000, 5000, 5650, 399999, 400000):
            count = over_cap_count(weight)
            self.assertGreater(count * weight, 400000)
            self.assertLessEqual((count - 1) * weight, 400000)
        with self.assertRaises(ValueError):
            over_cap_count(0)

    def test_elapsed_measurement_labels_wall_and_accelerated_time(self):
        with patch.object(postactivation.time, "monotonic", return_value=12.5):
            self.assertEqual(elapsed_measurement(2.5, 2), {
                "wall_seconds": 10.0, "fake_elapsed_seconds": 20.0,
            })
        with self.assertRaises(ValueError):
            elapsed_measurement(0, 0)

    def test_fresh_sync_estimate_uses_measured_r_rates(self):
        estimate = fresh_sync_estimate(386500)
        self.assertAlmostEqual(estimate["planning_seconds"],
                               386500 * 0.008966970311210026)
        self.assertAlmostEqual(estimate["validation_only_lower_bound_seconds"],
                               386500 * 0.001841200)
        self.assertEqual(estimate["wp3a_native_control_blocks"], 2500)
        self.assertLess(estimate["validation_only_lower_bound_seconds"],
                        estimate["planning_seconds"])
        with self.assertRaises(ValueError):
            fresh_sync_estimate(0)

    def test_subsidy_at_both_active_rehearsal_heights(self):
        self.assertEqual(subsidy(386496, "main-private"), 150 * 100_000_000)
        self.assertEqual(subsidy(120, "regtest"), 150 * 100_000_000)
        self.assertEqual(subsidy(840000, "main-private"), 75 * 100_000_000)
        self.assertEqual(subsidy(150 * 64, "regtest"), 0)

    def test_wif_decoder_accepts_only_synthetic_compressed_keys(self):
        seed = hashlib.sha256(b"WP5 unit-test synthetic seed").digest()
        secret = decode_wif(wif_for_seed(seed))
        self.assertEqual(len(secret), 32)
        with self.assertRaises(ValueError):
            decode_wif("not-a-wif")


if __name__ == "__main__":
    unittest.main(verbosity=2)
