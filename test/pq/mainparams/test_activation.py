#!/usr/bin/env python3
"""Unit tests for the private main-parameter PoS/activation driver."""

from pathlib import Path
from types import SimpleNamespace
import unittest

from activation import Driver, parser
from longrun import AgreementError
from pos import (
    MAIN,
    REGTEST,
    PQ_MASK,
    PosRig,
    VERSIONBITS_TOP,
    activation_plan,
    aligned,
    compare_all_states,
    expected_version,
    fake_time_ns,
    first_mpos_candidate,
    first_pos_height,
    lock_still_possible,
    next_mocktime,
    pow_submit_bytes,
    stake_wait_laps,
    threshold_reached,
    validate_port_base,
    window_start,
)


class ActivationTests(unittest.TestCase):
    def test_main_window_arithmetic(self):
        plan = activation_plan(MAIN)
        self.assertEqual(window_start(385021, 576), 384768)
        self.assertEqual(window_start(112, 4), 112)
        self.assertEqual(window_start(110, 4), 108)
        self.assertEqual(plan.partial_start, 385022)
        self.assertEqual(plan.partial_end, 385343)
        self.assertEqual(plan.partial_pos_blocks, 322)
        self.assertEqual(plan.full_start, 385344)
        self.assertEqual(plan.full_end, 385919)
        self.assertEqual(plan.locked_in_since, 385920)
        self.assertEqual(plan.active_since, 386496)
        self.assertEqual(plan.locked_observation_tip, 385919)
        self.assertEqual(plan.active_observation_tip, 386495)
        self.assertEqual(plan.pos_to_observe_locked, 898)
        self.assertEqual(plan.pos_to_observe_active, 1474)
        self.assertEqual(plan.pos_including_first_active, 1475)

    def test_regtest_pq_window_not_general_window(self):
        plan = activation_plan(REGTEST)
        self.assertEqual(REGTEST.window, 4)
        self.assertEqual(REGTEST.threshold, 3)
        self.assertEqual(REGTEST.last_pow, 110)
        self.assertEqual((plan.partial_start, plan.partial_end), (111, 111))
        self.assertEqual((plan.full_start, plan.full_end), (112, 115))
        self.assertEqual(plan.locked_in_since, 116)
        self.assertEqual(plan.active_since, 120)
        self.assertEqual(plan.pos_to_observe_active, 9)
        self.assertEqual(plan.pos_including_first_active, 10)

    def test_signalling_threshold_and_possibility(self):
        self.assertTrue(threshold_reached(432, 576, 576, 432))
        self.assertFalse(threshold_reached(431, 576, 576, 432))
        self.assertFalse(lock_still_possible(322, 576, 576, 432))
        self.assertTrue(lock_still_possible(356, 500, 576, 432))
        self.assertFalse(lock_still_possible(355, 500, 576, 432))
        with self.assertRaises(ValueError):
            threshold_reached(577, 576, 576, 432)

    def test_time_stepping(self):
        self.assertEqual(aligned(1015), 1008)
        self.assertEqual(next_mocktime(1008, 992), 1024)
        self.assertEqual(next_mocktime(1000, 1533498504), 1533498512)
        current = 1533498512
        previous = 1533498504
        for _ in range(20):
            current = next_mocktime(current, previous)
            self.assertEqual(current % 16, 0)
            self.assertGreater(current, previous)
            previous = current - 16

    def test_fake_clock_default_matches_documented_safe_scale(self):
        args = parser().parse_args(["--mode", "wp3c", "--workdir", "/private/wp3c"])
        self.assertEqual(args.fake_scale, 2)
        explicit = parser().parse_args([
            "--mode", "wp3c", "--workdir", "/private/wp3c", "--fake-scale", "32",
        ])
        self.assertEqual(explicit.fake_scale, 32)

    def test_fake_clock_shared_anchor_and_scale(self):
        real_anchor = 1_700_000_000_000_000_000
        fake_anchor = 1_533_498_528_000_000_000
        self.assertEqual(fake_time_ns(real_anchor, real_anchor, fake_anchor, 32), fake_anchor)
        self.assertEqual(fake_time_ns(real_anchor + 2_000_000_000, real_anchor,
                                      fake_anchor, 32),
                         fake_anchor + 64_000_000_000)
        with self.assertRaises(ValueError):
            fake_time_ns(real_anchor, real_anchor, fake_anchor, 0)

    def test_replay_waits_for_mempool_visibility(self):
        txid = "ab" * 32

        class FakeNode:
            def __init__(self, name):
                self.name = name
                self.mempool_calls = 0

            def call(self, method, *params, quiet=False):
                if method == "getrawmempool":
                    self.mempool_calls += 1
                    if self.name == "R" and self.mempool_calls < 3:
                        return []
                    return [txid]
                if method == "sendrawtransaction":
                    self.assert_already_known(params)
                if method == "gettransaction":
                    return {"confirmations": 0}
                raise AssertionError(f"unexpected RPC {method}")

            def assert_already_known(self, params):
                if self.name != "R" or params != (txid + "00",):
                    raise AssertionError("unexpected transaction submission")
                raise RuntimeError("already known")

        rig = PosRig.__new__(PosRig)
        rig.nodes = {name: FakeNode(name) for name in ("R", "P", "Q")}
        rig.replay_transactions = [{"txid": txid, "hex": txid + "00"}]

        def wait_for(description, predicate, laps, pause):
            self.assertEqual((laps, pause), (40, 0.25))
            for _ in range(laps):
                if predicate():
                    return
            raise AssertionError("bounded mempool wait exhausted")

        rig.wait_for = wait_for
        rig.replay_pending_transactions()
        self.assertEqual(rig.nodes["R"].mempool_calls, 3)

    def test_replay_accepts_funding_confirmed_during_startup(self):
        txid = "cd" * 32

        class ConfirmedNode:
            def call(self, method, *params, quiet=False):
                if method == "getrawmempool":
                    return []
                if method == "sendrawtransaction":
                    raise RuntimeError("already known")
                if method == "gettransaction":
                    self.assert_txid(params)
                    return {"confirmations": 1}
                raise AssertionError(f"unexpected RPC {method}")

            def assert_txid(self, params):
                if params != (txid,):
                    raise AssertionError("wrong transaction id")

        rig = PosRig.__new__(PosRig)
        rig.nodes = {name: ConfirmedNode() for name in ("R", "P", "Q")}
        rig.replay_transactions = [{"txid": txid, "hex": txid + "00"}]
        rig.replay_pending_transactions()

    def test_block_versions(self):
        self.assertEqual(expected_version("P", "started"), 0x20000008)
        self.assertEqual(expected_version("P", "locked_in"), 0x20000008)
        self.assertEqual(expected_version("P", "active"), VERSIONBITS_TOP)
        self.assertEqual(expected_version("R", "started"), VERSIONBITS_TOP)
        self.assertEqual(VERSIONBITS_TOP | PQ_MASK, 0x20000008)

    def test_mpos_candidate_uses_parent_height(self):
        self.assertEqual(MAIN.first_mpos, 385131)
        self.assertEqual(first_mpos_candidate(MAIN), 385132)
        self.assertEqual(first_mpos_candidate(REGTEST), 5001)

    def test_main_stake_wait_allows_probabilistic_kernel_delay(self):
        self.assertEqual(stake_wait_laps(MAIN) * 0.25, 1800)
        self.assertEqual(stake_wait_laps(REGTEST), 720)

    def test_wp4_partial_window_uses_r_only_without_mature_p_coinstake(self):
        producers = {385122: PQ_MASK, 385132: 0, 385133: 0, 385134: PQ_MASK,
                     385188: 0, 385244: PQ_MASK}

        class HistoryNode:
            def call(self, method, *params):
                if method == "getblockhash":
                    return f"hash-{params[0]}"
                if method == "getblockheader":
                    height = int(params[0].split("-")[-1])
                    return {"version": VERSIONBITS_TOP | producers[height]}
                raise AssertionError(f"unexpected history RPC {method}")

        driver = Driver.__new__(Driver)
        driver.spec = MAIN
        driver.plan = activation_plan(MAIN)
        driver.rig = SimpleNamespace(nodes={"P": HistoryNode()})
        self.assertEqual(driver.wp4_stake_role(385221), "R")
        self.assertEqual(driver.wp4_stake_role(385222), "R")
        self.assertEqual(driver.wp4_stake_role(385223), "P")
        self.assertEqual(driver.wp4_stake_role(385233), "R")
        self.assertEqual(driver.wp4_stake_role(385234), "R")
        self.assertEqual(driver.wp4_stake_role(385235), "P")
        self.assertEqual(driver.wp4_stake_role(385289), "R")
        self.assertEqual(driver.wp4_stake_role(385344), "P")
        self.assertEqual(driver.wp4_stake_role(386496), "P")

    def test_first_pos_trigger_and_receipt_use_the_same_height(self):
        self.assertEqual(first_pos_height(MAIN, "R"), 385022)
        self.assertEqual(first_pos_height(MAIN, "P"), 385122)
        self.assertEqual(first_pos_height(REGTEST, "R"), 111)
        self.assertEqual(first_pos_height(REGTEST, "P"), 112)
        with self.assertRaises(ValueError):
            first_pos_height(MAIN, "Q")

    def test_actual_tip_refreshes_height_hash_and_header_time(self):
        rows = self.states()
        rows["R"].update(height=385133, bestblockhash="2d" * 32)

        class TipNode:
            def call(self, method, *params):
                self.assert_call(method, params)
                return {"height": 385133, "time": 1535036160}

            def assert_call(self, method, params):
                if method != "getblockheader" or params != ("2d" * 32,):
                    raise AssertionError("unexpected tip RPC")

        rig = PosRig.__new__(PosRig)
        rig.nodes = {"R": TipNode()}
        rig.tip_time = 1535036000
        tip = rig.actual_tip(rows)
        self.assertEqual(tip, {"height": 385133, "bestblockhash": "2d" * 32,
                               "tip_time": 1535036160})
        self.assertEqual(rig.tip_time, 1535036160)

    def test_start_reanchors_stale_snapshot_clock_without_staking(self):
        for time_control in ("fake", "mock"):
            with self.subTest(time_control=time_control):
                rows = self.states()
                rows["R"].update(height=385133, bestblockhash="2d" * 32)

                class ResumeNode:
                    def call(self, method, *params, quiet=False):
                        if method == "getblockchaininfo":
                            return {"blocks": 385133, "bestblockhash": "2d" * 32}
                        if method == "getblockheader":
                            return {"height": 385133, "time": 1535036160}
                        raise AssertionError(f"unexpected resume RPC {method}")

                rig = PosRig.__new__(PosRig)
                rig.nodes = {"R": ResumeNode()}
                rig.mocktime = aligned(1535036000 + 16)
                rig.fake_anchor_ns = rig.mocktime * 1_000_000_000 if time_control == "fake" else None
                rig.fake_real_anchor_ns = 1 if time_control == "fake" else None
                rig.tip_time = None
                starts = []
                restarts = []
                anchors = []
                syncs = []
                rig.start_all = lambda staking=None: starts.append(staking)
                rig.restart_all = lambda staking=None: restarts.append(staking)
                rig.sync = lambda *args: syncs.append(args)
                rig.agreement = lambda *args, **kwargs: rows
                rig.jsonl = lambda name, row: anchors.append((name, row))

                driver = Driver.__new__(Driver)
                driver.args = SimpleNamespace(mode="wp4", time_control=time_control, fake_scale=2)
                driver.spec = MAIN
                driver.rig = rig
                statuses = []
                driver.status = lambda state, **extra: statuses.append((state, extra))

                driver.start()
                self.assertEqual(starts, [None])
                self.assertEqual(restarts, [None])
                self.assertEqual(syncs, [("R", "2d" * 32, 385133)])
                self.assertEqual(rig.mocktime, 1535036176)
                self.assertEqual(rig.tip_time, 1535036160)
                if time_control == "fake":
                    self.assertEqual(rig.fake_anchor_ns, 1535036176 * 1_000_000_000)
                self.assertEqual(anchors[0][0], "clock-anchors.jsonl")
                self.assertEqual(anchors[0][1]["source"], "actual-r-best-header")
                self.assertEqual(statuses[-1][1]["tip_time"], 1535036160)

    def states(self):
        row = {"height": 385920, "bestblockhash": "ab" * 32, "chainwork": "cd" * 32,
               "utxo_hash": "ef" * 32, "total_amount": "1.0", "transactions": 1,
               "txouts": 1, "initialblockdownload": False, "pq_mldsa": {}}
        return {name: dict(row) for name in ("R", "P", "Q")}

    def test_agreement_green(self):
        self.assertEqual(compare_all_states(self.states()), self.states())

    def test_agreement_best_hash_red(self):
        rows = self.states()
        rows["P"]["bestblockhash"] = "00" * 32
        with self.assertRaises(AgreementError):
            compare_all_states(rows)

    def test_agreement_utxo_red(self):
        rows = self.states()
        rows["R"]["utxo_hash"] = "00" * 32
        with self.assertRaises(AgreementError):
            compare_all_states(rows)

    def test_agreement_third_node_red(self):
        rows = self.states()
        rows["Q"]["chainwork"] = "00" * 32
        with self.assertRaises(AgreementError):
            compare_all_states(rows)

    def test_pow_submit_serialization(self):
        header = bytes(range(80))
        prevout = bytes(36)
        transactions = b"\x01tx"
        self.assertEqual(pow_submit_bytes(header + prevout + b"\x00" + transactions),
                         header + transactions)
        with self.assertRaises(ValueError):
            pow_submit_bytes(header + prevout + b"\x01" + transactions)

    def test_ports_stay_in_job_allocation(self):
        validate_port_base(39200)
        validate_port_base(39287)
        for invalid in (39199, 39288, 39300):
            with self.assertRaises(ValueError):
                validate_port_base(invalid)

    def test_source_assumptions_are_pinned(self):
        root = Path(__file__).resolve().parents[3]
        versionbits = (root / "src" / "versionbits.cpp").read_text()
        self.assertIn("id == Consensus::DEPLOYMENT_PQ_MLDSA && !pindex->IsProofOfStake()", versionbits)
        miner = (root / "test" / "pq" / "mainparams" / "mainparams.py").read_text()
        self.assertIn('struct.pack("<i", 0x20000000)', miner)
        wallet = (root / "src" / "wallet" / "wallet.cpp").read_text()
        self.assertIn("pindexPrev->nHeight >= consensusParams.nFirstMPoSBlock", wallet)


if __name__ == "__main__":
    unittest.main(verbosity=2)
