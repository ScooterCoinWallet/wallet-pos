#!/usr/bin/env python3
"""Unit tests for the private main-parameter PoS/activation driver."""

from pathlib import Path
import unittest

from longrun import AgreementError
from pos import (
    MAIN,
    REGTEST,
    PQ_MASK,
    VERSIONBITS_TOP,
    activation_plan,
    aligned,
    compare_all_states,
    expected_version,
    fake_time_ns,
    first_mpos_candidate,
    lock_still_possible,
    next_mocktime,
    pow_submit_bytes,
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

    def test_fake_clock_shared_anchor_and_scale(self):
        real_anchor = 1_700_000_000_000_000_000
        fake_anchor = 1_533_498_528_000_000_000
        self.assertEqual(fake_time_ns(real_anchor, real_anchor, fake_anchor, 32), fake_anchor)
        self.assertEqual(fake_time_ns(real_anchor + 2_000_000_000, real_anchor,
                                      fake_anchor, 32),
                         fake_anchor + 64_000_000_000)
        with self.assertRaises(ValueError):
            fake_time_ns(real_anchor, real_anchor, fake_anchor, 0)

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
