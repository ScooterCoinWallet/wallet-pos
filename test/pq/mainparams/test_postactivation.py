#!/usr/bin/env python3
"""Unit tests for the WP5 post-activation driver; no node is started."""

import copy
import hashlib
import unittest

from longrun import AgreementError
from mainparams import wif_for_seed
from postactivation import (
    COMPARE_KEYS,
    INVALID_ROWS,
    MAIN_CAP,
    R_HASHES,
    ROWS,
    compare_state_rows,
    decode_wif,
    fresh_sync_estimate,
    over_cap_count,
    select_rows,
    subsidy,
    validate_profile,
    validate_receipt,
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


class PostActivationTests(unittest.TestCase):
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
