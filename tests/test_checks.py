"""Tests for deterministic checks against the synthetic sample evidence.

The sample evidence set contains deliberate control weaknesses; these tests
pin both the weaknesses (FAIL/REVIEW) and the clean configurations (PASS) so
any change to check logic that alters a conclusion is caught.
"""

import unittest
from pathlib import Path

from sfaudit.checks import REGISTRY, Status, run_checks
from sfaudit.config import AuditConfig
from sfaudit.evidence import EvidenceStore

SAMPLE = Path(__file__).resolve().parent.parent / "evidence" / "sample"

EXPECTED = {
    "SFA-IAM-001": Status.PASS,
    "SFA-IAM-002": Status.PASS,
    "SFA-IAM-003": Status.FAIL,      # ACCOUNTADMIN granted to REPORTING_ADMIN
    "SFA-IAM-004": Status.PASS,      # default-hierarchy grant excluded
    "SFA-IAM-005": Status.PASS,
    "SFA-IAM-006": Status.FAIL,      # USAGE on ANALYTICS granted to PUBLIC
    "SFA-IAM-007": Status.REVIEW,    # REPORTING_ADMIN holds MANAGE GRANTS
    "SFA-IAM-008": Status.REVIEW,    # LEGACY_ETL orphaned
    "SFA-IAM-009": Status.REVIEW,    # ANALYST holds SELECT WITH GRANT OPTION
    "SFA-NET-001": Status.PASS,
    "SFA-NET-002": Status.PASS,
    "SFA-NET-003": Status.PASS,
    "SFA-DAT-001": Status.REVIEW,
    "SFA-DAT-002": Status.REVIEW,
    "SFA-DAT-003": Status.FAIL,      # PREVENT_UNLOAD_TO_INLINE_URL = false
    "SFA-DAT-004": Status.PASS,
    "SFA-DAT-005": Status.PASS,
    "SFA-DAT-006": Status.PASS,
    "SFA-DAT-007": Status.FAIL,      # RAW_LANDING retention 0
    "SFA-DAT-008": Status.PASS,
    "SFA-DAT-009": Status.REVIEW,
    "SFA-DAT-010": Status.REVIEW,
    "SFA-DAT-011": Status.REVIEW,    # MARKET_DATA imported share
    "SFA-OPS-001": Status.FAIL,      # ADHOC_WH never suspends
    "SFA-OPS-002": Status.REVIEW,    # LOAD_WH auto_resume disabled
    "SFA-OPS-003": Status.FAIL,      # ADHOC_WH uncovered, no account monitor
    "SFA-OPS-004": Status.PASS,
}


class TestChecksAgainstSample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = EvidenceStore.load(SAMPLE)
        cls.results = {r.check_id: r for r in run_checks(cls.store, AuditConfig())}

    def test_every_registered_check_has_expectation(self):
        self.assertEqual(set(REGISTRY), set(EXPECTED))

    def test_expected_statuses(self):
        for check_id, status in EXPECTED.items():
            with self.subTest(check_id=check_id):
                self.assertIs(self.results[check_id].status, status,
                              self.results[check_id].summary)

    def test_results_carry_evidence_and_logic(self):
        for item in self.results.values():
            with self.subTest(check_id=item.check_id):
                self.assertTrue(item.evidence, "evidence filenames missing")
                self.assertTrue(item.logic, "documented test logic missing")

    def test_missing_evidence_yields_not_tested(self):
        store = EvidenceStore.load(SAMPLE.parent / "does_not_exist")
        results = run_checks(store, AuditConfig())
        self.assertTrue(all(r.status is Status.NOT_TESTED for r in results))

    def test_thresholds_come_from_config(self):
        config = AuditConfig(accountadmin_max_users=1)
        results = {r.check_id: r for r in run_checks(self.store, config)}
        self.assertIs(results["SFA-IAM-002"].status, Status.FAIL)


if __name__ == "__main__":
    unittest.main()
