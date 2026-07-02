"""Tests for evidence ingest and inventory."""

import unittest
from pathlib import Path

from sfaudit.evidence import ARTIFACTS, EvidenceStore

SAMPLE = Path(__file__).resolve().parent.parent / "evidence" / "sample"


class TestEvidenceStore(unittest.TestCase):
    def setUp(self):
        self.store = EvidenceStore.load(SAMPLE)

    def test_all_artifacts_load(self):
        for key in ARTIFACTS:
            self.assertTrue(self.store.has(key), f"{key}: {self.store.problems.get(key)}")

    def test_header_only_file_is_valid_empty_table(self):
        # show_row_access_policies.csv is header-only in the sample set.
        self.assertTrue(self.store.has("show_row_access_policies"))
        self.assertEqual(self.store.rows("show_row_access_policies"), [])

    def test_headers_normalized_case_insensitively(self):
        # grants_to_users.csv ships with uppercase headers.
        row = self.store.rows("grants_to_users")[0]
        self.assertIn("grantee_name", row)

    def test_parameter_lookup(self):
        row = self.store.parameter("network_policy")
        self.assertIsNotNone(row)
        self.assertEqual(row["value"], "CORP_POLICY")
        self.assertIsNone(self.store.parameter("NOT_A_PARAMETER"))

    def test_missing_artifact_recorded_as_problem(self):
        store = EvidenceStore.load(SAMPLE.parent / "does_not_exist")
        self.assertFalse(store.tables)
        self.assertEqual(set(store.problems), set(ARTIFACTS))

    def test_inventory_hashes_every_file(self):
        records = self.store.inventory()
        self.assertEqual(len(records), 12)
        for record in records:
            self.assertEqual(len(record.sha256), 64)

    def test_inventory_csv_links_artifacts(self):
        text = self.store.inventory_csv()
        self.assertIn("show_roles.csv,show_roles,", text)


if __name__ == "__main__":
    unittest.main()
