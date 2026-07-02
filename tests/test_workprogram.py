"""Tests for the RCM library, scoping, and rendering."""

import unittest
from pathlib import Path

from sfaudit.checks import REGISTRY, run_checks
from sfaudit.config import AuditConfig
from sfaudit.evidence import EvidenceStore
from sfaudit.workprogram import (
    load_controls, load_scopes, rcm_csv, select_controls, work_program_markdown,
)

SAMPLE = Path(__file__).resolve().parent.parent / "evidence" / "sample"


class TestWorkProgram(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.controls = load_controls()

    def test_library_loads_and_validates_check_refs(self):
        self.assertGreater(len(self.controls), 10)
        for control in self.controls:
            for proc in control.procedures:
                if proc.type == "automated":
                    self.assertIn(proc.check, REGISTRY)

    def test_every_check_is_mapped_to_a_control(self):
        mapped = {
            p.check for c in self.controls for p in c.procedures if p.type == "automated"
        }
        self.assertEqual(mapped, set(REGISTRY),
                         "every automated check should appear in the RCM")

    def test_scope_filtering(self):
        iam_only = select_controls(self.controls, scope="iam")
        self.assertTrue(iam_only)
        self.assertTrue(all(c.domain == "IAM" for c in iam_only))
        full = select_controls(self.controls, scope="full")
        self.assertEqual(len(full), len(self.controls))

    def test_unknown_scope_raises(self):
        with self.assertRaises(KeyError):
            select_controls(self.controls, scope="nope")

    def test_all_scopes_resolve(self):
        for name in load_scopes():
            self.assertTrue(select_controls(self.controls, scope=name),
                            f"scope {name!r} selects no controls")

    def test_rendering_with_results(self):
        store = EvidenceStore.load(SAMPLE)
        results = run_checks(store, AuditConfig())
        md = work_program_markdown(self.controls, "full", results)
        self.assertIn("SFA-C-IAM-01", md)
        self.assertIn("current result: **FAIL**", md)
        csv_text = rcm_csv(self.controls, results)
        self.assertIn("SFA-IAM-003=FAIL", csv_text)


if __name__ == "__main__":
    unittest.main()
