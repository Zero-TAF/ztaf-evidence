"""Tests for the append-only AVA reassessment signal ledger."""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.reassessment import (
    GENESIS, ReassessmentSignalError, ReassessmentSignalLedger,
)
from test_assessments import ava


def signal(ava_artifact, signal_id="sig-001", **extra):
    value = {
        "signal_id": signal_id,
        "ava_id": ava_artifact["ava_id"],
        "ava_hash": ava_artifact["artifact_hash"],
        "trigger_type": "component_version_changed",
        "observed_at": "2026-12-23T01:00:00Z",
        "source_ref": "urn:fixture:change-event:001",
        "evidence_digest": "sha256:fixture-change-evidence",
    }
    value.update(extra)
    return value


class TestReassessmentSignalLedger(unittest.TestCase):
    def setUp(self):
        self.registry = AssessmentRegistry()
        self.ava = self.registry.submit(ava())
        self.ledger = ReassessmentSignalLedger()

    def test_signal_binds_exact_registered_snapshot(self):
        event = self.ledger.record_signal(self.registry, signal(self.ava))
        self.assertEqual(event["ava_hash"], self.ava["artifact_hash"])
        self.assertEqual(event["previous_event_hash"], GENESIS)
        self.assertEqual(self.ledger.continued_use_status(
            self.ava["ava_id"], self.ava["artifact_hash"]), "reassessment_required")

    def test_wrong_snapshot_hash_rejected(self):
        with self.assertRaises(ReassessmentSignalError):
            self.ledger.record_signal(self.registry, signal(
                self.ava, ava_hash="zt-sha256:" + "00" * 32))

    def test_unknown_ava_rejected(self):
        bad = signal(self.ava, ava_id="ava-missing")
        with self.assertRaises(ReassessmentSignalError):
            self.ledger.record_signal(self.registry, bad)

    def test_duplicate_signal_id_rejected(self):
        self.ledger.record_signal(self.registry, signal(self.ava))
        with self.assertRaises(ReassessmentSignalError):
            self.ledger.record_signal(self.registry, signal(self.ava))

    def test_signal_chain_and_export_verify(self):
        self.ledger.record_signal(self.registry, signal(self.ava))
        self.ledger.record_signal(self.registry, signal(
            self.ava, signal_id="sig-002", trigger_type="new_exploit_evidence"))
        ok, reason = ReassessmentSignalLedger.verify_export(self.ledger.export())
        self.assertTrue(ok, reason)

    def test_tampering_detected(self):
        self.ledger.record_signal(self.registry, signal(self.ava))
        exported = self.ledger.export()
        exported["events"][0]["trigger_type"] = "no_change"
        ok, reason = ReassessmentSignalLedger.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("event hash mismatch", reason)

    def test_ledger_does_not_mutate_ava_snapshot(self):
        original_hash = self.ava["artifact_hash"]
        self.ledger.record_signal(self.registry, signal(self.ava))
        self.assertEqual(self.registry.get(self.ava["ava_id"])["artifact_hash"], original_hash)
        self.assertNotIn("reassessment_status", self.registry.get(self.ava["ava_id"]))

    def test_no_signal_is_not_a_currency_assertion(self):
        self.assertEqual(self.ledger.continued_use_status(
            self.ava["ava_id"], self.ava["artifact_hash"]),
            "no_reassessment_signal_recorded")


if __name__ == "__main__":
    unittest.main()
