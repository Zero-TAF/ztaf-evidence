"""AVA assessment registry tests (run from repo root)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ztaf_evidence.assessments import (  # noqa: E402
    AssessmentError, AssessmentRegistry, ava_content_hash,
)


def ava(ava_id="ava-0001", **extra):
    base = {
        "zt_ava_version": "0.1.0",
        "ava_id": ava_id,
        "lifecycle_status": "active",
        "assessment_state": "provisional",
        "vulnerability": {
            "vulnerability_id": "fixture-vulnerability-01",
            "description": "Synthetic vulnerability used only for registry tests.",
            "exploit_path": {
                "description": "Synthetic path demonstrating artifact retention.",
                "preconditions": ["fixture precondition"],
                "steps": ["fixture step"],
                "security_effect": "fixture security effect",
            },
        },
        "affected_components": [{
            "component_ref": "urn:fixture:agent:alpha",
            "component_type": "agent",
            "version": "1.2.3",
            "configuration_digest": "sha256:fixture-config",
            "relationship_to_exploit_path": "directly exposed",
        }],
        "method_assessments": [{
            "method_id": "OWASP-AIVSS",
            "method_version": "1.0",
            "source_reference": "https://example.invalid/fixture-method-source",
            "assessed_at": "2026-12-23T00:00:00Z",
            "source_result": {
                "fixture": "synthetic-only",
                "dimension_example": "X",
            },
            "source_vector": "fixture-vector",
            "agentic_effect_class": "AX",
            "agentic_u": "informative-fixture",
            "unknown_dimensions": ["LC"],
        }],
        "evidence": [{
            "evidence_ref": "urn:fixture:evidence:reproduction-1",
            "evidence_type": "reproduction",
            "digest": "sha256:fixture-evidence",
            "collected_at": "2026-12-22T00:00:00Z",
        }],
        "assessor": {"assessor_id": "fixture-assessor", "organisation": "Synthetic Test Suite"},
        "assessed_at": "2026-12-23T00:00:00Z",
        "currency": {"status": "not_determined", "basis": "Synthetic fixture; no currency claim."},
        "mitigations": [{
            "mitigation_id": "mit-01",
            "description": "Synthetic unverified mitigation.",
            "claim_status": "claimed",
            "verification_status": "not_verified",
            "verification_evidence_refs": [],
        }],
        "residual_exposure": {
            "statement": "Residual exposure is not determined in this synthetic fixture.",
            "basis": "No mitigation verification is asserted.",
            "no_verified_reduction": True,
        },
        "reassessment_triggers": ["component version changes", "new exploit evidence"],
    }
    base.update(extra)
    return base


class TestAssessmentRegistry(unittest.TestCase):
    def test_submit_computes_canonical_hash_and_retains_unknown(self):
        registry = AssessmentRegistry()
        stored = registry.submit(ava())
        self.assertEqual(stored["artifact_hash"], ava_content_hash(stored))
        self.assertEqual(stored["method_assessments"][0]["unknown_dimensions"], ["LC"])
        self.assertEqual(stored["method_assessments"][0]["source_result"]["dimension_example"], "X")

    def test_supplied_hash_must_match(self):
        registry = AssessmentRegistry()
        bad = ava()
        bad["artifact_hash"] = "zt-sha256:" + "00" * 32
        with self.assertRaises(AssessmentError):
            registry.submit(bad)

    def test_duplicate_identifier_rejected(self):
        registry = AssessmentRegistry()
        registry.submit(ava())
        with self.assertRaises(AssessmentError):
            registry.submit(ava())

    def test_invalid_or_missing_component_binding_rejected(self):
        registry = AssessmentRegistry()
        bad = ava()
        bad["affected_components"] = [{"component_ref": "", "component_type": "agent", "version": "1"}]
        with self.assertRaises(AssessmentError):
            registry.submit(bad)

    def test_supersession_requires_existing_target(self):
        registry = AssessmentRegistry()
        with self.assertRaises(AssessmentError):
            registry.submit(ava("ava-0002", supersedes=["ava-missing"]))

    def test_supersession_is_append_only(self):
        registry = AssessmentRegistry()
        first = registry.submit(ava("ava-0001"))
        second = registry.submit(ava(
            "ava-0002", supersedes=["ava-0001"],
            assessment_state="complete",
        ))
        self.assertEqual(registry.get("ava-0001")["artifact_hash"], first["artifact_hash"])
        self.assertEqual(second["supersedes"], ["ava-0001"])
        self.assertEqual(len(registry.export()["assessments"]), 2)

    def test_returned_objects_cannot_mutate_registry(self):
        registry = AssessmentRegistry()
        stored = registry.submit(ava())
        stored["method_assessments"][0]["source_result"]["dimension_example"] = "LOW"
        self.assertEqual(
            registry.get("ava-0001")["method_assessments"][0]["source_result"]["dimension_example"],
            "X",
        )

    def test_export_and_head_verify(self):
        registry = AssessmentRegistry()
        registry.submit(ava("ava-0001"))
        registry.submit(ava("ava-0002"))
        exported = registry.export()
        ok, reason = AssessmentRegistry.verify_export(exported)
        self.assertTrue(ok, reason)

    def test_export_tampering_detected(self):
        registry = AssessmentRegistry()
        registry.submit(ava())
        exported = registry.export()
        exported["assessments"][0]["assessment_state"] = "complete"
        ok, reason = AssessmentRegistry.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("hash mismatch", reason)

    def test_head_tampering_detected(self):
        registry = AssessmentRegistry()
        registry.submit(ava())
        exported = registry.export()
        exported["head"]["assessment_count"] = 2
        ok, reason = AssessmentRegistry.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("assessment_count", reason)


if __name__ == "__main__":
    unittest.main()
