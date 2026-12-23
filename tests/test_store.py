"""Evidence store and bundle tests (run from repo root)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ztaf_evidence.bundle import assemble, verify  # noqa: E402
from ztaf_evidence.store import EvidenceStore, GENESIS, StoreError  # noqa: E402


def record(n, decision="permit", **extra):
    base = {
        "zt_record_version": "0.1.0",
        "record_id": f"rec-{n:04d}",
        "timestamp": "2026-11-23T00:00:00Z",
        "task_identity": f"task-{n:04d}",
        "mandate_id": "ZT-MND-X",
        "mandate_hash": "zt-sha256:" + "ab" * 32,
        "decision_class": "refund-issue",
        "action": {"tool": "payments-api", "operation": "refund",
                   "parameters_hash": "zt-sha256:" + "cd" * 32},
        "rule_applied": "POL-REFUND-1",
        "decision": decision,
        "required_grade": "TG-2",
        "evidenced_grade": "TG-2",
    }
    base.update(extra)
    return base


class TestChain(unittest.TestCase):
    def test_append_and_verify(self):
        store = EvidenceStore()
        first = store.append(record(1))
        self.assertEqual(first["previous_record_hash"], GENESIS)
        second = store.append(record(2, decision="deny"))
        self.assertEqual(second["previous_record_hash"], first["record_hash"])
        ok, reason = store.verify()
        self.assertTrue(ok, reason)

    def test_tamper_detected(self):
        store = EvidenceStore()
        store.append(record(1))
        store.append(record(2))
        exported = store.export()
        exported["records"][1]["decision"] = "approve"  # forge a permit into an approval
        ok, reason = EvidenceStore.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("mismatch", reason)

    def test_link_break_detected(self):
        store = EvidenceStore()
        store.append(record(1))
        store.append(record(2))
        exported = store.export()
        del exported["records"][0]  # splicing history breaks the link
        ok, reason = EvidenceStore.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("chain link broken", reason)

    def test_required_fields(self):
        store = EvidenceStore()
        bad = record(1)
        del bad["mandate_hash"]
        with self.assertRaises(StoreError):
            store.append(bad)

    def test_approval_requires_approver(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(record(1, decision="approve"))

    def test_escalation_requires_bundle_reference(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(record(1, decision="escalate"))

    def test_transparency_does_not_change_record_hash(self):
        store = EvidenceStore()
        r = store.append(record(1))
        h1 = r["record_hash"]
        r["transparency"] = {"statement_ref": "scitt:xyz", "receipt": {"a": 1}}
        self.assertEqual(r["record_hash"], h1)



class TestAssessmentReferences(unittest.TestCase):
    def reference(self, **extra):
        value = {
            "ava_id": "ava-0001",
            "ava_hash": "zt-sha256:" + "ef" * 32,
            "component_refs": ["urn:component:agent-1"],
            "assessment_state": "provisional",
            "currency_status": "not_determined",
        }
        value.update(extra)
        return value

    def test_decision_record_binds_assessment_snapshot(self):
        store = EvidenceStore()
        stored = store.append(record(1, vulnerability_assessments=[self.reference()]))
        self.assertEqual(stored["vulnerability_assessments"][0]["ava_id"], "ava-0001")
        self.assertTrue(store.verify()[0])

    def test_invalid_assessment_reference_rejected(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(record(1, vulnerability_assessments=[self.reference(currency_status="low")]))

    def test_missing_component_binding_rejected(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(record(1, vulnerability_assessments=[self.reference(component_refs=[])]))


class TestProvenanceReferences(unittest.TestCase):
    def assessment(self):
        return {
            "ava_id": "ava-prov-01",
            "ava_hash": "zt-sha256:" + "ef" * 32,
            "component_refs": ["urn:component:agent-1"],
            "assessment_state": "complete",
            "currency_status": "current",
        }

    def provenance(self, **extra):
        value = {
            "ava_id": "ava-prov-01",
            "ava_hash": "zt-sha256:" + "ef" * 32,
            "attestation_hash": "zt-sha256:" + "12" * 32,
            "provenance_status": "verified",
            "snapshot_binding": "verified",
            "signature_verification": "verified",
            "issuer_trust": "trusted",
            "scope_authorisation": "authorised",
            "issuer_id": "issuer-01",
            "key_id": "key-01",
            "assessment_scope": "agentic-system",
            "trust_basis": "configured issuer trust store",
        }
        value.update(extra)
        return value

    def record_with_provenance(self, provenance=None):
        return record(
            1,
            vulnerability_assessments=[self.assessment()],
            ava_provenance=[provenance or self.provenance()],
        )

    def test_valid_provenance_is_bound_and_hashed(self):
        store = EvidenceStore()
        stored = store.append(self.record_with_provenance())
        self.assertEqual(stored["ava_provenance"][0]["ava_id"], "ava-prov-01")
        self.assertTrue(store.verify()[0])

    def test_provenance_must_bind_exact_ava_hash(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(self.record_with_provenance(
                self.provenance(ava_hash="zt-sha256:" + "34" * 32)
            ))

    def test_provenance_requires_matching_assessment_reference(self):
        store = EvidenceStore()
        bad = record(1, ava_provenance=[self.provenance()])
        with self.assertRaises(StoreError):
            store.append(bad)

    def test_invalid_verification_outcome_rejected(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(self.record_with_provenance(
                self.provenance(signature_verification="unverified")
            ))

    def test_malformed_attestation_hash_rejected(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(self.record_with_provenance(
                self.provenance(attestation_hash="not-a-hash")
            ))

    def test_historical_trust_binding_requires_all_fields(self):
        store = EvidenceStore()
        with self.assertRaises(StoreError):
            store.append(self.record_with_provenance(
                self.provenance(
                    historical_verification_status="verified_under_recorded_trust",
                    trust_configuration_hash="zt-sha256:" + "56" * 32,
                )
            ))

    def test_complete_historical_trust_binding_accepted(self):
        store = EvidenceStore()
        stored = store.append(self.record_with_provenance(
            self.provenance(
                historical_verification_status="verified_under_recorded_trust",
                trust_configuration_hash="zt-sha256:" + "56" * 32,
                trust_snapshot_id="trust-0123456789abcdef01234567",
                trust_ledger_entry_hash="zt-sha256:" + "78" * 32,
                trust_snapshot_observed_at="2026-11-24T00:00:00Z",
            )
        ))
        self.assertTrue(store.verify()[0])
        self.assertIn("trust_snapshot_id", stored["ava_provenance"][0])

    def test_duplicate_provenance_ava_reference_rejected(self):
        store = EvidenceStore()
        p = self.provenance()
        with self.assertRaises(StoreError):
            store.append(record(
                1,
                vulnerability_assessments=[self.assessment()],
                ava_provenance=[p, dict(p)],
            ))

    def test_nested_input_and_return_values_cannot_mutate_stored_record(self):
        store = EvidenceStore()
        incoming = self.record_with_provenance()
        stored = store.append(incoming)
        original_hash = stored["record_hash"]
        incoming["ava_provenance"][0]["issuer_id"] = "attacker"
        stored["ava_provenance"][0]["issuer_id"] = "also-attacker"
        self.assertTrue(store.verify()[0])
        self.assertEqual(store.export()["records"][0]["ava_provenance"][0]["issuer_id"], "issuer-01")
        self.assertEqual(store.export()["records"][0]["record_hash"], original_hash)

    def test_exported_nested_mutation_cannot_mutate_store(self):
        store = EvidenceStore()
        store.append(self.record_with_provenance())
        exported = store.export()
        exported["records"][0]["ava_provenance"][0]["issuer_id"] = "attacker"
        self.assertTrue(store.verify()[0])
        self.assertEqual(store.export()["records"][0]["ava_provenance"][0]["issuer_id"], "issuer-01")

    def test_verify_export_rejects_malformed_provenance_even_if_rehashed(self):
        store = EvidenceStore()
        stored = store.append(self.record_with_provenance())
        exported = store.export()
        exported["records"][0]["ava_provenance"][0]["issuer_trust"] = "untrusted"
        exported["records"][0]["record_hash"] = __import__(
            "ztaf_evidence.store", fromlist=["record_content_hash"]
        ).record_content_hash(exported["records"][0])
        exported["head"]["last_record_hash"] = exported["records"][0]["record_hash"]
        exported["head"]["batch_root"] = store.batch_root()
        ok, reason = EvidenceStore.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("invalid issuer_trust", reason)

    def test_verify_export_rejects_malformed_envelope(self):
        self.assertFalse(EvidenceStore.verify_export([])[0])
        self.assertFalse(EvidenceStore.verify_export({"records": "bad"})[0])


class TestBatchRoot(unittest.TestCase):
    def test_deterministic_and_sensitive(self):
        store = EvidenceStore()
        store.append(record(1))
        root_one = store.batch_root()
        self.assertEqual(store.batch_root(), root_one)
        store.append(record(2))
        self.assertNotEqual(store.batch_root(), root_one)

    def test_head_matches_on_export(self):
        store = EvidenceStore()
        store.append(record(1))
        store.append(record(2))
        store.append(record(3))
        exported = store.export()
        self.assertEqual(exported["head"]["record_count"], 3)
        ok, reason = EvidenceStore.verify_export(exported)
        self.assertTrue(ok, reason)

    def test_head_catches_batch_root_tamper(self):
        store = EvidenceStore()
        store.append(record(1))
        exported = store.export()
        exported["head"]["batch_root"] = "zt-sha256:" + "00" * 32
        ok, reason = EvidenceStore.verify_export(exported)
        self.assertFalse(ok)
        self.assertIn("batch_root", reason)


class TestBundle(unittest.TestCase):
    def context(self):
        return {
            "decision_class": "refund-issue",
            "matched_rule": "POL-REFUND-1: above EUR 200 escalates",
            "proposed_action": {"tool": "payments-api", "operation": "refund",
                                 "amount": 250, "customer": "C-0007"},
            "options": ["approve", "deny", "request-more-context"],
            "provenance": {"mandate_id": "ZT-MND-VEC-0003",
                            "task_identity": "task-0007"},
        }

    def test_assemble_and_verify(self):
        bundle = assemble(self.context(), "bundle-0001", "2026-11-23T00:00:00Z")
        self.assertTrue(verify(bundle))

    def test_tamper_detected(self):
        bundle = assemble(self.context(), "bundle-0001", "2026-11-23T00:00:00Z")
        bundle["context"]["proposed_action"]["amount"] = 2500
        self.assertFalse(verify(bundle))

    def test_incomplete_context_raises(self):
        bad = self.context()
        del bad["options"]
        with self.assertRaises(ValueError):
            assemble(bad, "bundle-0002", "2026-11-23T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
