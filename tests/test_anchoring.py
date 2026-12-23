"""Tests for canonical evidence anchor manifests and externally verified receipts."""
import copy
import unittest

from ztaf_evidence.anchoring import (
    AnchorReceiptLedger, AnchoringError, EvidenceAnchorManifest, content_hash,
)
from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.attestations import AttestationRegistry
from ztaf_evidence.provenance import TrustConfigurationLedger


def exports():
    assessments = AssessmentRegistry().export()
    attestations = AttestationRegistry().export()
    trust = TrustConfigurationLedger().export()
    return assessments, attestations, trust


class TestEvidenceAnchorManifest(unittest.TestCase):
    def test_manifest_binds_all_three_registry_exports(self):
        assessments, attestations, trust = exports()
        manifest = EvidenceAnchorManifest.build(
            assessment_registry_export=assessments,
            attestation_registry_export=attestations,
            trust_configuration_ledger_export=trust,
            created_at="2026-12-23T10:00:00Z",
        )
        valid, reason = EvidenceAnchorManifest.verify(
            manifest, assessment_registry_export=assessments,
            attestation_registry_export=attestations,
            trust_configuration_ledger_export=trust,
        )
        self.assertTrue(valid, reason)
        self.assertEqual(manifest["manifest_hash"], content_hash({
            key: value for key, value in manifest.items() if key != "manifest_hash"
        }))

    def test_manifest_rejects_substituted_registry_export(self):
        assessments, attestations, trust = exports()
        manifest = EvidenceAnchorManifest.build(
            assessment_registry_export=assessments,
            attestation_registry_export=attestations,
            trust_configuration_ledger_export=trust,
            created_at="2026-12-23T10:00:00Z",
        )
        changed = copy.deepcopy(attestations)
        changed["head"]["artifact_count"] = 99
        valid, reason = EvidenceAnchorManifest.verify(
            manifest, assessment_registry_export=assessments,
            attestation_registry_export=changed,
            trust_configuration_ledger_export=trust,
        )
        self.assertFalse(valid)
        self.assertIn("failed verification", reason)

    def test_manifest_rejects_unqualified_created_at(self):
        assessments, attestations, trust = exports()
        with self.assertRaises(AnchoringError):
            EvidenceAnchorManifest.build(
                assessment_registry_export=assessments,
                attestation_registry_export=attestations,
                trust_configuration_ledger_export=trust,
                created_at="2026-12-23T10:00:00",
            )


class TestAnchorReceiptLedger(unittest.TestCase):
    def test_receipt_is_recorded_only_after_provider_verification(self):
        ledger = AnchorReceiptLedger()
        receipt = {"service": "independent-log", "inclusion_proof": ["opaque-proof"]}
        entry = ledger.append(
            manifest_hash="zt-sha256:" + "ab" * 32,
            provider_id="provider.example",
            statement_ref="statement-001",
            receipt=receipt,
            verifier=lambda evidence: (evidence["receipt"] == receipt, None),
        )
        self.assertEqual(entry["verification_status"], "verified")
        self.assertTrue(AnchorReceiptLedger.verify_export(ledger.export())[0])

    def test_unverified_receipt_is_rejected(self):
        ledger = AnchorReceiptLedger()
        with self.assertRaises(AnchoringError):
            ledger.append(
                manifest_hash="zt-sha256:" + "ab" * 32,
                provider_id="provider.example",
                statement_ref="statement-001",
                receipt={"proof": "not-verified"},
                verifier=lambda _: (False, "invalid inclusion proof"),
            )
        self.assertEqual(ledger.export()["head"]["entry_count"], 0)

    def test_receipt_ledger_detects_tampering(self):
        ledger = AnchorReceiptLedger()
        ledger.append(
            manifest_hash="zt-sha256:" + "ab" * 32,
            provider_id="provider.example",
            statement_ref="statement-001",
            receipt={"proof": "verified"},
            verifier=lambda _: (True, None),
        )
        exported = ledger.export()
        exported["entries"][0]["receipt"]["proof"] = "substituted"
        valid, reason = AnchorReceiptLedger.verify_export(exported)
        self.assertFalse(valid)
        self.assertIn("receipt hash", reason)

    def test_receipt_input_isolated_from_caller_mutation(self):
        ledger = AnchorReceiptLedger()
        receipt = {"proof": "verified"}
        ledger.append(
            manifest_hash="zt-sha256:" + "ab" * 32,
            provider_id="provider.example",
            statement_ref="statement-001",
            receipt=receipt,
            verifier=lambda _: (True, None),
        )
        receipt["proof"] = "mutated"
        self.assertEqual(ledger.export()["entries"][0]["receipt"]["proof"], "verified")


if __name__ == "__main__":
    unittest.main()
