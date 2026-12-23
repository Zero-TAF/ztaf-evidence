import copy
import unittest

from ztaf_evidence.retention import EvidenceRetentionPackage, RetentionError
from ztaf_evidence.store import EvidenceStore


def empty_assessment_export():
    from ztaf_evidence.assessments import AssessmentRegistry
    return AssessmentRegistry().export()


def empty_attestation_export():
    from ztaf_evidence.attestations import AttestationRegistry
    return AttestationRegistry().export()


def empty_trust_export():
    from ztaf_evidence.provenance import TrustConfigurationLedger
    return TrustConfigurationLedger().export()


def empty_anchor_export():
    from ztaf_evidence.anchoring import AnchorReceiptLedger
    return AnchorReceiptLedger().export()


def package():
    return EvidenceRetentionPackage.build({
        "evidence_store": EvidenceStore().export(),
        "assessment_registry": empty_assessment_export(),
        "attestation_registry": empty_attestation_export(),
        "trust_configuration_ledger": empty_trust_export(),
        "anchor_receipt_ledger": empty_anchor_export(),
    }, created_at="2026-12-23T00:00:00Z")


class TestEvidenceRetentionPackage(unittest.TestCase):
    def test_build_and_restore_preserves_exact_package_hash(self):
        value = package()
        restored = EvidenceRetentionPackage.restore(
            value, expected_package_hash=value["package_hash"]
        )
        self.assertEqual(restored["evidence_store"], value["artifacts"]["evidence_store"])
        self.assertEqual(EvidenceRetentionPackage.verify(value), (True, None))

    def test_caller_mutation_does_not_change_package(self):
        value = package()
        original = value["package_hash"]
        restored = EvidenceRetentionPackage.restore(value)
        restored["evidence_store"]["head"]["record_count"] = 9
        self.assertEqual(value["package_hash"], original)
        self.assertTrue(EvidenceRetentionPackage.verify(value)[0])

    def test_tampered_artifact_rejected(self):
        value = package()
        value["artifacts"]["evidence_store"]["head"]["record_count"] = 1
        valid, reason = EvidenceRetentionPackage.verify(value)
        self.assertFalse(valid)
        self.assertIn("artifact hash mismatch", reason)

    def test_internal_registry_tamper_rejected_even_when_rehashed(self):
        value = package()
        value["artifacts"]["evidence_store"]["head"]["record_count"] = 1
        value["artifact_hashes"]["evidence_store"] = __import__(
            "ztaf_evidence.retention", fromlist=["content_hash"]
        ).content_hash(value["artifacts"]["evidence_store"])
        unsigned = {key: item for key, item in value.items() if key != "package_hash"}
        value["package_hash"] = __import__(
            "ztaf_evidence.retention", fromlist=["content_hash"]
        ).content_hash(unsigned)
        valid, reason = EvidenceRetentionPackage.verify(value)
        self.assertFalse(valid)
        self.assertIn("evidence_store recovery verification failed", reason)

    def test_older_snapshot_rejected_against_latest_external_checkpoint(self):
        older = package()
        newer = EvidenceRetentionPackage.build({
            **older["artifacts"],
            "evidence_store": EvidenceStore().export(),
        }, created_at="2026-12-23T00:01:00Z")
        valid, reason = EvidenceRetentionPackage.verify(
            older, expected_package_hash=newer["package_hash"]
        )
        self.assertFalse(valid)
        self.assertIn("latest checkpoint", reason)

    def test_missing_required_artifact_rejected(self):
        value = package()
        del value["artifacts"]["anchor_receipt_ledger"]
        valid, reason = EvidenceRetentionPackage.verify(value)
        self.assertFalse(valid)
        self.assertIn("missing required", reason)

    def test_build_rejects_incomplete_artifact_set(self):
        with self.assertRaises(RetentionError):
            EvidenceRetentionPackage.build({}, created_at="caller-asserted")
