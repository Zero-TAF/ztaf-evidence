import copy
import unittest

from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.attestations import AttestationRegistry
from ztaf_evidence.anchoring import AnchorReceiptLedger
from ztaf_evidence.provenance import TrustConfigurationLedger
from ztaf_evidence.retention import EvidenceRetentionPackage
from ztaf_evidence.storage import RetentionAdapterConformance, RetentionAdapterError
from ztaf_evidence.store import EvidenceStore


def make_package():
    return EvidenceRetentionPackage.build({
        "evidence_store": EvidenceStore().export(),
        "assessment_registry": AssessmentRegistry().export(),
        "attestation_registry": AttestationRegistry().export(),
        "trust_configuration_ledger": TrustConfigurationLedger().export(),
        "anchor_receipt_ledger": AnchorReceiptLedger().export(),
    }, created_at="2026-12-23T00:00:00Z")


class FakeStorage:
    provider_id = "test-object-store"

    def __init__(self, corrupt_replica=False, corrupt_primary=False):
        self.objects = {}
        self.corrupt_replica = corrupt_replica
        self.corrupt_primary = corrupt_primary

    def put_immutable(self, *, object_key, payload, retention_until):
        self.objects["object://primary/1"] = payload
        self.objects["replica://one/1"] = b"corrupt" if self.corrupt_replica else payload
        return "object://primary/1"

    def read_object(self, *, object_ref):
        return b"corrupt" if self.corrupt_primary else self.objects[object_ref]

    def retention_evidence(self, *, object_ref):
        return {"signed": "retention-proof", "object_ref": object_ref}

    def list_replicas(self, *, object_ref):
        return [{"replica_ref": "replica://one/1", "receipt": {"signed": "replica-proof"}}]

    def read_replica(self, *, replica_ref):
        return self.objects[replica_ref]


class FakeCheckpoint:
    provider_id = "test-transparency"

    def __init__(self, package_hash):
        self.package_hash = package_hash

    def get_latest_checkpoint(self, *, scope):
        return {"scope": scope, "package_hash": self.package_hash,
                "sequence": 17, "receipt": {"signed": "checkpoint-proof"}}


def accept_receipt(evidence):
    return evidence.get("receipt", {}).get("signed") in {
        "retention-proof", "replica-proof", "checkpoint-proof"
    }, "receipt is not trusted"


class TestRetentionAdapterConformance(unittest.TestCase):
    def run_operation(self, storage=None):
        package = make_package()
        storage = storage or FakeStorage()
        record = RetentionAdapterConformance.execute(
            storage=storage,
            checkpoint_provider=FakeCheckpoint(package["package_hash"]),
            package=package, object_key="zero-taf/evidence/latest.json",
            retention_until="2030-01-01T00:00:00Z", checkpoint_scope="deployment/demo",
            minimum_replicas=1, storage_receipt_verifier=accept_receipt,
            replica_receipt_verifier=accept_receipt, checkpoint_verifier=accept_receipt,
        )
        return package, record

    def test_primary_replica_and_checkpoint_verified(self):
        package, record = self.run_operation()
        valid, reason = RetentionAdapterConformance.verify_record(
            record=record, package=package,
            storage_receipt_verifiers={"test-object-store": accept_receipt},
            replica_receipt_verifiers={"test-object-store": accept_receipt},
            checkpoint_verifiers={"test-transparency": accept_receipt},
            minimum_replicas=1,
        )
        self.assertTrue(valid, reason)

    def test_primary_readback_mismatch_fails(self):
        with self.assertRaisesRegex(RetentionAdapterError, "primary read-back"):
            self.run_operation(FakeStorage(corrupt_primary=True))

    def test_replica_mismatch_fails(self):
        with self.assertRaisesRegex(RetentionAdapterError, "replica 0"):
            self.run_operation(FakeStorage(corrupt_replica=True))

    def test_checkpoint_for_different_package_fails(self):
        package = make_package()
        with self.assertRaisesRegex(RetentionAdapterError, "latest independent checkpoint"):
            RetentionAdapterConformance.execute(
                storage=FakeStorage(), checkpoint_provider=FakeCheckpoint("zt-sha256:" + "0" * 64),
                package=package, object_key="evidence.json",
                retention_until="2030-01-01T00:00:00Z", checkpoint_scope="deployment/demo",
                minimum_replicas=0, storage_receipt_verifier=accept_receipt,
                replica_receipt_verifier=accept_receipt, checkpoint_verifier=accept_receipt,
            )

    def test_invalid_provider_receipt_fails(self):
        package = make_package()
        with self.assertRaisesRegex(RetentionAdapterError, "receipt verification failed"):
            RetentionAdapterConformance.execute(
                storage=FakeStorage(), checkpoint_provider=FakeCheckpoint(package["package_hash"]),
                package=package, object_key="evidence.json",
                retention_until="2030-01-01T00:00:00Z", checkpoint_scope="deployment/demo",
                minimum_replicas=1, storage_receipt_verifier=lambda evidence: (False, "bad signature"),
                replica_receipt_verifier=accept_receipt, checkpoint_verifier=accept_receipt,
            )

    def test_independent_record_tampering_fails(self):
        package, record = self.run_operation()
        record["retention_until"] = "2031-01-01T00:00:00Z"
        valid, reason = RetentionAdapterConformance.verify_record(
            record=record, package=package,
            storage_receipt_verifiers={"test-object-store": accept_receipt},
            replica_receipt_verifiers={"test-object-store": accept_receipt},
            checkpoint_verifiers={"test-transparency": accept_receipt},
        )
        self.assertFalse(valid)
        self.assertIn("record hash mismatch", reason)


if __name__ == "__main__":
    unittest.main()
