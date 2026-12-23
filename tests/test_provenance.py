"""Tests for AVA assessor provenance attestations."""
from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.provenance import (
    ALGORITHM, ATTESTATION_VERSION, IssuerTrustStore, ProvenanceError,
    attestation_payload, canonical_bytes, verify_attestation,
)
from test_assessments import ava


class TestAVAProvenance(unittest.TestCase):
    def setUp(self):
        self.registry = AssessmentRegistry()
        self.ava = self.registry.submit(ava())
        self.private_key = Ed25519PrivateKey.generate()
        public = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.trust = IssuerTrustStore()
        self.trust.register_key(
            key_id="key-001", issuer_id="issuer.example",
            public_key=base64.b64encode(public).decode("ascii"),
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
            authorised_scopes=["agentic-vulnerability-assessment"],
        )
        self.attestation = {
            "attestation_version": ATTESTATION_VERSION,
            "ava_id": self.ava["ava_id"],
            "ava_hash": self.ava["artifact_hash"],
            "issuer_id": "issuer.example",
            "key_id": "key-001",
            "assessor_id": self.ava["assessor"]["assessor_id"],
            "organisation": self.ava["assessor"]["organisation"],
            "assessment_scope": "agentic-vulnerability-assessment",
            "signed_at": "2026-12-23T02:00:00Z",
            "algorithm": ALGORITHM,
        }
        self.attestation["signature"] = base64.b64encode(
            self.private_key.sign(canonical_bytes(attestation_payload(self.attestation)))
        ).decode("ascii")

    def test_valid_attestation_verifies_all_distinct_checks(self):
        result = verify_attestation(self.registry, self.trust, self.attestation)
        self.assertEqual(result["provenance_status"], "verified")
        self.assertEqual(result["signature_verification"], "verified")
        self.assertEqual(result["issuer_trust"], "trusted")
        self.assertEqual(result["scope_authorisation"], "authorised")

    def test_tampered_payload_fails_signature(self):
        changed = dict(self.attestation, assessment_scope="different-scope")
        with self.assertRaisesRegex(ProvenanceError, "not authorised"):
            verify_attestation(self.registry, self.trust, changed)

    def test_tampered_signed_field_fails_signature(self):
        changed = dict(self.attestation, signed_at="2026-12-24T02:00:00Z")
        with self.assertRaisesRegex(ProvenanceError, "signature verification failed"):
            verify_attestation(self.registry, self.trust, changed)

    def test_unknown_key_rejected(self):
        changed = dict(self.attestation, key_id="unknown")
        with self.assertRaisesRegex(ProvenanceError, "not in the configured trust store"):
            verify_attestation(self.registry, self.trust, changed)

    def test_issuer_substitution_rejected(self):
        changed = dict(self.attestation, issuer_id="other-issuer")
        with self.assertRaisesRegex(ProvenanceError, "issuer does not match"):
            verify_attestation(self.registry, self.trust, changed)

    def test_assessor_identity_must_match_ava(self):
        changed = dict(self.attestation, assessor_id="different-person")
        with self.assertRaisesRegex(ProvenanceError, "does not match AVA assessor"):
            verify_attestation(self.registry, self.trust, changed)

    def test_wrong_ava_hash_rejected(self):
        changed = dict(self.attestation, ava_hash="zt-sha256:" + "00" * 32)
        with self.assertRaisesRegex(ProvenanceError, "does not match registered snapshot"):
            verify_attestation(self.registry, self.trust, changed)

    def test_revoked_key_rejected(self):
        self.trust.revoke_key("key-001")
        with self.assertRaisesRegex(ProvenanceError, "not active"):
            verify_attestation(self.registry, self.trust, self.attestation)

    def test_out_of_validity_period_rejected(self):
        changed = dict(self.attestation, signed_at="2025-12-31T23:59:59Z")
        with self.assertRaisesRegex(ProvenanceError, "outside key validity"):
            verify_attestation(self.registry, self.trust, changed)


if __name__ == "__main__":
    unittest.main()
