"""The hash-chained decision-record store.

Reference implementation of the evidence plane's core (ztaf-spec, decision
record document; ZT-NM-EVD-1..8). Pure standard library: the store's own
integrity needs only SHA-256 and canonical serialisation. Transparency
anchoring is a separate concern (docs/transparency-anchoring-profile.md).

Rules implemented here:
- record_hash = canonical hash excluding record_hash, previous_record_hash,
  and transparency (the anchor is attached after the fact);
- previous_record_hash links to the prior record; genesis is zt-genesis;
- verification recomputes every hash and link;
- batch root is the RFC 6962-style Merkle tree head over record digests;
- append is the only mutation; corrections are new records;
- AVA references, when present, bind immutable assessment snapshots by ID,
  canonical hash, affected components, assessment state and currency status;
- signed AVA provenance references, when present, bind exact AVA snapshots and
  complete historical trust references where supplied, all within record_hash.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime
from typing import Any, List, Optional

STORE_VERSION = "0.1.0"
GENESIS = "zt-genesis"
HASH_PREFIX = "zt-sha256:"
REQUIRED_FIELDS = [
    "zt_record_version", "record_id", "timestamp", "task_identity",
    "mandate_id", "mandate_hash", "decision_class", "action",
    "rule_applied", "decision", "required_grade", "evidenced_grade",
    "record_hash", "previous_record_hash",
]
DECISIONS = {"permit", "deny", "escalate", "approve"}
GRADES = ["TG-0", "TG-1", "TG-2", "TG-3", "TG-4"]
UNHASHED_FIELDS = {"record_hash", "previous_record_hash", "transparency"}
ASSESSMENT_STATES = {"complete", "provisional", "incomplete"}
CURRENCY_STATUSES = {"current", "review_due", "reassessment_required", "stale", "not_determined"}


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def record_content_hash(record: dict) -> str:
    content = {k: v for k, v in record.items() if k not in UNHASHED_FIELDS}
    return HASH_PREFIX + hashlib.sha256(canonical_bytes(content)).hexdigest()


def _digest32(hash_string: str) -> bytes:
    if not hash_string.startswith(HASH_PREFIX):
        raise ValueError(f"not a zt-sha256 hash: {hash_string!r}")
    digest = bytes.fromhex(hash_string[len(HASH_PREFIX):])
    if len(digest) != 32:
        raise ValueError("SHA-256 digest must be 32 bytes")
    return digest


def merkle_root(leaves: List[bytes]) -> bytes:
    """RFC 6962-style Merkle tree head over 32-byte leaf digests."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    left = merkle_root(leaves[:k])
    right = merkle_root(leaves[k:])
    return hashlib.sha256(b"\x01" + left + right).digest()


class StoreError(Exception):
    pass


def _validate_assessment_references(references: Any) -> None:
    if not isinstance(references, list):
        raise StoreError("vulnerability_assessments MUST be an array")
    required = {"ava_id", "ava_hash", "component_refs", "assessment_state", "currency_status"}
    for index, reference in enumerate(references):
        if not isinstance(reference, dict) or not required.issubset(reference):
            raise StoreError(f"AVA reference {index} is missing required fields")
        if not isinstance(reference["ava_id"], str) or not reference["ava_id"].strip():
            raise StoreError(f"AVA reference {index} has an invalid ava_id")
        if not isinstance(reference["ava_hash"], str) or not reference["ava_hash"].startswith(HASH_PREFIX):
            raise StoreError(f"AVA reference {index} has an invalid ava_hash")
        try:
            _digest32(reference["ava_hash"])
        except (ValueError, TypeError):
            raise StoreError(f"AVA reference {index} has an invalid ava_hash") from None
        if not isinstance(reference["component_refs"], list) or not reference["component_refs"] or not all(
            isinstance(item, str) and item.strip() for item in reference["component_refs"]
        ):
            raise StoreError(f"AVA reference {index} requires component_refs")
        if reference["assessment_state"] not in ASSESSMENT_STATES:
            raise StoreError(f"AVA reference {index} has invalid assessment_state")
        if reference["currency_status"] not in CURRENCY_STATUSES:
            raise StoreError(f"AVA reference {index} has invalid currency_status")


def _validate_provenance_references(references: Any, assessment_references: Any) -> None:
    """Validate signed AVA provenance shape and exact AVA snapshot linkage."""
    if not isinstance(references, list) or not references:
        raise StoreError("ava_provenance MUST be a non-empty array")
    if not isinstance(assessment_references, list) or not assessment_references:
        raise StoreError("ava_provenance requires matching vulnerability_assessments")

    assessment_by_id = {}
    for item in assessment_references:
        if isinstance(item, dict) and isinstance(item.get("ava_id"), str):
            assessment_by_id[item["ava_id"]] = item

    required = {
        "ava_id", "ava_hash", "attestation_hash", "provenance_status",
        "snapshot_binding", "signature_verification", "issuer_trust",
        "scope_authorisation", "issuer_id", "key_id", "assessment_scope",
        "trust_basis",
    }
    hash_fields = {"ava_hash", "attestation_hash", "trust_configuration_hash",
                   "trust_ledger_entry_hash"}
    historical_fields = {
        "historical_verification_status", "trust_configuration_hash",
        "trust_snapshot_id", "trust_ledger_entry_hash",
        "trust_snapshot_observed_at",
    }
    expected_statuses = {
        "provenance_status": "verified",
        "snapshot_binding": "verified",
        "signature_verification": "verified",
        "issuer_trust": "trusted",
        "scope_authorisation": "authorised",
    }
    seen = set()
    for index, reference in enumerate(references):
        if not isinstance(reference, dict) or not required.issubset(reference):
            raise StoreError(f"AVA provenance reference {index} is incomplete")
        allowed = required | historical_fields
        if set(reference) - allowed:
            raise StoreError(f"AVA provenance reference {index} contains unsupported fields")
        ava_id = reference.get("ava_id")
        if not isinstance(ava_id, str) or not ava_id.strip() or ava_id in seen:
            raise StoreError(f"AVA provenance reference {index} has a duplicate or invalid ava_id")
        seen.add(ava_id)
        assessment = assessment_by_id.get(ava_id)
        if assessment is None or reference.get("ava_hash") != assessment.get("ava_hash"):
            raise StoreError(f"AVA provenance reference {index} does not bind an exact recorded AVA snapshot")
        for field in hash_fields.intersection(reference):
            value = reference[field]
            if not isinstance(value, str) or not value.startswith(HASH_PREFIX):
                raise StoreError(f"AVA provenance reference {index} has an invalid {field}")
            try:
                _digest32(value)
            except (ValueError, TypeError):
                raise StoreError(f"AVA provenance reference {index} has an invalid {field}") from None
        for field, expected in expected_statuses.items():
            if reference.get(field) != expected:
                raise StoreError(f"AVA provenance reference {index} has an invalid {field}")
        for field in ("issuer_id", "key_id", "assessment_scope", "trust_basis"):
            if not isinstance(reference.get(field), str) or not reference[field].strip():
                raise StoreError(f"AVA provenance reference {index} requires {field}")
        present_historical = historical_fields.intersection(reference)
        if present_historical and present_historical != historical_fields:
            raise StoreError(f"AVA provenance reference {index} has incomplete historical trust binding")
        if present_historical:
            if reference.get("historical_verification_status") != "verified_under_recorded_trust":
                raise StoreError(f"AVA provenance reference {index} has invalid historical verification status")
            if not isinstance(reference.get("trust_snapshot_id"), str) or not reference["trust_snapshot_id"].strip():
                raise StoreError(f"AVA provenance reference {index} requires trust_snapshot_id")
            observed_at = reference.get("trust_snapshot_observed_at")
            if not isinstance(observed_at, str) or not observed_at.strip():
                raise StoreError(f"AVA provenance reference {index} requires trust_snapshot_observed_at")
            try:
                parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError("timezone required")
            except ValueError:
                raise StoreError(f"AVA provenance reference {index} has invalid trust_snapshot_observed_at") from None


class EvidenceStore:
    """An in-memory append-only decision-record store."""

    def __init__(self):
        self._records: List[dict] = []

    def append(self, record: dict) -> dict:
        intake_required = [f for f in REQUIRED_FIELDS
                           if f not in ("record_hash", "previous_record_hash")]
        missing = [f for f in intake_required if f not in record]
        if missing:
            raise StoreError(f"record missing required fields: {missing}")
        if record["decision"] not in DECISIONS:
            raise StoreError(f"unknown decision: {record['decision']}")
        for grade_field in ("required_grade", "evidenced_grade"):
            if record[grade_field] not in GRADES:
                raise StoreError(f"unknown grade: {record[grade_field]}")
        if record["decision"] == "approve" and not record.get("approver"):
            raise StoreError("an approval record MUST carry the approver (OVR-4)")
        if record["decision"] == "escalate" and not record.get("evidence_bundle_hash"):
            raise StoreError("an escalation record MUST reference its evidence bundle (OVR-1)")
        if "vulnerability_assessments" in record:
            _validate_assessment_references(record["vulnerability_assessments"])
        if "ava_provenance" in record:
            _validate_provenance_references(
                record["ava_provenance"], record.get("vulnerability_assessments")
            )

        stored = copy.deepcopy(record)
        stored["previous_record_hash"] = (
            self._records[-1]["record_hash"] if self._records else GENESIS
        )
        stored["record_hash"] = record_content_hash(stored)
        self._records.append(stored)
        return copy.deepcopy(stored)

    def verify(self) -> tuple[bool, Optional[str]]:
        previous = GENESIS
        for index, record in enumerate(self._records):
            if not isinstance(record, dict):
                return False, f"record {index} is not an object"
            try:
                if "vulnerability_assessments" in record:
                    _validate_assessment_references(record["vulnerability_assessments"])
                if "ava_provenance" in record:
                    _validate_provenance_references(
                        record["ava_provenance"], record.get("vulnerability_assessments")
                    )
            except (StoreError, TypeError, KeyError) as exc:
                return False, f"record {index} has invalid evidence references: {exc}"
            if record.get("previous_record_hash") != previous:
                return False, f"chain link broken at record {index}"
            if record.get("record_hash") != record_content_hash(record):
                return False, f"record hash mismatch at record {index}"
            previous = record["record_hash"]
        return True, None

    def batch_root(self) -> str:
        """The Merkle tree head over all record digests (RFC 6962-style)."""
        leaves = [_digest32(record["record_hash"]) for record in self._records]
        return HASH_PREFIX + merkle_root(leaves).hex()

    def export(self) -> dict:
        return {
            "zt_store_version": STORE_VERSION,
            "records": copy.deepcopy(self._records),
            "head": {
                "record_count": len(self._records),
                "last_record_hash": self._records[-1]["record_hash"] if self._records else GENESIS,
                "batch_root": self.batch_root(),
            },
        }

    @staticmethod
    def verify_export(exported: dict) -> tuple[bool, Optional[str]]:
        if not isinstance(exported, dict) or exported.get("zt_store_version") != STORE_VERSION:
            return False, "unsupported or malformed evidence-store export"
        records = exported.get("records")
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            return False, "evidence-store records must be an array of objects"
        store = EvidenceStore()
        store._records = copy.deepcopy(records)
        ok, reason = store.verify()
        if not ok:
            return False, reason
        head = exported.get("head")
        if not isinstance(head, dict):
            return False, "evidence-store head must be an object"
        if head.get("record_count") != len(store._records):
            return False, "head record_count mismatch"
        expected_last = store._records[-1]["record_hash"] if store._records else GENESIS
        if head.get("last_record_hash") != expected_last:
            return False, "head last_record_hash mismatch"
        if head.get("batch_root") != store.batch_root():
            return False, "head batch_root mismatch"
        return True, None
