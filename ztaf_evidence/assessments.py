"""Append-only reference registry for Agentic Vulnerability Assessments.

The normative AVA field contract lives in ztaf-spec. This module provides
in-memory content-integrity and lifecycle-reference semantics only; it is not
a production intake security boundary or an AIVSS/CVSS scoring implementation.
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, Optional

HASH_PREFIX = "zt-sha256:"
LIFECYCLE = {"active", "superseded", "withdrawn"}
ASSESSMENT_STATES = {"complete", "provisional", "incomplete"}
CURRENCY = {"current", "review_due", "reassessment_required", "stale", "not_determined"}
CLAIM_STATUS = {"claimed", "implemented", "rejected", "withdrawn"}
VERIFICATION_STATUS = {"not_verified", "verified", "failed", "not_applicable"}


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def ava_content_hash(ava: dict) -> str:
    content = {key: value for key, value in ava.items() if key != "artifact_hash"}
    return HASH_PREFIX + hashlib.sha256(canonical_bytes(content)).hexdigest()


class AssessmentError(Exception):
    """Raised when an AVA cannot be accepted by the reference registry."""


def validate_ava(ava: dict) -> None:
    if not isinstance(ava, dict):
        raise AssessmentError("AVA must be a JSON object")

    required = {
        "zt_ava_version", "ava_id", "lifecycle_status", "assessment_state",
        "vulnerability", "affected_components", "method_assessments",
        "evidence", "assessor", "assessed_at", "currency", "mitigations",
        "residual_exposure", "reassessment_triggers",
    }
    missing = sorted(required - set(ava))
    if missing:
        raise AssessmentError(f"AVA missing required fields: {missing}")
    if ava["zt_ava_version"] != "0.1.0":
        raise AssessmentError("unsupported AVA schema version")
    if not isinstance(ava["ava_id"], str) or not ava["ava_id"].strip():
        raise AssessmentError("ava_id must be a non-empty string")
    if ava["lifecycle_status"] not in LIFECYCLE:
        raise AssessmentError("invalid lifecycle_status")
    if ava["assessment_state"] not in ASSESSMENT_STATES:
        raise AssessmentError("invalid assessment_state")

    vulnerability = ava["vulnerability"]
    if not isinstance(vulnerability, dict) or not all(
        isinstance(vulnerability.get(key), str) and vulnerability[key].strip()
        for key in ("vulnerability_id", "description")
    ):
        raise AssessmentError("vulnerability_id and description are required")
    if not isinstance(vulnerability.get("exploit_path"), dict) or not isinstance(
        vulnerability["exploit_path"].get("description"), str
    ) or not vulnerability["exploit_path"]["description"].strip():
        raise AssessmentError("exploit_path.description is required")

    components = ava["affected_components"]
    if not isinstance(components, list) or not components:
        raise AssessmentError("at least one affected component is required")
    for component in components:
        if not isinstance(component, dict) or not all(
            isinstance(component.get(key), str) and component[key].strip()
            for key in ("component_ref", "component_type", "version")
        ):
            raise AssessmentError("each affected component needs ref, type and version")

    methods = ava["method_assessments"]
    if not isinstance(methods, list) or not methods:
        raise AssessmentError("at least one method assessment is required")
    for method in methods:
        if not isinstance(method, dict) or not all(
            isinstance(method.get(key), str) and method[key].strip()
            for key in ("method_id", "method_version", "source_reference")
        ) or not isinstance(method.get("source_result"), dict):
            raise AssessmentError("method assessment needs identity, version, source and result")

    assessor = ava["assessor"]
    if not isinstance(assessor, dict) or not all(
        isinstance(assessor.get(key), str) and assessor[key].strip()
        for key in ("assessor_id", "organisation")
    ):
        raise AssessmentError("assessor identity and organisation are required")

    currency = ava["currency"]
    if not isinstance(currency, dict) or currency.get("status") not in CURRENCY or not (
        isinstance(currency.get("basis"), str) and currency["basis"].strip()
    ):
        raise AssessmentError("currency status and basis are required")

    if not isinstance(ava["evidence"], list):
        raise AssessmentError("evidence must be an array")
    if not isinstance(ava["mitigations"], list):
        raise AssessmentError("mitigations must be an array")
    for mitigation in ava["mitigations"]:
        if not isinstance(mitigation, dict) or mitigation.get("claim_status") not in CLAIM_STATUS:
            raise AssessmentError("mitigation has invalid claim_status")
        if mitigation.get("verification_status", "not_verified") not in VERIFICATION_STATUS:
            raise AssessmentError("mitigation has invalid verification_status")
    residual = ava["residual_exposure"]
    if not isinstance(residual, dict) or not all(
        isinstance(residual.get(key), str) and residual[key].strip()
        for key in ("statement", "basis")
    ):
        raise AssessmentError("residual exposure statement and basis are required")
    if not isinstance(ava["reassessment_triggers"], list) or not ava["reassessment_triggers"]:
        raise AssessmentError("at least one reassessment trigger is required")


class AssessmentRegistry:
    """In-memory append-only registry of immutable AVA snapshots."""

    def __init__(self):
        self._artifacts: list[dict] = []

    def submit(self, ava: dict) -> dict:
        candidate = copy.deepcopy(ava)
        validate_ava(candidate)
        if any(item["ava_id"] == candidate["ava_id"] for item in self._artifacts):
            raise AssessmentError(f"duplicate ava_id: {candidate['ava_id']}")

        supersedes = candidate.get("supersedes", [])
        if not isinstance(supersedes, list):
            raise AssessmentError("supersedes must be an array")
        known_ids = {item["ava_id"] for item in self._artifacts}
        unknown = sorted(set(supersedes) - known_ids)
        if unknown:
            raise AssessmentError(f"supersession target not found: {unknown}")

        computed = ava_content_hash(candidate)
        supplied = candidate.get("artifact_hash")
        if supplied is not None and supplied != computed:
            raise AssessmentError("artifact_hash does not match canonical AVA content")
        candidate["artifact_hash"] = computed
        self._artifacts.append(candidate)
        return copy.deepcopy(candidate)

    def get(self, ava_id: str) -> Optional[dict]:
        for item in self._artifacts:
            if item["ava_id"] == ava_id:
                return copy.deepcopy(item)
        return None

    def export(self) -> dict:
        artifacts = [copy.deepcopy(item) for item in self._artifacts]
        hashes = [bytes.fromhex(item["artifact_hash"][len(HASH_PREFIX):])
                  for item in artifacts]
        return {
            "zt_assessment_registry_version": "0.1.0",
            "assessments": artifacts,
            "head": {
                "assessment_count": len(artifacts),
                "last_artifact_hash": artifacts[-1]["artifact_hash"] if artifacts else None,
                "merkle_root": HASH_PREFIX + merkle_root(hashes).hex(),
            },
        }

    def verify(self) -> tuple[bool, Optional[str]]:
        seen = set()
        for index, item in enumerate(self._artifacts):
            if item["ava_id"] in seen:
                return False, f"duplicate AVA identifier at index {index}"
            if item.get("artifact_hash") != ava_content_hash(item):
                return False, f"artifact hash mismatch at index {index}"
            seen.add(item["ava_id"])
        return True, None

    @staticmethod
    def verify_export(exported: dict) -> tuple[bool, Optional[str]]:
        registry = AssessmentRegistry()
        registry._artifacts = copy.deepcopy(exported.get("assessments", []))
        ok, reason = registry.verify()
        if not ok:
            return False, reason
        head = exported.get("head", {})
        artifacts = registry._artifacts
        if head.get("assessment_count") != len(artifacts):
            return False, "head assessment_count mismatch"
        expected_last = artifacts[-1]["artifact_hash"] if artifacts else None
        if head.get("last_artifact_hash") != expected_last:
            return False, "head last_artifact_hash mismatch"
        expected_root = HASH_PREFIX + merkle_root([
            bytes.fromhex(item["artifact_hash"][len(HASH_PREFIX):])
            for item in artifacts
        ]).hex()
        if head.get("merkle_root") != expected_root:
            return False, "head merkle_root mismatch"
        return True, None


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962-style Merkle tree head over 32-byte AVA artifact digests."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    left = merkle_root(leaves[:split])
    right = merkle_root(leaves[split:])
    return hashlib.sha256(b"\x01" + left + right).digest()
