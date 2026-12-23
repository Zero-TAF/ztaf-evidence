"""Deterministic evidence-retention packages and recovery verification.

This module defines a storage-neutral package format. It does not itself
provide durable storage, immutability, replication, trusted time, or an
external checkpoint service. Deployments must supply those controls.
"""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime
from typing import Any

HASH_PREFIX = "zt-sha256:"
RETENTION_VERSION = "0.1.0"
REQUIRED_ARTIFACTS = {
    "evidence_store",
    "assessment_registry",
    "attestation_registry",
    "trust_configuration_ledger",
    "anchor_receipt_ledger",
}


class RetentionError(ValueError):
    """Invalid retention package or failed recovery verification."""


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def content_hash(value: Any) -> str:
    return HASH_PREFIX + hashlib.sha256(canonical_bytes(value)).hexdigest()


def _verify_artifact(name: str, artifact: Any) -> tuple[bool, str | None]:
    try:
        if name == "evidence_store":
            from .store import EvidenceStore
            return EvidenceStore.verify_export(artifact)
        if name == "assessment_registry":
            from .assessments import AssessmentRegistry
            return AssessmentRegistry.verify_export(artifact)
        if name == "attestation_registry":
            from .attestations import AttestationRegistry
            return AttestationRegistry.verify_export(artifact)
        if name == "trust_configuration_ledger":
            from .provenance import TrustConfigurationLedger
            return TrustConfigurationLedger.verify_export(artifact)
        if name == "anchor_receipt_ledger":
            from .anchoring import AnchorReceiptLedger
            return AnchorReceiptLedger.verify_export(artifact)
        if name == "reassessment_signal_ledger":
            from .reassessment import ReassessmentSignalLedger
            return ReassessmentSignalLedger.verify_export(artifact)
    except Exception as exc:
        return False, f"verification raised: {exc}"
    return False, f"unsupported retention artifact: {name}"


class EvidenceRetentionPackage:
    """Canonical package for retention, transfer, and independent recovery."""

    @staticmethod
    def build(artifacts: dict, *, created_at: str) -> dict:
        if not isinstance(artifacts, dict):
            raise RetentionError("artifacts must be an object keyed by supported artifact name")
        if not REQUIRED_ARTIFACTS.issubset(artifacts):
            missing = sorted(REQUIRED_ARTIFACTS - set(artifacts))
            raise RetentionError(f"missing required evidence artifacts: {missing}")
        if set(artifacts) - (REQUIRED_ARTIFACTS | {"reassessment_signal_ledger"}):
            raise RetentionError("unsupported artifact names in retention package")
        if not isinstance(created_at, str) or not created_at.strip():
            raise RetentionError("created_at must be a non-empty caller assertion")
        try:
            parsed_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            if parsed_time.tzinfo is None:
                raise ValueError("timezone required")
        except ValueError:
            raise RetentionError("created_at must be an ISO-8601 timestamp with an explicit timezone") from None
        copied = copy.deepcopy(artifacts)
        for name, artifact in copied.items():
            valid, reason = _verify_artifact(name, artifact)
            if not valid:
                raise RetentionError(f"{name} export is not integrity-verifiable: {reason}")
        package = {
            "retention_version": RETENTION_VERSION,
            "created_at": created_at,
            "artifacts": copied,
            "artifact_hashes": {name: content_hash(value)
                                for name, value in sorted(copied.items())},
        }
        package["package_hash"] = content_hash(package)
        return copy.deepcopy(package)

    @staticmethod
    def verify(package: dict, *, expected_package_hash: str | None = None) -> tuple[bool, str | None]:
        if not isinstance(package, dict) or package.get("retention_version") != RETENTION_VERSION:
            return False, "unsupported or malformed retention package"
        if set(package) != {"retention_version", "created_at", "artifacts",
                            "artifact_hashes", "package_hash"}:
            return False, "retention package has missing or unsupported fields"
        created_at = package.get("created_at")
        try:
            parsed_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            if parsed_time.tzinfo is None:
                raise ValueError("timezone required")
        except (AttributeError, TypeError, ValueError):
            return False, "retention package created_at is not an ISO-8601 timestamp with an explicit timezone"
        artifacts = package.get("artifacts")
        if not isinstance(artifacts, dict) or not REQUIRED_ARTIFACTS.issubset(artifacts):
            return False, "retention package is missing required evidence artifacts"
        if set(artifacts) - (REQUIRED_ARTIFACTS | {"reassessment_signal_ledger"}):
            return False, "retention package contains unsupported artifact names"
        expected_hashes = {name: content_hash(value) for name, value in sorted(artifacts.items())}
        if package.get("artifact_hashes") != expected_hashes:
            return False, "retention artifact hash mismatch"
        unsigned = {key: value for key, value in package.items() if key != "package_hash"}
        if package.get("package_hash") != content_hash(unsigned):
            return False, "retention package hash mismatch"
        if expected_package_hash is not None and package["package_hash"] != expected_package_hash:
            return False, "package does not match independently supplied latest checkpoint (rollback or substitution)"
        for name, artifact in artifacts.items():
            valid, reason = _verify_artifact(name, artifact)
            if not valid:
                return False, f"{name} recovery verification failed: {reason}"
        return True, None

    @staticmethod
    def restore(package: dict, *, expected_package_hash: str | None = None) -> dict:
        valid, reason = EvidenceRetentionPackage.verify(
            package, expected_package_hash=expected_package_hash
        )
        if not valid:
            raise RetentionError(reason or "retention package verification failed")
        return copy.deepcopy(package["artifacts"])
