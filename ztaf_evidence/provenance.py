"""Ed25519 assessor attestation and issuer trust verification for AVA snapshots.

This module verifies a signed provenance envelope. It does not decide whether
an AVA is admissible for a runtime action or whether its vulnerability claims
are true.
"""
from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .assessments import AssessmentRegistry

ATTESTATION_VERSION = "0.1.0"
ALGORITHM = "Ed25519"


class ProvenanceError(Exception):
    """Raised when an AVA attestation or trust configuration is invalid."""


def canonical_bytes(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ProvenanceError("timestamp must be a non-empty ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProvenanceError("timestamp must be valid ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ProvenanceError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def attestation_payload(attestation: dict) -> dict:
    """Return the exact canonical payload that an assessor must sign."""
    return {key: copy.deepcopy(value) for key, value in attestation.items()
            if key != "signature"}


class IssuerTrustStore:
    """Explicit local trust configuration for issuer-controlled Ed25519 keys."""

    def __init__(self):
        self._keys: dict[str, dict] = {}

    def register_key(self, *, key_id: str, issuer_id: str, public_key: str,
                     valid_from: str, valid_until: str,
                     authorised_scopes: list[str], status: str = "active") -> None:
        if not all(isinstance(v, str) and v.strip()
                   for v in (key_id, issuer_id, public_key)):
            raise ProvenanceError("key_id, issuer_id and public_key are required")
        if key_id in self._keys:
            raise ProvenanceError(f"duplicate key_id: {key_id}")
        if status not in {"active", "revoked"}:
            raise ProvenanceError("key status must be active or revoked")
        start, end = _parse_time(valid_from), _parse_time(valid_until)
        if start >= end:
            raise ProvenanceError("key validity interval must be increasing")
        if not isinstance(authorised_scopes, list) or not authorised_scopes or any(
            not isinstance(scope, str) or not scope.strip()
            for scope in authorised_scopes
        ):
            raise ProvenanceError("at least one authorised scope is required")
        try:
            raw = base64.b64decode(public_key, validate=True)
            Ed25519PublicKey.from_public_bytes(raw)
        except Exception as exc:
            raise ProvenanceError("public_key must be base64-encoded raw Ed25519 key bytes") from exc
        self._keys[key_id] = {
            "key_id": key_id, "issuer_id": issuer_id, "public_key": public_key,
            "valid_from": valid_from, "valid_until": valid_until,
            "authorised_scopes": list(authorised_scopes), "status": status,
        }

    def revoke_key(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise ProvenanceError(f"unknown key_id: {key_id}")
        self._keys[key_id]["status"] = "revoked"

    def get_key(self, key_id: str) -> dict | None:
        item = self._keys.get(key_id)
        return copy.deepcopy(item) if item is not None else None


def verify_attestation(assessment_registry: AssessmentRegistry,
                       trust_store: IssuerTrustStore,
                       attestation: dict) -> dict:
    """Verify snapshot binding, Ed25519 signature, issuer trust and scope.

    Returns explicit independent check results. A successful result means
    provenance is verified under the supplied local trust configuration only.
    """
    if not isinstance(assessment_registry, AssessmentRegistry):
        raise ProvenanceError("an AssessmentRegistry is required")
    if not isinstance(trust_store, IssuerTrustStore):
        raise ProvenanceError("an IssuerTrustStore is required")
    if not isinstance(attestation, dict):
        raise ProvenanceError("attestation must be an object")

    required = {"attestation_version", "ava_id", "ava_hash", "issuer_id",
                "key_id", "assessor_id", "organisation", "assessment_scope",
                "signed_at", "algorithm", "signature"}
    missing = sorted(required - set(attestation))
    if missing:
        raise ProvenanceError(f"attestation missing required fields: {missing}")
    if attestation["attestation_version"] != ATTESTATION_VERSION:
        raise ProvenanceError("unsupported attestation version")
    if attestation["algorithm"] != ALGORITHM:
        raise ProvenanceError("unsupported signature algorithm")
    for field in required - {"signature", "attestation_version", "algorithm"}:
        if not isinstance(attestation[field], str) or not attestation[field].strip():
            raise ProvenanceError(f"{field} must be a non-empty string")

    ava = assessment_registry.get(attestation["ava_id"])
    if ava is None:
        raise ProvenanceError("referenced AVA snapshot does not exist")
    if ava.get("artifact_hash") != attestation["ava_hash"]:
        raise ProvenanceError("attestation AVA hash does not match registered snapshot")
    if ava.get("assessor", {}).get("assessor_id") != attestation["assessor_id"]:
        raise ProvenanceError("attested assessor_id does not match AVA assessor")
    if ava.get("assessor", {}).get("organisation") != attestation["organisation"]:
        raise ProvenanceError("attested organisation does not match AVA assessor")

    key = trust_store.get_key(attestation["key_id"])
    if key is None:
        raise ProvenanceError("attestation key is not in the configured trust store")
    if key["issuer_id"] != attestation["issuer_id"]:
        raise ProvenanceError("attestation issuer does not match key issuer")
    if key["status"] != "active":
        raise ProvenanceError("attestation key is not active")

    signed_at = _parse_time(attestation["signed_at"])
    if not (_parse_time(key["valid_from"]) <= signed_at <= _parse_time(key["valid_until"])):
        raise ProvenanceError("attestation signing time is outside key validity")
    if attestation["assessment_scope"] not in key["authorised_scopes"]:
        raise ProvenanceError("issuer key is not authorised for assessment scope")

    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(key["public_key"], validate=True))
        signature = base64.b64decode(attestation["signature"], validate=True)
        public_key.verify(signature, canonical_bytes(attestation_payload(attestation)))
    except InvalidSignature as exc:
        raise ProvenanceError("attestation signature verification failed") from exc
    except Exception as exc:
        if isinstance(exc, ProvenanceError):
            raise
        raise ProvenanceError("attestation signature or public key encoding is invalid") from exc

    return {
        "provenance_status": "verified",
        "snapshot_binding": "verified",
        "signature_verification": "verified",
        "issuer_trust": "trusted",
        "scope_authorisation": "authorised",
        "key_id": key["key_id"],
        "issuer_id": key["issuer_id"],
        "ava_id": ava["ava_id"],
        "ava_hash": ava["artifact_hash"],
        "assessment_scope": attestation["assessment_scope"],
        "trust_basis": "supplied IssuerTrustStore configuration",
    }
