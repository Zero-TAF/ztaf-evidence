"""Immutable content-addressed registry for complete signed AVA attestations."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from datetime import datetime
from typing import Any

from .provenance import ATTESTATION_VERSION, ALGORITHM

PREFIX = "zt-sha256:"
VERSION = "0.1.0"


class AttestationRegistryError(Exception):
    """Raised when a signed attestation artifact cannot be retained or resolved."""


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def attestation_content_hash(attestation: dict) -> str:
    return PREFIX + hashlib.sha256(canonical_bytes(attestation)).hexdigest()


def validate_attestation_envelope(attestation: Any) -> None:
    required = {
        "attestation_version", "ava_id", "ava_hash", "issuer_id", "key_id",
        "assessor_id", "organisation", "assessment_scope", "signed_at",
        "algorithm", "signature",
    }
    if not isinstance(attestation, dict) or not required.issubset(attestation):
        raise AttestationRegistryError("attestation envelope is incomplete")
    if set(attestation) != required:
        raise AttestationRegistryError("attestation envelope contains unsupported fields")
    if attestation["attestation_version"] != ATTESTATION_VERSION:
        raise AttestationRegistryError("unsupported attestation version")
    if attestation["algorithm"] != ALGORITHM:
        raise AttestationRegistryError("unsupported attestation algorithm")
    for field in required - {"signature", "attestation_version", "algorithm"}:
        if not isinstance(attestation[field], str) or not attestation[field].strip():
            raise AttestationRegistryError(f"{field} must be a non-empty string")
    for field in ("ava_hash",):
        value = attestation[field]
        if not isinstance(value, str) or not re.fullmatch(r"zt-sha256:[0-9a-f]{64}", value):
            raise AttestationRegistryError(f"{field} must be a canonical SHA-256 hash")
        try:
            if len(bytes.fromhex(value[len(PREFIX):])) != 32 or len(value[len(PREFIX):]) != 64:
                raise ValueError("wrong digest length")
        except ValueError:
            raise AttestationRegistryError(f"{field} must be a canonical SHA-256 hash") from None
    try:
        signed_at = datetime.fromisoformat(attestation["signed_at"].replace("Z", "+00:00"))
        if signed_at.tzinfo is None:
            raise ValueError("timezone required")
    except ValueError:
        raise AttestationRegistryError("signed_at must be a timezone-qualified ISO-8601 timestamp") from None
    if not isinstance(attestation["signature"], str) or not attestation["signature"]:
        raise AttestationRegistryError("signature must be a non-empty base64 string")
    try:
        signature = base64.b64decode(attestation["signature"], validate=True)
    except Exception:
        raise AttestationRegistryError("signature must be base64 encoded") from None
    if len(signature) != 64:
        raise AttestationRegistryError("Ed25519 signature must be 64 bytes")


class AttestationRegistry:
    """Append-only registry of complete signed attestation envelopes.

    Registry integrity proves retained content identity, not signature validity.
    Signature validity is independently established against AVA and trust evidence.
    """
    def __init__(self):
        self._artifacts: list[dict] = []

    def submit(self, attestation: dict) -> dict:
        candidate = copy.deepcopy(attestation)
        validate_attestation_envelope(candidate)
        digest = attestation_content_hash(candidate)
        if any(item["attestation_hash"] == digest for item in self._artifacts):
            raise AttestationRegistryError("attestation artifact is already recorded")
        previous = self._artifacts[-1]["entry_hash"] if self._artifacts else "zt-genesis"
        entry = {
            "sequence": len(self._artifacts) + 1,
            "attestation_hash": digest,
            "attestation": candidate,
            "previous_entry_hash": previous,
        }
        entry["entry_hash"] = PREFIX + hashlib.sha256(canonical_bytes(entry)).hexdigest()
        self._artifacts.append(copy.deepcopy(entry))
        return copy.deepcopy(entry)

    def get(self, attestation_hash: str) -> dict | None:
        matches = [item for item in self._artifacts if item["attestation_hash"] == attestation_hash]
        if len(matches) != 1:
            return None
        return copy.deepcopy(matches[0]["attestation"])

    def export(self) -> dict:
        artifacts = copy.deepcopy(self._artifacts)
        head = artifacts[-1]["entry_hash"] if artifacts else "zt-genesis"
        return {"attestation_registry_version": VERSION, "artifacts": artifacts,
                "head": {"artifact_count": len(artifacts), "last_entry_hash": head}}

    def verify(self) -> tuple[bool, str | None]:
        return self.verify_export(self.export())

    @staticmethod
    def verify_export(exported: dict) -> tuple[bool, str | None]:
        if not isinstance(exported, dict) or set(exported) != {"attestation_registry_version", "artifacts", "head"} or exported.get("attestation_registry_version") != VERSION:
            return False, "unsupported or malformed attestation registry export"
        artifacts = exported.get("artifacts")
        if not isinstance(artifacts, list):
            return False, "attestation registry artifacts must be an array"
        previous = "zt-genesis"
        seen = set()
        for index, entry in enumerate(artifacts):
            if not isinstance(entry, dict):
                return False, f"attestation artifact entry {index} is not an object"
            required = {"sequence", "attestation_hash", "attestation", "previous_entry_hash", "entry_hash"}
            if set(entry) != required:
                return False, f"attestation artifact entry {index} has missing or unsupported fields"
            try:
                validate_attestation_envelope(entry["attestation"])
            except AttestationRegistryError as exc:
                return False, f"attestation artifact {index} is invalid: {exc}"
            digest = attestation_content_hash(entry["attestation"])
            if digest != entry["attestation_hash"] or digest in seen:
                return False, f"attestation artifact hash or uniqueness invalid at entry {index}"
            if entry["sequence"] != index + 1 or entry["previous_entry_hash"] != previous:
                return False, f"attestation artifact sequence or chain link invalid at entry {index}"
            content = {key: value for key, value in entry.items() if key != "entry_hash"}
            expected = PREFIX + hashlib.sha256(canonical_bytes(content)).hexdigest()
            if entry["entry_hash"] != expected:
                return False, f"attestation artifact entry hash invalid at entry {index}"
            previous = entry["entry_hash"]
            seen.add(digest)
        head = exported.get("head")
        if (not isinstance(head, dict) or set(head) != {"artifact_count", "last_entry_hash"}
                or head.get("artifact_count") != len(artifacts) or head.get("last_entry_hash") != previous):
            return False, "attestation registry head mismatch"
        return True, None
