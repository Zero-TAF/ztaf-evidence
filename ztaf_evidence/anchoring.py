"""Content-addressed manifests and receipts for independent evidence anchoring."""
from __future__ import annotations
import copy, hashlib, json
from datetime import datetime
from typing import Any, Callable
from .assessments import AssessmentRegistry
from .attestations import AttestationRegistry
from .provenance import TrustConfigurationLedger
PREFIX = "zt-sha256:"
MANIFEST_VERSION = "0.1.0"
RECEIPT_LEDGER_VERSION = "0.1.0"

class AnchoringError(Exception):
    """Raised when evidence cannot be manifested or anchored safely."""

def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def content_hash(value: Any) -> str:
    return PREFIX + hashlib.sha256(canonical_bytes(value)).hexdigest()

def _timestamp(value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise AnchoringError("timestamp must be a non-empty ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise AnchoringError("timestamp must be valid ISO-8601") from None
    if parsed.tzinfo is None:
        raise AnchoringError("timestamp must include a timezone")

class EvidenceAnchorManifest:
    """Build a canonical digest over independently verifiable evidence exports."""
    @staticmethod
    def build(*, assessment_registry_export: dict, attestation_registry_export: dict,
              trust_configuration_ledger_export: dict, created_at: str) -> dict:
        _timestamp(created_at)
        checks = (
            ("assessment", AssessmentRegistry.verify_export(assessment_registry_export)),
            ("attestation", AttestationRegistry.verify_export(attestation_registry_export)),
            ("trust", TrustConfigurationLedger.verify_export(trust_configuration_ledger_export)),
        )
        for name, (valid, reason) in checks:
            if not valid:
                raise AnchoringError(f"{name} export failed integrity verification: {reason}")
        payload = {
            "manifest_version": MANIFEST_VERSION,
            "created_at": created_at,
            "artifacts": {
                "assessment_registry": {"content_hash": content_hash(assessment_registry_export),
                                         "artifact_count": len(assessment_registry_export.get("assessments", []))},
                "attestation_registry": {"content_hash": content_hash(attestation_registry_export),
                                         "artifact_count": len(attestation_registry_export.get("artifacts", []))},
                "trust_configuration_ledger": {"content_hash": content_hash(trust_configuration_ledger_export),
                                               "artifact_count": len(trust_configuration_ledger_export.get("entries", []))},
            },
        }
        return {**payload, "manifest_hash": content_hash(payload)}

    @staticmethod
    def verify(manifest: dict, *, assessment_registry_export: dict,
               attestation_registry_export: dict, trust_configuration_ledger_export: dict) -> tuple[bool, str | None]:
        if not isinstance(manifest, dict):
            return False, "manifest must be an object"
        try:
            expected = EvidenceAnchorManifest.build(
                assessment_registry_export=assessment_registry_export,
                attestation_registry_export=attestation_registry_export,
                trust_configuration_ledger_export=trust_configuration_ledger_export,
                created_at=manifest.get("created_at"))
        except Exception as exc:
            return False, f"manifest inputs failed verification: {exc}"
        if manifest != expected:
            return False, "manifest does not match supplied evidence exports"
        return True, None

class AnchorReceiptLedger:
    """Append-only record of receipts returned by external anchor services.

    The supplied provider verifier must validate the provider's cryptographic
    receipt and timestamp semantics. Local hash chaining alone is not proof
    of external inclusion or trusted time.
    """
    def __init__(self):
        self._entries: list[dict] = []

    def append(self, *, manifest_hash: str, provider_id: str, statement_ref: str,
               receipt: Any, verifier: Callable[[dict], tuple[bool, str | None]]) -> dict:
        if not isinstance(manifest_hash, str) or len(manifest_hash) != 74 or not manifest_hash.startswith(PREFIX):
            raise AnchoringError("manifest_hash must be a zt-sha256 digest")
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise AnchoringError("provider_id is required")
        if not isinstance(statement_ref, str) or not statement_ref.strip():
            raise AnchoringError("statement_ref is required")
        candidate = copy.deepcopy(receipt)
        if not isinstance(candidate, (dict, str)) or not candidate:
            raise AnchoringError("receipt must be a non-empty object or string")
        evidence = {"manifest_hash": manifest_hash, "provider_id": provider_id,
                    "statement_ref": statement_ref, "receipt": candidate,
                    "receipt_hash": content_hash(candidate)}
        try:
            verified, reason = verifier(copy.deepcopy(evidence))
        except Exception as exc:
            raise AnchoringError(f"provider receipt verifier failed: {exc}") from exc
        if verified is not True:
            raise AnchoringError(f"provider receipt verification failed: {reason or 'unspecified failure'}")
        previous = self._entries[-1]["entry_hash"] if self._entries else "zt-genesis"
        entry = {"sequence": len(self._entries) + 1, **evidence,
                 "verification_status": "verified", "previous_entry_hash": previous}
        entry["entry_hash"] = content_hash(entry)
        self._entries.append(copy.deepcopy(entry))
        return copy.deepcopy(entry)

    def export(self) -> dict:
        entries = copy.deepcopy(self._entries)
        return {"receipt_ledger_version": RECEIPT_LEDGER_VERSION, "entries": entries,
                "head": {"entry_count": len(entries),
                         "last_entry_hash": entries[-1]["entry_hash"] if entries else "zt-genesis"}}

    @staticmethod
    def verify_export(exported: dict) -> tuple[bool, str | None]:
        if (not isinstance(exported, dict)
                or set(exported) != {"receipt_ledger_version", "entries", "head"}
                or exported.get("receipt_ledger_version") != RECEIPT_LEDGER_VERSION):
            return False, "unsupported or malformed anchor receipt ledger export"
        entries = exported.get("entries")
        if not isinstance(entries, list):
            return False, "anchor receipt ledger entries must be an array"
        previous = "zt-genesis"
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                return False, f"anchor receipt entry {index} is not an object"
            required = {"sequence", "manifest_hash", "provider_id", "statement_ref", "receipt",
                        "receipt_hash", "verification_status", "previous_entry_hash", "entry_hash"}
            if set(entry) != required:
                return False, f"anchor receipt entry {index} has missing or unsupported fields"
            if entry.get("sequence") != index + 1 or entry.get("previous_entry_hash") != previous:
                return False, f"anchor receipt entry {index} sequence or chain link is invalid"
            if entry.get("verification_status") != "verified":
                return False, f"anchor receipt entry {index} is not marked verified"
            if entry.get("receipt_hash") != content_hash(entry.get("receipt")):
                return False, f"anchor receipt entry {index} receipt hash is invalid"
            content = {key: value for key, value in entry.items() if key != "entry_hash"}
            if entry.get("entry_hash") != content_hash(content):
                return False, f"anchor receipt entry {index} hash is invalid"
            previous = entry["entry_hash"]
        head = exported.get("head")
        if (not isinstance(head, dict) or set(head) != {"entry_count", "last_entry_hash"}
                or head.get("entry_count") != len(entries) or head.get("last_entry_hash") != previous):
            return False, "anchor receipt ledger head is invalid"
        return True, None
