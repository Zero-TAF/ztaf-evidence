"""Operational evidence-retention adapter contract and conformance runner.

Provider integrations implement the small adapter protocols below. This module
orchestrates write/read-back/replica/checkpoint checks; it does not claim that
a provider is trustworthy without its independently configured receipt
verifiers.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime
from typing import Any, Callable, Protocol, runtime_checkable

from .retention import EvidenceRetentionPackage, RetentionError, canonical_bytes, content_hash

OPERATION_VERSION = "0.1.0"


class RetentionAdapterError(RuntimeError):
    """Operational storage or checkpoint conformance failed."""


@runtime_checkable
class ImmutableStorageAdapter(Protocol):
    """Provider adapter contract; returned receipts are provider-native."""

    provider_id: str

    def put_immutable(self, *, object_key: str, payload: bytes,
                      retention_until: str) -> str:
        """Write bytes under immutable retention and return a stable object ref."""

    def read_object(self, *, object_ref: str) -> bytes:
        """Read the exact retained object version."""

    def retention_evidence(self, *, object_ref: str) -> dict:
        """Return provider evidence binding immutability, hash and retention."""

    def list_replicas(self, *, object_ref: str) -> list[dict]:
        """Return replica refs and provider receipts for the retained object."""

    def read_replica(self, *, replica_ref: str) -> bytes:
        """Read a specific replica, not an automatically routed primary."""


@runtime_checkable
class LatestCheckpointProvider(Protocol):
    """Independent source for the latest package checkpoint."""

    provider_id: str

    def get_latest_checkpoint(self, *, scope: str) -> dict:
        """Return scope, package hash, sequence and provider-native receipt."""


def _timestamp(value: str, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RetentionAdapterError(f"{field} must be a non-empty ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timezone required")
    except ValueError:
        raise RetentionAdapterError(f"{field} must include a valid timezone") from None


def _verified(verifier: Callable[[dict], tuple[bool, str | None]],
              evidence: dict, label: str) -> None:
    if not callable(verifier):
        raise RetentionAdapterError(f"{label} verifier is not configured")
    try:
        valid, reason = verifier(copy.deepcopy(evidence))
    except Exception as exc:
        raise RetentionAdapterError(f"{label} verifier raised: {exc}") from exc
    if valid is not True:
        raise RetentionAdapterError(f"{label} verification failed: {reason or 'unspecified failure'}")


class RetentionAdapterConformance:
    """Execute and independently re-verify operational retention evidence."""

    @staticmethod
    def execute(*, storage: ImmutableStorageAdapter,
                checkpoint_provider: LatestCheckpointProvider,
                package: dict, object_key: str, retention_until: str,
                checkpoint_scope: str, minimum_replicas: int,
                storage_receipt_verifier: Callable[[dict], tuple[bool, str | None]],
                replica_receipt_verifier: Callable[[dict], tuple[bool, str | None]],
                checkpoint_verifier: Callable[[dict], tuple[bool, str | None]]) -> dict:
        valid, reason = EvidenceRetentionPackage.verify(package)
        if not valid:
            raise RetentionAdapterError(f"retention package failed pre-write verification: {reason}")
        _timestamp(retention_until, "retention_until")
        if not isinstance(object_key, str) or not object_key.strip():
            raise RetentionAdapterError("object_key is required")
        if not isinstance(checkpoint_scope, str) or not checkpoint_scope.strip():
            raise RetentionAdapterError("checkpoint_scope is required")
        if not isinstance(minimum_replicas, int) or isinstance(minimum_replicas, bool) or minimum_replicas < 0:
            raise RetentionAdapterError("minimum_replicas must be a non-negative integer")
        storage_id = getattr(storage, "provider_id", None)
        checkpoint_id = getattr(checkpoint_provider, "provider_id", None)
        if not isinstance(storage_id, str) or not storage_id.strip():
            raise RetentionAdapterError("storage adapter provider_id is required")
        if not isinstance(checkpoint_id, str) or not checkpoint_id.strip():
            raise RetentionAdapterError("checkpoint provider_id is required")

        payload = canonical_bytes(package)
        package_hash = package["package_hash"]
        try:
            object_ref = storage.put_immutable(
                object_key=object_key, payload=payload, retention_until=retention_until
            )
            if not isinstance(object_ref, str) or not object_ref.strip():
                raise RetentionAdapterError("storage adapter returned no stable object reference")
            readback = storage.read_object(object_ref=object_ref)
            if not isinstance(readback, bytes) or readback != payload:
                raise RetentionAdapterError("primary read-back does not reproduce exact canonical package bytes")
            readback_hash = content_hash(json.loads(readback.decode("utf-8")))
            if readback_hash != package_hash:
                raise RetentionAdapterError("primary read-back package hash differs from requested package")
            retention_receipt = storage.retention_evidence(object_ref=object_ref)
        except RetentionAdapterError:
            raise
        except Exception as exc:
            raise RetentionAdapterError(f"storage write/read-back failed: {exc}") from exc

        storage_evidence = {
            "provider_id": storage_id, "object_key": object_key,
            "object_ref": object_ref, "package_hash": package_hash,
            "retention_until": retention_until, "receipt": copy.deepcopy(retention_receipt),
        }
        _verified(storage_receipt_verifier, storage_evidence, "immutable-retention receipt")

        try:
            replicas = storage.list_replicas(object_ref=object_ref)
        except Exception as exc:
            raise RetentionAdapterError(f"replica enumeration failed: {exc}") from exc
        if not isinstance(replicas, list) or len(replicas) < minimum_replicas:
            raise RetentionAdapterError(
                f"adapter returned fewer replicas than required ({minimum_replicas})"
            )
        replica_evidence = []
        seen_refs = set()
        for index, replica in enumerate(replicas):
            if not isinstance(replica, dict):
                raise RetentionAdapterError(f"replica {index} is malformed")
            replica_ref = replica.get("replica_ref")
            if not isinstance(replica_ref, str) or not replica_ref.strip() or replica_ref in seen_refs:
                raise RetentionAdapterError(f"replica {index} has missing or duplicate replica_ref")
            seen_refs.add(replica_ref)
            try:
                replica_bytes = storage.read_replica(replica_ref=replica_ref)
            except Exception as exc:
                raise RetentionAdapterError(f"replica {index} read failed: {exc}") from exc
            if not isinstance(replica_bytes, bytes) or replica_bytes != payload:
                raise RetentionAdapterError(f"replica {index} does not reproduce exact package bytes")
            receipt_evidence = {
                "provider_id": storage_id, "object_ref": object_ref,
                "replica_ref": replica_ref, "package_hash": package_hash,
                "receipt": copy.deepcopy(replica.get("receipt")),
            }
            _verified(replica_receipt_verifier, receipt_evidence, f"replica {index} receipt")
            replica_evidence.append({
                "replica_ref": replica_ref,
                "package_hash": content_hash(json.loads(replica_bytes.decode("utf-8"))),
                "receipt": copy.deepcopy(replica.get("receipt")),
            })

        try:
            checkpoint = checkpoint_provider.get_latest_checkpoint(scope=checkpoint_scope)
        except Exception as exc:
            raise RetentionAdapterError(f"independent latest-checkpoint retrieval failed: {exc}") from exc
        if not isinstance(checkpoint, dict):
            raise RetentionAdapterError("checkpoint provider returned a malformed checkpoint")
        if checkpoint.get("scope") != checkpoint_scope or checkpoint.get("package_hash") != package_hash:
            raise RetentionAdapterError("latest independent checkpoint does not identify this package and scope")
        if (not isinstance(checkpoint.get("sequence"), int)
                or isinstance(checkpoint.get("sequence"), bool)
                or checkpoint["sequence"] < 1):
            raise RetentionAdapterError("checkpoint sequence must be a positive integer")
        checkpoint_evidence = {
            "provider_id": checkpoint_id, "independent_of_provider_id": storage_id,
            "scope": checkpoint_scope, "package_hash": package_hash,
            "sequence": checkpoint["sequence"],
            "receipt": copy.deepcopy(checkpoint.get("receipt")),
        }
        _verified(checkpoint_verifier, checkpoint_evidence, "latest-checkpoint receipt")

        record = {
            "operation_version": OPERATION_VERSION,
            "package_hash": package_hash,
            "object_key": object_key,
            "object_ref": object_ref,
            "retention_until": retention_until,
            "storage_provider_id": storage_id,
            "storage_receipt": copy.deepcopy(retention_receipt),
            "primary_readback_hash": readback_hash,
            "replicas": replica_evidence,
            "checkpoint_provider_id": checkpoint_id,
            "checkpoint_scope": checkpoint_scope,
            "checkpoint_sequence": checkpoint["sequence"],
            "checkpoint_receipt": copy.deepcopy(checkpoint.get("receipt")),
        }
        record["operation_hash"] = content_hash(record)
        return copy.deepcopy(record)

    @staticmethod
    def verify_record(*, record: dict, package: dict,
                      storage_receipt_verifiers: dict,
                      replica_receipt_verifiers: dict,
                      checkpoint_verifiers: dict,
                      minimum_replicas: int = 0) -> tuple[bool, str | None]:
        if not isinstance(record, dict) or record.get("operation_version") != OPERATION_VERSION:
            return False, "unsupported or malformed retention operation record"
        required = {
            "operation_version", "package_hash", "object_key", "object_ref",
            "retention_until", "storage_provider_id", "storage_receipt",
            "primary_readback_hash", "replicas", "checkpoint_provider_id",
            "checkpoint_scope", "checkpoint_sequence", "checkpoint_receipt",
            "operation_hash",
        }
        if set(record) != required:
            return False, "retention operation record has missing or unsupported fields"
        unsigned = {key: value for key, value in record.items() if key != "operation_hash"}
        if record.get("operation_hash") != content_hash(unsigned):
            return False, "retention operation record hash mismatch"
        valid, reason = EvidenceRetentionPackage.verify(package, expected_package_hash=record.get("package_hash"))
        if not valid:
            return False, f"retention package does not match operation record: {reason}"
        if record.get("primary_readback_hash") != record.get("package_hash"):
            return False, "primary read-back hash differs from package hash"
        _timestamp(record.get("retention_until"), "retention_until")
        for field in ("object_key", "object_ref", "storage_provider_id",
                      "checkpoint_provider_id", "checkpoint_scope"):
            if not isinstance(record.get(field), str) or not record[field].strip():
                return False, f"retention operation record {field} is missing"
        sequence = record.get("checkpoint_sequence")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            return False, "retention operation checkpoint_sequence must be a positive integer"
        if not isinstance(minimum_replicas, int) or isinstance(minimum_replicas, bool) or minimum_replicas < 0:
            return False, "minimum_replicas must be a non-negative integer"
        storage_id = record.get("storage_provider_id")
        storage_verifier = (storage_receipt_verifiers or {}).get(storage_id)
        storage_evidence = {
            "provider_id": storage_id, "object_key": record["object_key"],
            "object_ref": record["object_ref"], "package_hash": record["package_hash"],
            "retention_until": record["retention_until"], "receipt": record["storage_receipt"],
        }
        try:
            _verified(storage_verifier, storage_evidence, "immutable-retention receipt")
            replicas = record.get("replicas")
            if not isinstance(replicas, list) or len(replicas) < minimum_replicas:
                return False, "retention operation record has fewer replicas than required"
            replica_verifier = (replica_receipt_verifiers or {}).get(storage_id)
            refs = set()
            for index, replica in enumerate(replicas):
                if not isinstance(replica, dict) or set(replica) != {"replica_ref", "package_hash", "receipt"}:
                    return False, f"replica {index} record is malformed"
                if replica.get("package_hash") != record["package_hash"]:
                    return False, f"replica {index} hash differs from retained package"
                replica_ref = replica.get("replica_ref")
                if not isinstance(replica_ref, str) or not replica_ref.strip():
                    return False, f"replica {index} reference is missing"
                if replica_ref in refs:
                    return False, f"replica {index} reference is duplicated"
                refs.add(replica_ref)
                _verified(replica_verifier, {
                    "provider_id": storage_id, "object_ref": record["object_ref"],
                    "replica_ref": replica["replica_ref"], "package_hash": record["package_hash"],
                    "receipt": replica["receipt"],
                }, f"replica {index} receipt")
            checkpoint_id = record.get("checkpoint_provider_id")
            checkpoint_verifier = (checkpoint_verifiers or {}).get(checkpoint_id)
            _verified(checkpoint_verifier, {
                "provider_id": checkpoint_id,
                "independent_of_provider_id": storage_id,
                "scope": record["checkpoint_scope"],
                "package_hash": record["package_hash"], "sequence": record["checkpoint_sequence"],
                "receipt": record["checkpoint_receipt"],
            }, "latest-checkpoint receipt")
        except RetentionAdapterError as exc:
            return False, str(exc)
        return True, None
