# Durable Evidence Retention Reference

**CR-ZTAF-025.** The `EvidenceRetentionPackage` is a deterministic, storage-neutral envelope for transferring and recovering the evidence-plane exports needed for independent audit.

## Package contents

The package requires:
- decision-record store export;
- AVA assessment registry export;
- signed-attestation registry export;
- issuer-trust configuration ledger export;
- external anchor-receipt ledger export.

The reassessment-signal ledger may also be included when the deployment uses it. Each artifact is bound by a canonical SHA-256 content hash; the package hash binds the complete envelope, including artifact hashes and the caller-asserted creation field.

## Build and restore

`EvidenceRetentionPackage.build(artifacts, created_at=...)` verifies each artifact with its owning registry verifier before creating the package. `EvidenceRetentionPackage.verify(package, expected_package_hash=...)` verifies package structure, all hashes and each internal registry export. `EvidenceRetentionPackage.restore(...)` returns defensive copies only after verification succeeds.

The optional `expected_package_hash` is not discovered from the package itself. It must come from an independently protected latest-checkpoint source. Supplying an older but internally valid package without the current checkpoint proves only that it is a valid historical snapshot; it does not prove freshness.

## Deployment adapter obligations

The reference library does not write to object storage. A deployment adapter must provide immutable retention for the declared period, stable object references, authenticated access, encryption and key recovery, read-after-write verification, replication and independent replica recovery tests, availability monitoring, retention/legal-hold governance, and a separately protected latest checkpoint.

A successful storage API response is not sufficient. The adapter must read the retained object back and verify its exact package hash and internal registry integrity before reporting success. If replicated storage is claimed, each required replica must independently return the same package hash.

The package's `created_at` is a caller assertion, not trusted time. The package does not replace external registry anchoring, and the existing registry anchor manifest does not automatically anchor a later retention package.
