# ztaf-evidence

The evidence-plane reference for the Zero-Trust Agent Framework: the hash-chained decision-record store, batch Merkle roots (RFC 6962-style), independent verification, escalation evidence bundles, immutable Agentic Vulnerability Assessment (AVA) snapshots, and the transparency anchoring profile (SCITT / RFC 9943).

| Field | Value |
|---|---|
| Authority | Reference implementation + profile — normative decision-record and AVA fields live in [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec) |
| Tier | T3 (substrate) |
| Wave | W3 |
| Version | 0.10.0 |
| Status | Active |
| Licence | MIT |

## What this repository owns

- `ztaf_evidence/store.py` — append-only, hash-chained decision-record store: record hashing, chain linking from `zt-genesis`, full-chain verification, RFC 6962-style batch roots, and exports with a checkable head. Decision records validate signed AVA provenance references against the exact AVA ID/hash pair, retain the references in the canonical record hash, and isolate stored nested data from caller mutation.
- `ztaf_evidence/bundle.py` — escalation evidence bundle (ZT-013): complete-context assembly, canonical hashing; the decision record carries only the bundle hash.
- `ztaf_evidence/assessments.py` — in-memory reference registry for immutable AVA snapshots: structural intake checks, canonical content hashes, duplicate and supersession-reference checks, exports, and independent verification.
- `ztaf_evidence/reassessment.py` — append-only, hash-chained reassessment signals bound to exact AVA identifiers and hashes; signals request revalidation without mutating assessment snapshots or historical decision records.
- `ztaf_evidence/provenance.py` — Ed25519 attestation verification with separate snapshot-binding, signature, issuer-trust, key-validity, and assessment-scope checks; canonical issuer trust snapshots and an append-only hash-chained trust-configuration ledger.
- `ztaf_evidence/attestations.py` — immutable, content-addressed retention of complete signed AVA attestation envelopes, with a hash-chained export and exact-hash resolution. Registry integrity is distinct from signature verification.
- `ztaf_evidence/storage.py` — provider-neutral immutable storage/checkpoint protocols, write/read-back and replica verification, and independently re-verifiable operational evidence records. Provider receipt verifiers remain deployment supplied.
- `ztaf_evidence/retention.py` — deterministic evidence-retention packages, per-artifact integrity verification and restore validation against an independently supplied latest-package checkpoint; no storage backend is implied.
- `ztaf_evidence/anchoring.py` — canonical manifests over AVA, attestation and issuer-trust registry exports; provider-verified external receipt intake and a hash-chained receipt ledger.
- `schemas/` — store-export, evidence-bundle, AVA-registry-export, reassessment-signal-ledger-export, AVA-provenance-attestation, trust-configuration-ledger-export, attestation-registry-export, and evidence-retention-package and retention-operation-record schemas (JSON Schema draft 2020-12). The AVA artifact schema itself is normative in `ztaf-spec`.
- `docs/evidence-store-specification-scope.md` — decision-record store semantics: chain, batch root, export head, independent verification, and AOP SEC-8 compatibility notes.
- `docs/ava-evidence-plane-model.md` — AVA intake, integrity, immutable snapshot, lifecycle, decision-record linkage, and operational security boundaries.
- `docs/ava-reassessment-signal-ledger.md` — reassessment signal contract, exact snapshot binding, continued-use semantics, and security limits.
- `docs/ava-assessor-provenance.md` — signed assessor provenance, issuer trust configuration, verification semantics, and operational limits.
- `docs/ava-attestation-artifact-registry.md` — separate immutable retention of signed envelopes for independent cryptographic re-verification.
- `docs/historical-trust-configuration.md` — canonical trust snapshots, append-only history, revocation/rotation evidence, and historical-versus-current trust semantics.
- `docs/operational-evidence-retention-adapter.md` — provider adapter contract, immutable-write evidence, direct replica verification and independent latest-checkpoint semantics.
- `docs/durable-evidence-retention.md` — package contents, restore verification, independent checkpoints and deployment storage-adapter obligations.
- `docs/ava-evidence-registry-anchoring.md` — registry manifest construction, provider-specific receipt verification and trusted-time boundaries.
- `docs/transparency-anchoring-profile.md` — TG-3+ anchoring profile: SCITT/RFC 9943 mapping, operational order, degradation-not-deletion, independence, and currency.
- `tests/` — decision-record chain, tamper detection, nested-record immutability, AVA provenance linkage and schema validation, bundle integrity, durable retention/recovery package verification, operational storage-adapter write/read-back and replica checks, AVA registry validation, immutable attestation-artifact registry, reassessment-signal integrity, and Ed25519 provenance verification tests.

## What this repository does not own

- The normative decision-record and AVA fields, lifecycle semantics, clauses, and AVA JSON Schema — [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec).
- The architecture and B6 trust boundary — [ztaf-architecture](https://github.com/Zero-TAF/ztaf-architecture).
- The transparency service itself — any SCITT-conformant service qualifies; this repo defines the mapping, not the service.
- The enforcement loop that emits decision records and consumes AVA references — `ztaf-reference-harness` (Wave 4).
- Vulnerability scanning, identity proofing, external trust-ledger anchoring, trusted timestamping, trust-store governance, private-key custody, signal-producer authentication, source truth determination, and CVSS/AIVSS scoring.

## Status and scope warning

**Reference only.** The decision-record store and AVA registry are in-memory reference implementations with no persistence layer or network intake. They demonstrate canonical integrity and append-only reference semantics, not production-grade identity verification, authorisation, signature validation, or storage isolation. Production deployments must provide those controls.

The registry does not calculate or alter CVSS/AIVSS. Generic anchoring records require a provider-specific verifier; they do not implement a transparency-service protocol or trusted timestamping mechanism. Source-native outputs, including unknown and provisional states, are preserved as evidence.

## Running

Install the package and its Ed25519 verification dependency, then run the test suite:

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

The package uses the Python standard library plus `cryptography` for Ed25519 signature verification.
