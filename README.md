# ztaf-evidence

The evidence-plane reference for the Zero-Trust Agent Framework: the hash-chained decision-record store, batch Merkle roots (RFC 6962-style), independent verification, escalation evidence bundles, immutable Agentic Vulnerability Assessment (AVA) snapshots, and the transparency anchoring profile (SCITT / RFC 9943).

| Field | Value |
|---|---|
| Authority | Reference implementation + profile — normative decision-record and AVA fields live in [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec) |
| Tier | T3 (substrate) |
| Wave | W3 |
| Version | 0.3.0 |
| Status | Active |
| Licence | MIT |

## What this repository owns

- `ztaf_evidence/store.py` — append-only, hash-chained decision-record store: record hashing, chain linking from `zt-genesis`, full-chain verification, RFC 6962-style batch roots, and exports with a checkable head.
- `ztaf_evidence/bundle.py` — escalation evidence bundle (ZT-013): complete-context assembly, canonical hashing; the decision record carries only the bundle hash.
- `ztaf_evidence/assessments.py` — in-memory reference registry for immutable AVA snapshots: structural intake checks, canonical content hashes, duplicate and supersession-reference checks, exports, and independent verification.
- `ztaf_evidence/reassessment.py` — append-only, hash-chained reassessment signals bound to exact AVA identifiers and hashes; signals request revalidation without mutating assessment snapshots or historical decision records.
- `schemas/` — store-export, evidence-bundle, AVA-registry-export, and reassessment-signal-ledger-export schemas (JSON Schema draft 2020-12). The AVA artifact schema itself is normative in `ztaf-spec`.
- `docs/evidence-store-specification-scope.md` — decision-record store semantics: chain, batch root, export head, independent verification, and AOP SEC-8 compatibility notes.
- `docs/ava-evidence-plane-model.md` — AVA intake, integrity, immutable snapshot, lifecycle, decision-record linkage, and operational security boundaries.
- `docs/ava-reassessment-signal-ledger.md` — reassessment signal contract, exact snapshot binding, continued-use semantics, and security limits.
- `docs/transparency-anchoring-profile.md` — TG-3+ anchoring profile: SCITT/RFC 9943 mapping, operational order, degradation-not-deletion, independence, and currency.
- `tests/` — decision-record chain, tamper detection, bundle integrity, AVA registry validation, and reassessment-signal binding, append-only integrity, and export verification tests.

## What this repository does not own

- The normative decision-record and AVA fields, lifecycle semantics, clauses, and AVA JSON Schema — [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec).
- The architecture and B6 trust boundary — [ztaf-architecture](https://github.com/Zero-TAF/ztaf-architecture).
- The transparency service itself — any SCITT-conformant service qualifies; this repo defines the mapping, not the service.
- The enforcement loop that emits decision records and consumes AVA references — `ztaf-reference-harness` (Wave 4).
- Vulnerability scanning, assessor authentication policy, signal-producer authentication, source truth determination, and CVSS/AIVSS scoring.

## Status and scope warning

**Reference only.** The decision-record store and AVA registry are in-memory, standard-library implementations with no persistence layer or network intake. They demonstrate canonical integrity and append-only reference semantics, not production-grade identity verification, authorisation, signature validation, or storage isolation. Production deployments must provide those controls.

The registry does not calculate or alter CVSS/AIVSS. Source-native outputs, including unknown and provisional states, are preserved as evidence.

## Running

```bash
python -m unittest discover -s tests -v
```

No runtime dependencies beyond the Python standard library.
