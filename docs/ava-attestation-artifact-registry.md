# AVA Attestation Artifact Registry

**CR-ZTAF-023 reference implementation.** The registry retains complete signed assessor-attestation envelopes separately from decision records. Decision records continue to carry only the canonical envelope hash.

## Identity and integrity

The artifact hash is SHA-256 over the complete envelope, including the signature, using sorted keys, compact separators and UTF-8. Registry entries are append-only and hash-chained. Export verification checks envelope structure, canonical content hash, uniqueness, sequence, chain links and export head.

## API

- `AttestationRegistry.submit(envelope)` validates the envelope structure and retains a defensive copy.
- `AttestationRegistry.get(attestation_hash)` resolves exactly one retained envelope by its canonical hash.
- `AttestationRegistry.export()` returns the complete immutable artifact set and integrity head.
- `AttestationRegistry.verify_export(export)` independently checks export integrity.

Registry integrity does not verify the Ed25519 signature or establish issuer legitimacy. Those checks require the exact AVA snapshot and the applicable issuer-trust configuration. The conformance auditor performs that independent verification for historical-trust-bound decision records.

## Operational boundaries

The reference registry is in-memory. Durable storage, access control, authenticated intake, retention governance, backup, external anchoring and trusted timestamping remain deployment responsibilities. The registry does not score AIVSS/CVSS, derive Tough Grades, or determine authority or action outcomes.