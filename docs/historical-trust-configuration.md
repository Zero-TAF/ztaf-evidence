# Historical Trust Configuration and Provenance Audit

**CR-ZTAF-019 and CR-ZTAF-021 reference implementation.** This profile adds immutable snapshots of issuer trust configuration and an append-only ledger so a provenance verification can identify the exact trust basis used at the time of verification.

## Trust configuration snapshots

`IssuerTrustStore.export()` emits a canonical public-key configuration containing:
- issuer and key identifiers;
- base64 raw Ed25519 public keys;
- key validity interval;
- authorised assessment scopes;
- key status (`active` or `revoked`).

Keys are ordered by `key_id`. `fingerprint()` computes a SHA-256 content fingerprint over canonical JSON. Private keys are never exported.

The snapshot is a record of configured trust, not proof that an issuer is legitimate or that the key was securely provisioned.

## Append-only trust ledger

`TrustConfigurationLedger.append(trust_store, observed_at, reason)` records a complete trust snapshot as a new immutable ledger entry. Each entry includes:
- sequence and deterministic snapshot identifier;
- declared observation time and reason;
- complete trust snapshot and its content hash;
- previous entry hash and current entry hash.

Duplicate snapshot content is rejected. Key rotation and revocation are represented by subsequent snapshots, not mutation of earlier entries. For example, an active-key snapshot remains available after a later snapshot records the same key as revoked.

`TrustConfigurationLedger.export()` returns the entries and a checkable head. `verify_export()` verifies snapshot structure, canonical ordering, snapshot hashes, unique snapshots, entry hashes, sequence, chain links and export head. The schema is `schemas/trust-configuration-ledger-export.schema.json`.

## Binding verification results to trust history

`verify_attestation()` now returns `trust_configuration_hash`, the fingerprint of the exact trust-store configuration used for that verification. A caller can resolve this fingerprint to a snapshot in the exported trust ledger and retain the ledger entry identifier and hash alongside the verification result.

The normative decision-record model (ZT-NM-EVD-9) and reference runtime now support historical trust binding when operator policy requires it. The decision record carries the trust snapshot identifier, trust-configuration fingerprint, trust-ledger entry hash, observation assertion and `verified_under_recorded_trust` status. The evidence store validates the complete reference structure and binds it into the decision-record hash; the independent conformance audit resolves it against a separately supplied, integrity-verified trust-ledger export. The signed envelope and trust-ledger export remain separately retained evidence artifacts.

## Historical trust is not current trust

Three questions must remain distinct:

1. **Historical verification:** Did the signature verify under the exact trust configuration recorded as used at verification time?
2. **Current trust:** Is the issuer/key trusted under the currently published trust configuration?
3. **Continued-use admissibility:** Should a decision or action continue to rely on the assessment now, considering later revocation, reassessment signals and policy?

A later revocation does not rewrite a previously recorded trust snapshot, invalidate its content hash, or retroactively alter a historical decision record. It does create a current trust-state change that can trigger review of continued use. This ledger alone does not decide that review outcome.

## Limits and deployment requirements

The ledger is an in-memory reference implementation. Its hash chain detects internal alteration but does not prevent an operator from rewriting the entire ledger. The `observed_at` value is supplied by the caller and is not a trusted timestamp. For production assurance, deployments need durable append-only storage, independent external anchoring, authenticated trust-configuration publication, trusted timestamps, controlled key custody, rotation and revocation governance, and access-controlled audit retrieval.

A trust snapshot records public trust material only. It must never contain private keys, secrets, credentials or other key-custody material.
