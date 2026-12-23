# AVA Evidence Registry Anchoring

**CR-ZTAF-024 reference profile.** This document defines how the exact AVA assessment registry, signed-attestation artifact registry and issuer-trust configuration ledger exports are bound into one canonical manifest for external anchoring.

## Manifest construction

`EvidenceAnchorManifest.build` first verifies each registry export using its owning verifier. It then records the SHA-256 content hash and artifact count for each complete export and computes a canonical manifest hash. The manifest's `created_at` is a timezone-qualified caller assertion. It is not trusted time.

The manifest binds exact export bytes as represented by canonical JSON. A verifier must obtain the retained exports, independently verify each export, rebuild the manifest and compare the complete result. A mismatch fails verification.

## External receipt intake

`AnchorReceiptLedger.append` accepts a provider identifier, statement reference, manifest hash and opaque provider receipt. It requires a provider-specific verifier callback to accept the receipt before the entry can be appended. The ledger retains the receipt hash and a local hash-chain entry.

The callback is responsible for provider-specific cryptographic validation, including:
- receipt authenticity and issuer/service identity;
- statement reference and manifest digest correspondence;
- inclusion or registration proof validity;
- service timestamp authenticity and applicable freshness policy.

The generic library does not implement SCITT wire formats, COSE receipt parsing, RFC 3161 timestamp validation or any provider's API. A receipt marked verified means only that the configured callback returned an affirmative result; the deployment must identify and govern that verifier.

## Assurance distinctions

| Property | What establishes it | What it does not establish |
|---|---|---|
| Registry integrity | Owning registry's export verifier | Durable storage or external time |
| Manifest binding | Canonical hashes of exact registry exports | External publication |
| Receipt retention | Append-only receipt ledger and hash chain | Validity of provider proof without re-verification |
| External anchoring | Provider-specific receipt verifier | Local availability of the anchored exports |
| Trusted time | Authenticated time evidence validated under declared provider policy | Truth of the underlying assessment |

External anchoring is not a backup. Deployments must retain registry exports and receipts in durable storage, protect signing and verifier configuration, and make the relevant material available to independent relying parties. A local hash chain cannot prevent wholesale replacement of the entire ledger; external anchoring is intended to provide an independent checkpoint.

## API outline

- `EvidenceAnchorManifest.build(...)` builds a manifest from the three integrity-verified exports.
- `EvidenceAnchorManifest.verify(...)` rebuilds and checks a manifest against independently supplied exports.
- `AnchorReceiptLedger.append(..., verifier=...)` records a receipt only after provider-specific verification succeeds.
- `AnchorReceiptLedger.verify_export(...)` verifies local receipt-ledger structure, hashes, links and head. It does not re-run the external provider verifier.

## Operational boundary

The reference implementation is in-memory. It does not provide object-lock/WORM storage, backup, replication, key management, network submission, SCITT protocol bindings, trusted timestamping, provider discovery or service availability monitoring. These are deployment responsibilities. A failed or unavailable anchor must not delete or mutate the underlying evidence; it degrades the independence claim according to the applicable Tough Grade profile.
