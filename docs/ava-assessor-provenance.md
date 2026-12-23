# AVA Assessor Provenance and Attestation

**CR-ZTAF-017 reference implementation.** An attestation binds an assessor and issuer claim to one exact AVA snapshot using an Ed25519 signature. The verifier evaluates cryptographic authenticity, configured issuer trust, key validity, and scope authorisation as separate checks.

## Signed envelope

The signed canonical JSON payload contains:
- attestation version;
- exact AVA identifier and canonical artifact hash;
- issuer and key identifiers;
- assessor identifier and organisation, which must match the AVA assessor fields;
- assessment scope;
- timezone-qualified signing timestamp;
- signature algorithm identifier.

The `signature` field itself is excluded from the canonical signed payload. JSON is encoded using sorted keys, compact separators, UTF-8, and no ASCII escaping.

## Trust configuration

An `IssuerTrustStore` is an explicit local trust configuration. Each registered key has an issuer, raw Ed25519 public key (base64), validity interval, authorised assessment scopes, and active/revoked status. Key revocation is immediate in the local verifier. Trust-store governance, secure distribution, rotation, archival validation and trusted timestamping are deployment responsibilities.

## Verification semantics

A successful `verify_attestation` result establishes that:
1. the referenced AVA exists and the attested hash matches its immutable registry snapshot;
2. the Ed25519 signature verifies over the canonical envelope;
3. the key is configured as active and belongs to the stated issuer;
4. the signing time falls within the configured key validity interval;
5. the key is authorised for the stated assessment scope;
6. assessor identifier and organisation match the AVA assessor fields.

This is provenance verification under the supplied trust configuration. It does not independently prove that a human identity claim is true, that the issuer's governance is sound, or that the assessment findings are factually correct. The trust configuration is the trust anchor and must be governed outside this reference module.

A verified attestation is not an AVA admissibility decision, currency assertion, runtime permit, authority grant, vulnerability score, or Tough Grade. Runtime policy must separately decide whether the AVA is suitable for the action and decision class.

## Operational limits

The reference module verifies Ed25519 signatures using the `cryptography` package. Private-key generation, custody, HSM/KMS integration, certificate-path validation, revocation distribution, trusted timestamping, durable trust-store governance, and authenticated network intake are not implemented here. Never place private keys in AVA artifacts, source control, or the trust store.
