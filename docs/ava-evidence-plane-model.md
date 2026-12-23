# AVA Evidence-Plane Model

**CR-ZTAF-012 evidence tranche.** This document defines the evidence-plane handling model for the normative Agentic Vulnerability Assessment (AVA) artifact. The AVA field contract is owned by [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec/blob/main/docs/zt-agentic-vulnerability-assessment-specification-scope.md) and its JSON Schema. This repository implements a reference in-memory registry; it does not implement a production intake service, scanner, AIVSS scorer, or decision policy engine.

## 1. Evidence classes and ownership

The evidence plane retains two distinct evidence classes:

1. **Decision records**, appended to the decision-record chain and bound to the mandate and action evaluation.
2. **Assessment artifacts**, submitted through the evidence-plane assessment intake and retained as immutable AVA snapshots.

An AVA is not a decision record and MUST NOT be inserted into the decision-record hash chain as though it were a decision. The assessment registry maintains AVA content integrity and lifecycle references independently. A decision record binds an AVA by its stable identifier and canonical artifact hash.

External assessors submit artifacts to the evidence-plane intake boundary. The evidence-plane service validates the artifact and computes or verifies its canonical content hash before retaining it. External submitters do not receive direct write access to the underlying evidence stores. The reference registry is in-memory and is not a production access-control boundary.

## 2. Canonical integrity

The AVA `artifact_hash` is `zt-sha256:` followed by the SHA-256 digest of canonical JSON (UTF-8, sorted object keys, compact separators, non-ASCII preserved) after excluding only the `artifact_hash` property. Source-native assessment payloads remain part of the canonical artifact and therefore part of its integrity commitment.

The registry computes the hash when it is absent. If a supplied hash differs from the computed value, intake rejects the artifact. The registry never rewrites source-native assessment values to make them fit a local scoring model.

## 3. Intake validation

The reference registry checks the minimum structural invariants needed to retain a usable AVA:

- required artifact identity, lifecycle, assessment-state, vulnerability, component, method, evidence, assessor, timestamp, currency, mitigation, residual-exposure and reassessment fields are present;
- at least one affected component and one method assessment are present;
- component references and versions are non-empty;
- method identity, version, source reference and source result are present;
- lifecycle, assessment-state, currency, mitigation-claim and mitigation-verification values are within the normative enumerations;
- the artifact hash is correct;
- the AVA identifier is not already registered; and
- each declared supersession target already exists.

This reference validation is intentionally not a replacement for full JSON Schema validation, assessor authentication, signature verification, source truth assessment, malware scanning, or production policy checks. Those require a hardened intake service and deployment-specific trust configuration.

## 4. Lifecycle and immutability

The registry accepts an AVA as a new immutable snapshot. A later assessment is a new artifact with a new identifier and hash. Supersession is expressed by the new artifact's `supersedes` references; the old artifact is not modified in place. Withdrawal is likewise represented as a new lifecycle event/artifact in a production event model; the reference registry retains the submitted AVA's declared lifecycle status and does not erase historical content.

A superseded or withdrawn AVA remains retrievable and verifiable. It MUST NOT be used as current evidence where policy requires an active assessment. A registry export includes artifacts and a head containing count, last artifact hash, and a deterministic Merkle root over artifact hashes, allowing independent verification of the exported snapshot.

## 5. Decision-record linkage

When an assessment is consulted, the decision record records `ava_id`, `ava_hash`, affected component references, assessment state, and currency status. The record binds the exact AVA snapshot considered; it MUST NOT use a mutable alias such as "latest". The complete AVA remains separately retained.

## 6. Security and operational limits

The in-memory reference registry demonstrates content integrity and append-only semantics only. It does not establish assessor identity, signature authenticity, vulnerability truth, component ownership, or current exploitability. Production deployments MUST place intake behind an authenticated and authorised service, verify provenance according to their trust policy, validate the normative schema, preserve rejected-submission outcomes, enforce storage access separation, and monitor reassessment triggers.

The registry MUST NOT calculate CVSS or AIVSS, transform Agentic U, coerce unknown (`X`) to a low value, infer an Agentic Effect Class, or generate a local residual-severity score.
