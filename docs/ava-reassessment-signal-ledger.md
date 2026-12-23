# AVA Reassessment Signal Ledger

**CR-ZTAF-016 reference implementation.** This module records signals that require revalidation of continued use of an exact AVA snapshot. It does not modify AVA artifacts, decision records, or the assessment registry.

## Signal contract

Each event binds:
- a unique `signal_id`;
- exact `ava_id` and canonical `ava_hash`;
- a non-empty `trigger_type` describing the observed reassessment condition;
- `observed_at` and `source_ref`;
- optional evidence digest and source-specific context.

The ledger rejects unknown AVA identifiers, hash mismatches and duplicate signal identifiers. Events are append-only, hash-chained, exportable and independently verifiable.

## Semantics

A recorded signal for an exact AVA snapshot reports `reassessment_required`. This is a revalidation signal, not a vulnerability finding, score, Tough Grade, authority decision, or automatic permit/deny result.

`no_reassessment_signal_recorded` means only that this ledger contains no signal for that exact snapshot. It MUST NOT be interpreted as current, safe, complete, admissible, or approved. Currency and admissibility remain governed by the AVA's own currency declaration and operator policy.

A signal does not rewrite the AVA's currency field or lifecycle status. It does not alter decision records that previously referenced the snapshot. A subsequent assessment is a new immutable AVA with a new identifier and hash; its decision-time use must be evaluated independently. Implementations should preserve the link from the new AVA to the snapshot it supersedes.

## Security boundary

The reference ledger verifies content integrity and exact snapshot binding only. It does not authenticate the signal producer, prove the truth of the source event, validate timestamps, resolve source references, or provide durable storage. Production deployments must authenticate and authorise signal producers, validate evidence references, protect ledger storage, and define policy for signal ingestion and revalidation workflow.

The ledger intentionally does not clear or delete signals. Resolution is evidenced through a new assessment and policy evaluation, not by mutating the historical signal.
