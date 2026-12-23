# Operational Evidence Retention Adapter

**CR-ZTAF-026.** This reference API executes the operational checks that sit between the CR-ZTAF-025 retention package and a deployment's actual storage/checkpoint providers.

## Adapter contract

A provider integration implements `ImmutableStorageAdapter`:
- `put_immutable(object_key, payload, retention_until) -> object_ref`;
- `read_object(object_ref) -> bytes`;
- `retention_evidence(object_ref) -> provider receipt`;
- `list_replicas(object_ref) -> [{replica_ref, receipt}]`;
- `read_replica(replica_ref) -> bytes`.

A separate `LatestCheckpointProvider` implements `get_latest_checkpoint(scope)`, returning a scope, package hash, monotonically assigned provider sequence and provider receipt. The checkpoint service must be independent of the storage operator's rollback domain.

## Execution

`RetentionAdapterConformance.execute(...)`:
1. verifies the complete CR-025 package before writing;
2. writes its canonical bytes using the immutable-write operation;
3. reads the exact object version back and compares byte-for-byte and by package hash;
4. obtains provider evidence binding provider, object reference, package hash and retention expiry;
5. enumerates the declared replicas, reads each replica directly and verifies exact bytes/hash;
6. validates each replica's provider receipt;
7. obtains the latest checkpoint independently and verifies that its scope and package hash match the retained package; and
8. emits a hash-bound operational evidence record.

The storage receipt verifier must validate provider authenticity and that the receipt attests the requested object reference, exact package hash, immutable/WORM retention mode and retention expiry. The replica verifier must validate provider identity, replica reference, parent object and package hash. The checkpoint verifier must validate provider authenticity, scope, package hash, sequence, the provider's assertion that this is the latest checkpoint, and that the checkpoint service is outside the storage provider's rollback domain. The verifier receives `independent_of_provider_id` as part of the evidence it must validate.

`verify_record(...)` rechecks the operation record hash, exact CR-025 package identity and all provider receipts through independently configured verifier callbacks. The verifier mappings are keyed by provider ID; missing verifiers fail closed.

## Assurance boundary

This library does not include a cloud-vendor SDK, credentials, a production object-store implementation, or a transparency-service client. A provider adapter is not conformant merely because it implements the Python protocol: the receipt verifiers must validate provider-native cryptographic evidence and policy claims. The runner's byte comparisons demonstrate read-back and replica equality at execution time; provider receipts and independently protected audit records are needed to substantiate those observations later.

The reference tests use an in-memory fake adapter solely as a deterministic test double. They do not establish durability, object lock, geographic separation, disaster-recovery objectives or real provider conformance. Retention expiry is a caller-requested policy value; trusted time is not inferred from local clocks.
