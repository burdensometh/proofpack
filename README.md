# ProofPack

ProofPack is a small immutable-object repository for proof-carrying byte-range reads. A publisher splits local bytes into fixed positional chunks, builds a domain-separated Merkle tree and atomically installs a checksummed manifest. A reader returns the exact requested bytes together with full covering chunks and only the frontier witnesses needed by an independent verifier. Adjacent proofs can be composed without consulting the repository, and a second local repository can be audited by hashing its actual bytes.

The project is intentionally narrower than an object backup or repair service. It does not use content-defined chunking, erasure coding or remote media. Its public result is a verifiable statement about a selected interval under one immutable object identity.

## Build and test

```sh
cargo build
cargo test
```

There are no third-party crate dependencies. `scripts/demo.sh` exercises publish, unaligned range reads, proof composition, independent verification and a healthy mirror. `scripts/make-legacy-sample.sh` creates real v1 material through the legacy publish path. `scripts/workload.sh` provides a repeatable 64 MiB small-range workload and verifies every proof as a separate correctness reference.

## Repository flow

```sh
proofpack init /tmp/proofpack-repo
proofpack publish /tmp/proofpack-repo ./object.bin 65536 v2 upload-001
proofpack range /tmp/proofpack-repo OBJECT_ID 123 4096 range.bin range.proof
proofpack verify range.proof verified.bin
cmp range.bin verified.bin
```

`publish` prints the full object identity. It includes format version, root, object length and chunk size; callers must preserve the full value rather than treating the root digest alone as a format description.

To combine byte-adjacent responses:

```sh
proofpack merge left.proof right.proof joined.proof
proofpack verify joined.proof joined.bin
```

To compare a fully populated local mirror with the primary:

```sh
proofpack audit /tmp/primary /tmp/mirror OBJECT_ID
```

The audit reports missing manifests, malformed manifests, missing chunk files, corrupt chunk bytes and rebuilt-root disagreement separately. It does not repair the replica or hide a primary failure behind a mirror read; the optional fallback API labels the actual source and verifies the returned proof before success.

### Cross-replica recoverability coverage

Counting missing chunks across replicas hides a *combined* gap: two repositories can each miss a different chunk so that neither copy alone can rebuild an object even though the aggregate missing count looks small. The coverage audit instead evaluates every object version under one full identity and reports the minimum recoverable coverage per object version:

```sh
proofpack coverage PRIMARY OBJECT_ID NAME=REPOSITORY [NAME=REPOSITORY ...]
```

Each named repository is probed chunk by chunk against the primary's authoritative manifest (version, root, object length and chunk size — the complete identity, never the root digest alone). A chunk counts only when its stored bytes verify against that manifest's content and leaf digests, so healthy chunks from different repositories can be merged but never across different object versions. The report partitions the object into maximal byte ranges classified as:

- `single-replica` — at least one named repository holds every chunk of the range on its own;
- `cross-replica` — every chunk is healthy somewhere, but no single repository covers the whole range, so chunks must be combined across repositories under the same identity;
- `missing` — at least one chunk of the range is unavailable in every repository.

Per-chunk provenance names the healthy source repository (or repositories) for every chunk, and the summary reports `recoverable_bytes`, `missing_bytes` and the minimum recovered ratio. The command exits non-zero when any byte range is still missing.

The same API (`Engine::recovery_audit` / `RecoveryAuditor`) returns a `RecoveryPlan` that pins a per-replica state fingerprint and one source assignment per chunk. `RecoveryPlan::validate_against` re-probes the repositories and `RecoveryPlan::execute` re-reads and verifies every assigned chunk before building a range proof from the authoritative leaf digests. If any replica's chunk state changes — deletion, corruption, or repair — the fingerprint no longer matches and both validation and execution fail with `ErrorKind::StalePlan`, so an outdated plan can never be presented as current proof. Partial proofs use only the planned chunks; missing chunks elsewhere in the object are never required.

## Durable layout

- `chunks/xx/<digest>.chunk` contains immutable content-addressed bytes.
- `objects/<full-object-id>/manifest.ppm` is installed only after all chunks have been synchronized.
- `receipts/<request>.receipt` binds an idempotency key to the full object identity after publication.
- `staging/` is reserved for recovery tooling; leftover dot-temporary files are unpublished material.

The manifest and proof formats are canonical UTF-8 envelopes with SHA-256 checksums. Chunk content digests use standard SHA-256. v1 leaves and nodes preserve the legacy rule; v2 binds leaf position and byte length, binds internal level and ordering, and uses an explicit unary-node domain for an odd tail. The verifier rejects a wrong version, a wrong object length, missing or surplus witnesses, non-adjacent merges, chunk reordering and range overflow.

## Controlled failures

`Repository::publish_with_fault` exposes deterministic interruptions after a selected chunk or before the manifest rename. These hooks are regular local test seams: they never contain hidden answers, network access or host control. The product tests show that no interrupted attempt becomes listable, already durable chunks are reusable, and a successful retry yields the same immutable identity.
