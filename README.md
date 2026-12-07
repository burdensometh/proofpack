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
cmp left.bin right.bin  # joined.bin is the concatenation of both ranges
```

## Multi-range packs

One request may name several intervals of the same object — disjoint, unaligned
or overlapping. `proofpack ranges` returns a single **multi-range pack**: the
intervals keep their requested order and exact boundaries as separate segment
byte results, the full chunk evidence for the *union* of touched chunks is
carried once (a chunk shared by overlapping intervals is not duplicated), and
one merged minimal frontier witnesses the whole sparse leaf set instead of
repeating upper-layer nodes per segment.

```sh
# SPEC is ascending OFFSET:LENGTH pairs separated by commas.
proofpack ranges /tmp/proofpack-repo OBJECT_ID 509:100,560:60,3000:200 \
  /tmp/multi.proof /tmp/multi-segments
proofpack verify-pack /tmp/multi.proof /tmp/multi-verified
# /tmp/multi-verified/segment-0000.bin ... segment-0002.bin hold each exact slice
```

The library entry points are `proofpack::proof::build_multi_range_proof`
(accepts `&[RangeRequest]` or `&[(u64, u64)]`),
`proofpack::proof::verify_multi_range_proof`, and
`proofpack::proof::merge_range_proofs` for composing several independent
single-range proofs — including non-adjacent and overlapping ones — into one
pack. The canonical envelope is `proofpack::format::{encode,decode}_multi_range_proof`
(header `PROOFPACK-MULTI-RANGE-PROOF`, SHA-256 checksummed like the single-range
envelope). `Engine::read_ranges` / `Engine::read_multi_range` serve the
repository path and `MultiRangeResponse::verify` binds each request to its
segment.

A multi-range verifier rebuilds the root from object identity, the ordered
segments, the deduplicated chunks and the merged witnesses alone. It rejects:

- segments outside the object, zero lengths or boundaries that do not match
  the carried segment bytes;
- segments presented out of canonical ascending `(offset, length)` order
  (range reordering), both at the struct level and inside a re-sealed envelope;
- chunk evidence whose index set is not exactly the union of the declared
  segment spans — a missing required chunk is an undeclared hole, an extra
  chunk is surplus block evidence;
- duplicate or out-of-shape witness positions and any witness not consumed
  while folding to the root (surplus witnesses);
- segment bytes that disagree with the shared chunk evidence at the declared
  boundaries, chunk tampering (root mismatch) and envelope checksum damage.

`scripts/multi-range-demo.sh OUTPUT_DIR` exercises the CLI, byte-exact segment
comparison and tamper rejection end to end.

To compare a fully populated local mirror with the primary:

```sh
proofpack audit /tmp/primary /tmp/mirror OBJECT_ID
```

The audit reports missing manifests, malformed manifests, missing chunk files, corrupt chunk bytes and rebuilt-root disagreement separately. It does not repair the replica or hide a primary failure behind a mirror read; the optional fallback API labels the actual source and verifies the returned proof before success.

## Durable layout

- `chunks/xx/<digest>.chunk` contains immutable content-addressed bytes.
- `objects/<full-object-id>/manifest.ppm` is installed only after all chunks have been synchronized.
- `receipts/<request>.receipt` binds an idempotency key to the full object identity after publication.
- `staging/` is reserved for recovery tooling; leftover dot-temporary files are unpublished material.

The manifest and proof formats are canonical UTF-8 envelopes with SHA-256 checksums. Chunk content digests use standard SHA-256. v1 leaves and nodes preserve the legacy rule; v2 binds leaf position and byte length, binds internal level and ordering, and uses an explicit unary-node domain for an odd tail. The verifier rejects a wrong version, a wrong object length, missing or surplus witnesses, non-adjacent merges, chunk reordering and range overflow.

## Controlled failures

`Repository::publish_with_fault` exposes deterministic interruptions after a selected chunk or before the manifest rename. These hooks are regular local test seams: they never contain hidden answers, network access or host control. The product tests show that no interrupted attempt becomes listable, already durable chunks are reusable, and a successful retry yields the same immutable identity.
