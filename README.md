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

## Durable layout

- `chunks/xx/<digest>.chunk` contains immutable content-addressed bytes.
- `objects/<full-object-id>/manifest.ppm` is installed only after all chunks have been synchronized.
- `receipts/<request>.receipt` binds an idempotency key to the full object identity after publication.
- `read-receipts/<request>.readreceipt` is the independent, checksummed progress receipt for a named resumable range read. It binds the read name to the full object identity and exact request interval, and records only the contiguous prefix of blocks whose chunks were actually read and verified, with the last complete byte frontier and each completed block's content digest.
- `staging/` is reserved for recovery tooling; leftover dot-temporary files are unpublished material.

The manifest and proof formats are canonical UTF-8 envelopes with SHA-256 checksums. Chunk content digests use standard SHA-256. v1 leaves and nodes preserve the legacy rule; v2 binds leaf position and byte length, binds internal level and ordering, and uses an explicit unary-node domain for an odd tail. The verifier rejects a wrong version, a wrong object length, missing or surplus witnesses, non-adjacent merges, chunk reordering and range overflow.

## Interrupted reads and independent receipts

A client receiving a set of range proofs may abandon one request and retry it later. Named range reads therefore have a receipt lifecycle of their own, independent of the publication idempotency receipt.

- `Engine::read_named_range(request_id, object, offset, length)` and the lower-level `RangeReader::open_named_session` / `RangeReadSession::next_block` walk the range plan one slice at a time. Each block's backing chunk is read and verified against the manifest before the receipt advances, and the new frontier is atomically persisted after every complete block.
- Cancellation (`RangeReadSession::cancel`) or the deterministic `ReadFault::AfterBlock(n)` seam returns `ErrorKind::ReadInterrupted` after recording the last complete byte frontier with status `interrupted`. Consuming the session releases its read state; each per-chunk buffer is released when its block call returns.
- A same-name retry loads the historical receipt and can continue only when its full `ObjectId` (format version, root, object length and chunk size) and its `RangeRequest` (offset and length) match exactly. Any mismatch returns `ErrorKind::AlreadyExists` and leaves the previous receipt unchanged.
- The receipt becomes `complete` only after every planned block is committed **and** the assembled range passes the same independent proof verification as an ordinary `range` read. Waiting or unsent blocks are never marked successful: receipt progress is validated as an exact prefix of the slice plan, the frontier must equal the recorded block bytes, the envelope carries a SHA-256 checksum, and on resume every historical block digest is re-bound to the authoritative manifest.

The CLI exposes the same flow and inspection:

```sh
proofpack range-resume /tmp/proofpack-repo OBJECT_ID 123 4096 read-job-7 range.bin range.proof
proofpack read-receipt /tmp/proofpack-repo read-job-7
```

`tests/read_receipts.rs` exercises completion receipts, interruption frontiers at every block boundary, incremental multi-fault resumes, same-name binding conflicts, checksum/digest forgery rejection, explicit session cancellation, v1 binding and isolation when one request in a set is abandoned.

## Controlled failures

`Repository::publish_with_fault` exposes deterministic interruptions after a selected chunk or before the manifest rename. These hooks are regular local test seams: they never contain hidden answers, network access or host control. The product tests show that no interrupted attempt becomes listable, already durable chunks are reusable, and a successful retry yields the same immutable identity.

`ReadFault::AfterBlock(n)` is the analogous seam for receipted reads: it abandons a named read after `n` complete verified blocks, leaves the last complete byte frontier in `read-receipts/`, and a same-name retry continues the same object version and request interval to a fully verified result.
