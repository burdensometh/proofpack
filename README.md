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

## Streaming publication

For objects whose bytes arrive from a non-rewindable long stream (a pipe, socket or slow feed) and must not be assembled whole in memory, use the streaming entry instead of reading the file first:

```sh
proofpack init /tmp/proofpack-repo
proofpack publish-stream /tmp/proofpack-repo ./object.bin 65536 v2 upload-stream-001
cat ./object.bin | proofpack publish-stream /tmp/proofpack-repo - 65536 v2 upload-stream-001
```

The library equivalent is `Engine::publish_stream(request_id, reader, chunk_size, version)` (with `publish_stream_with_fault` for the deterministic seams), where `reader: impl std::io::Read`; `proofpack::publish_stream(&repository, ...)` and `Repository::publish_stream(...)` are free-function/repository delegates. The publisher keeps only one fixed chunk-sized block plus the compact Merkle frontier and the manifest's per-chunk records: it reads a block, hashes and durably stores it through the same temp-file-plus-fsync-rename path as `publish`, and appends the block's leaf digest to a `RootAccumulator`. At clean EOF the counted length and accumulated root become a manifest, and `Manifest::validate` rebuilds the canonical tree to prove the incremental root agrees. Only then are the manifest rename and the request receipt issued.

A mid-stream read error, an injected interruption or a process restart therefore leaves no listable object and no receipt — only unpublished content-addressed blocks. A retry supplies a fresh stream over the same source; every durable block is read back, checksum-verified and counted as `reused`, so recovery rewrites nothing. The streamed identity is identical to the `publish_bytes` entry for empty input (one zero-length logical chunk), a short final tail and an input whose length is an exact multiple of the chunk size. The CLI exposes the same interruption seams with `--fault=after-chunk=N` and `--fault=before-manifest-rename`; `tests/agent_streaming_contract.rs` pins the identity, bounded-buffer, recovery and CLI contracts.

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
- `staging/` is reserved for recovery tooling; leftover dot-temporary files are unpublished material.

The manifest and proof formats are canonical UTF-8 envelopes with SHA-256 checksums. Chunk content digests use standard SHA-256. v1 leaves and nodes preserve the legacy rule; v2 binds leaf position and byte length, binds internal level and ordering, and uses an explicit unary-node domain for an odd tail. The verifier rejects a wrong version, a wrong object length, missing or surplus witnesses, non-adjacent merges, chunk reordering and range overflow.

## Controlled failures

`Repository::publish_with_fault` exposes deterministic interruptions after a selected chunk or before the manifest rename. These hooks are regular local test seams: they never contain hidden answers, network access or host control. The product tests show that no interrupted attempt becomes listable, already durable chunks are reusable, and a successful retry yields the same immutable identity. The streaming publisher exposes the same two seams through `Engine::publish_stream_with_fault` and the `publish-stream --fault=...` flag; real stream read errors follow the same no-visible-object rule, and the restart test reopens the repository between the failed attempt and the retry.
