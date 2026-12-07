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

## Verifiable range diff between object versions

When a distributor replaces a primary replica, two object versions can be compared by logical range without downloading either full object.  Both complete roots are pinned in the diff envelope, unchanged spans are skipped through Merkle witnesses, tail growth and shrinkage are reported separately, and any span whose bytes cannot be anchored is honestly labelled `unknown` rather than guessed.

```sh
# Objects may live in one repository or in two different repositories.
proofpack diff /tmp/primary OLD_OBJECT_ID /tmp/primary NEW_OBJECT_ID change.diff
proofpack diff-verify change.diff
```

The envelope embeds both full object identities (format version, root, object length and chunk size).  The independent verifier reconstructs each side's pinned root from the carried node digests and frontier witnesses, so it never opens a repository.  Its rules are deliberately conservative:

- A node counts as equal only at the **same `(level, index)` position covering the same leaf span**.  An identical digest appearing at a different position is never treated as the same range; under v2 the leaf digest additionally binds the position and byte length.
- An equal internal node becomes one `unchanged` tile carrying only the node digest plus witnesses, so the bytes underneath are not fetched.
- Leaves present on only one side are emitted as separate `added` / `removed` tiles past the shared leaf prefix.
- A shared leaf whose chunk bytes are missing on either side is `unknown`, with whichever one-sided evidence still anchors; a tail leaf missing on its only owning side is a zero-anchor `unknown`.  The verifier rejects any `changed`/`unchanged` claim that the anchored evidence does not support, and rejects a tampered envelope through its SHA-256 checksum and root reconstruction.
- The tiles always partition the union of both leaf ranges without gaps or overlaps, so the consumer can prove every logical position was accounted for.

The library entry points are `Engine::diff_objects` / `Engine::diff_objects_against`, the pure planner `proofpack::plan_diff`, and the repository-free `proofpack::verify_diff` with the canonical `encode_diff` / `decode_diff` envelopes.


## Durable layout

- `chunks/xx/<digest>.chunk` contains immutable content-addressed bytes.
- `objects/<full-object-id>/manifest.ppm` is installed only after all chunks have been synchronized.
- `receipts/<request>.receipt` binds an idempotency key to the full object identity after publication.
- `staging/` is reserved for recovery tooling; leftover dot-temporary files are unpublished material.

The manifest and proof formats are canonical UTF-8 envelopes with SHA-256 checksums. Chunk content digests use standard SHA-256. v1 leaves and nodes preserve the legacy rule; v2 binds leaf position and byte length, binds internal level and ordering, and uses an explicit unary-node domain for an odd tail. The verifier rejects a wrong version, a wrong object length, missing or surplus witnesses, non-adjacent merges, chunk reordering and range overflow.

## Controlled failures

`Repository::publish_with_fault` exposes deterministic interruptions after a selected chunk or before the manifest rename. These hooks are regular local test seams: they never contain hidden answers, network access or host control. The product tests show that no interrupted attempt becomes listable, already durable chunks are reusable, and a successful retry yields the same immutable identity.
