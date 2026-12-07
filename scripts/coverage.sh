#!/usr/bin/env sh
# Cross-replica recoverability coverage demo.
#
# Publishes one object into a primary and two mirrors, then drives the
# `coverage` command through three scenarios:
#   1. every replica healthy          -> single-replica recovery
#   2. complementary per-mirror gaps  -> cross-replica recovery, no data lost
#   3. a chunk missing in every mirror-> a real missing byte range
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/coverage.sh OUTPUT_DIRECTORY" >&2
  exit 2
fi

root=$1
rm -rf "$root"
mkdir -p "$root"
bin="cargo run --quiet --"

# 3200 bytes -> seven 512-byte chunks (last one short).
head -c 3200 /dev/urandom > "$root/object.bin"
for name in primary mirror-a mirror-b; do
  $bin init "$root/$name" >/dev/null
done
$bin publish "$root/primary" "$root/object.bin" 512 v2 req-p >/dev/null
$bin publish "$root/mirror-a" "$root/object.bin" 512 v2 req-a >/dev/null
$bin publish "$root/mirror-b" "$root/object.bin" 512 v2 req-b >/dev/null
object=$(ls "$root/primary/objects" | head -1)

chunk_digest() {
  # $1 = chunk index; print the content digest recorded in the manifest.
  grep '^chunk=' "$root/primary/objects/$object/manifest.ppm" \
    | sed -n "$(( $1 + 1 ))p" | cut -d, -f3
}

remove_from() {
  # $1 = repository, $2 = chunk index
  digest=$(chunk_digest "$2")
  rm -f "$1/chunks/${digest%${digest#??}}/${digest#??}.chunk"
}

echo "== 1. healthy replicas =="
$bin coverage "$root/primary" "$object" "a=$root/mirror-a" "b=$root/mirror-b"

echo
echo "== 2. complementary gaps: mirror-a loses chunk 1, mirror-b loses chunk 3 =="
remove_from "$root/mirror-a" 1
remove_from "$root/mirror-b" 3
$bin coverage "$root/primary" "$object" "a=$root/mirror-a" "b=$root/mirror-b"

echo
echo "== 3. combined gap: tail chunk 5 removed from every mirror =="
remove_from "$root/mirror-a" 5
remove_from "$root/mirror-b" 5
if $bin coverage "$root/primary" "$object" "a=$root/mirror-a" "b=$root/mirror-b"; then
  echo "ERROR: expected a non-zero exit for an unrecoverable range" >&2
  exit 1
else
  echo "coverage correctly reported an unrecoverable range (non-zero exit)"
fi
