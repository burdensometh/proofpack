#!/usr/bin/env sh
set -eu

# Exercises the multi-range pack feature: one request for several ascending,
# partly overlapping intervals; one merged witness set; chunk evidence shipped
# once for the union; per-segment bytes verified against the source object;
# and a tampered envelope rejected.

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/multi-range-demo.sh OUTPUT_DIRECTORY" >&2
  exit 2
fi

output=$1
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(dirname -- "$script_dir")
cd "$repo_root"

repo="$output/repository"
object_file="$output/object-multi.bin"
mkdir -p "$output"

# Repeat the checked-in 400-byte sample to make a 120000-byte object with
# many 512-byte chunks (the content-addressed store reuses repeated blocks).
i=0
: > "$object_file"
while [ "$i" -lt 300 ]; do
  cat samples/object.txt >> "$object_file"
  i=$((i + 1))
done

cargo run --quiet -- init "$repo"
cargo run --quiet -- publish "$repo" "$object_file" 512 v2 multi-demo | tee "$output/publish.txt"
object=$(sed -n 's/.*object=\([^ ]*\).*/\1/p' "$output/publish.txt")

# Intervals must be in ascending positional order.  The first two overlap on
# chunk 1 ([509,609) and [560,620)); the third is far away.
spec="509:100,560:60,3000:200"
cargo run --quiet -- ranges "$repo" "$object" "$spec" \
  "$output/multi.proof" "$output/segments" | tee "$output/ranges.txt"
cargo run --quiet -- verify-pack "$output/multi.proof" "$output/verified" | tee "$output/verify.txt"

i=0
for pair in "509 100" "560 60" "3000 200"; do
  set -- $pair
  offset=$1
  length=$2
  dd if="$object_file" bs=1 skip="$offset" count="$length" of="$output/expected-$i.bin" 2>/dev/null
  cmp "$output/expected-$i.bin" "$output/segments/segment-000$i.bin"
  cmp "$output/expected-$i.bin" "$output/verified/segment-000$i.bin"
  echo "segment-$i [${offset},$((offset + length))) matches source bytes"
  i=$((i + 1))
done

# Flip a body byte while preserving file structure; the checksum (or UTF-8)
# validation must reject the altered pack.
cp "$output/multi.proof" "$output/tampered.proof"
printf 'Z' | dd of="$output/tampered.proof" bs=1 seek=400 conv=notrunc 2>/dev/null
if cargo run --quiet -- verify-pack "$output/tampered.proof" >/dev/null 2>"$output/tampered.err"; then
  echo "ERROR: tampered multi-range pack was accepted" >&2
  exit 1
fi
echo "tampered pack rejected: $(head -n 1 "$output/tampered.err")"
echo "MULTI_RANGE_DEMO_OK $output/multi.proof"
