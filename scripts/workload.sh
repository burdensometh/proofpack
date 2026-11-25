#!/usr/bin/env sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/workload.sh OUTPUT_DIRECTORY" >&2
  exit 2
fi

output=$1
repo="$output/repository"
mkdir -p "$output"
dd if=/dev/zero of="$output/object-64m.bin" bs=1M count=64 status=none
cargo run --release --quiet -- init "$repo"
cargo run --release --quiet -- publish "$repo" "$output/object-64m.bin" 65536 v2 workload | tee "$output/publish.txt"
object=$(sed -n 's/.*object=\([^ ]*\).*/\1/p' "$output/publish.txt")
start=$(date +%s)
i=0
while [ "$i" -lt 32 ]; do
  offset=$((i * 1048576 + 123))
  cargo run --release --quiet -- range "$repo" "$object" "$offset" 4096 "$output/range-$i.bin" "$output/range-$i.proof" >/dev/null
  cargo run --release --quiet -- verify "$output/range-$i.proof" >/dev/null
  i=$((i + 1))
done
end=$(date +%s)
echo "object_bytes=67108864 ranges=32 range_bytes=4096 elapsed_seconds=$((end - start))"

