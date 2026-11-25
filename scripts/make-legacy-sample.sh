#!/usr/bin/env sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/make-legacy-sample.sh OUTPUT_DIRECTORY" >&2
  exit 2
fi

output=$1
repo="$output/repository"
mkdir -p "$output"
cargo run --quiet -- init "$repo"
{
  i=0
  while [ "$i" -lt 12 ]; do
    cat samples/object.txt
    i=$((i + 1))
  done
} > "$output/object-v1.bin"
cargo run --quiet -- publish "$repo" "$output/object-v1.bin" 512 v1 legacy-sample | tee "$output/publish-v1.txt"
object=$(sed -n 's/.*object=\([^ ]*\).*/\1/p' "$output/publish-v1.txt")
cargo run --quiet -- range "$repo" "$object" 500 700 "$output/range-v1.bin" "$output/range-v1.proof"
cargo run --quiet -- verify "$output/range-v1.proof" "$output/verified-v1.bin"
cmp "$output/range-v1.bin" "$output/verified-v1.bin"

