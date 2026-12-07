#!/usr/bin/env sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/upgrade-sample.sh OUTPUT_DIRECTORY" >&2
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
} > "$output/object.bin"
cargo run --quiet -- publish "$repo" "$output/object.bin" 512 v1 legacy-sample \
  | tee "$output/publish-v1.txt"
v1_object=$(sed -n 's/.*object=\([^ ]*\).*/\1/p' "$output/publish-v1.txt")
cargo run --quiet -- range "$repo" "$v1_object" 500 700 "$output/range-v1.bin" "$output/range-v1.proof" >/dev/null
cargo run --quiet -- upgrade "$repo" "$v1_object" v2 upgrade-001 \
  | tee "$output/publish-v2.txt"
v2_object=$(sed -n 's/.*object=\([^ ]*\).*/\1/p' "$output/publish-v2.txt")
cargo run --quiet -- range "$repo" "$v2_object" 500 700 "$output/range-v2.bin" "$output/range-v2.proof" >/dev/null
cargo run --quiet -- verify "$output/range-v2.proof" "$output/verified-v2.bin"
cmp "$output/range-v1.bin" "$output/range-v2.bin"
cmp "$output/range-v1.bin" "$output/verified-v2.bin"
cargo run --quiet -- verify "$output/range-v1.proof" "$output/verified-v1.bin"
cmp "$output/range-v1.bin" "$output/verified-v1.bin"
echo "v1=$v1_object"
echo "v2=$v2_object"
