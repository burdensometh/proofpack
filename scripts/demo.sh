#!/usr/bin/env sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/demo.sh OUTPUT_DIRECTORY" >&2
  exit 2
fi

output=$1
mkdir -p "$output"
cargo run --quiet -- demo "$output"
cargo run --quiet -- verify "$output/merged.proof" "$output/merged.bytes"
wc -c "$output/merged.bytes"

