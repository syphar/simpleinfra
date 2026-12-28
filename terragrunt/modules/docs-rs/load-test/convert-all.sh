#!/usr/bin/env bash
# Convert rotated nginx logs to gzipped gor files next to them:
# access.log.3.gz -> access.log.3.gor.gz. Existing outputs are skipped.
#
# Usage: convert-all.sh access.log.*.gz
# Needs cargo and crabz (`cargo install crabz`).
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "usage: $0 access.log.*.gz" >&2
    exit 1
fi

manifest="$(dirname "$0")/nginx-to-gor/Cargo.toml"
cargo build --release -q --manifest-path "$manifest"

for log in "$@"; do
    [[ "$log" == *.gor.gz ]] && continue # the glob also matches earlier outputs
    out="${log%.gz}.gor.gz"
    if [[ -e "$out" ]]; then
        echo "$out exists, skipping" >&2
        continue
    fi
    echo "$log -> $out" >&2
    # decompress in its own process: about 2x faster than reading the .gz inline
    crabz -Q -d "$log" \
        | cargo run --release -q --manifest-path "$manifest" -- /dev/stdin \
        | crabz -Q -l 1 > "$out.tmp"
    mv "$out.tmp" "$out"
done
