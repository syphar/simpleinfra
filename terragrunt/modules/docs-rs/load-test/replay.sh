#!/usr/bin/env bash
# Replay a GoReplay input file against the new prod load balancer.
#
# Usage: [SPEED=200%] ./replay.sh requests.gor [extra gor options]
set -euo pipefail

input=${1:?usage: [SPEED=200%] $0 requests.gor [extra gor options]}
shift
# gor treats the name as a pattern; fail early on a typo.
[[ -r $input ]] || { echo "cannot read $input" >&2; exit 1; }

# Searches are skipped because docs.rs forwards them to the real crates.io.
exec gor --input-file "$input|${SPEED:-100%}" \
    --output-http https://ecs.docs-rs-prod.rust-lang.net \
    --output-http-workers-min 300 --output-http-workers 1500 \
    --output-http-timeout 10s \
    --http-disallow-url '^/releases/search' \
    --stats --output-http-stats \
    "$@"
