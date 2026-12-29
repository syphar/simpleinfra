#!/usr/bin/env bash
# Replay a GoReplay input file against the new prod load balancer.
#
# Usage: [SPEED=200%] ./replay.sh requests.gor [extra gor options]
set -euo pipefail

input=${1:?usage: [SPEED=200%] $0 requests.gor [extra gor options]}
shift
# gor treats the name as a pattern; fail early on a typo.
[[ -r $input ]] || { echo "cannot read $input" >&2; exit 1; }

# Each worker holds a connection, so 5000 workers need more open files.
(( $(ulimit -n) > 5100 )) || { echo "ulimit -n is $(ulimit -n), need > 5100 for 5000 workers" >&2; exit 1; }

# kept after the run, next to where it was started
log="$PWD/replay-$(date -u +%Y%m%dT%H%M%SZ).log"
start=$(date -u +%FT%TZ)
start_s=$(date +%s)

# Printed at the end, also after Ctrl-C.
summary() {
    echo
    echo "start: $start  end: $(date -u +%FT%TZ)  (UTC, for Datadog)"
    awk -v secs=$(($(date +%s) - start_s)) -F'[:,]' '
        /^ ?output_http:[0-9]/ {
            n++; sent += $5
            if ($4 > qmax) qmax = $4
            if (n > 1 && (rmin == "" || $6 < rmin)) rmin = $6
            if ($6 > rmax) rmax = $6
            if ($7 > gmax) gmax = $7
            if ($3 > 10) { behind++; if (!first) first = (n - 1) * 5 }
            if ($2 >= 1000) full++
        }
        END {
            if (!n) { print "no stats from gor"; exit }
            printf "sent: %d requests, %.0f/s on average (min %d/s, max %d/s per 5s)\n", sent, sent / (secs > 0 ? secs : 1), rmin, rmax
            printf "max open (goroutines): %d, max queue: %d\n", gmax, qmax
            if (behind) printf "BEHIND SCHEDULE in %d of %d windows, first after ~%ds%s\n", behind, n, first, full ? "; queue was full, gor fell behind for good" : ""
            else print "on schedule: the queue never backed up"
        }' "$log"
    echo "gor output: $log"
}
trap summary EXIT
trap 'exit 130' INT

# Searches are skipped because docs.rs forwards them to the real crates.io.
# tee -i keeps logging when Ctrl-C stops gor.
# gor reads at most read-depth records per 100ms; the default 100 caps it at
# ~1,000 requests per second whatever the speed.
"${GOR:-gor}" --input-file "$input|${SPEED:-100%}" --input-file-read-depth 10000 \
    --output-http https://ecs.docs-rs-prod.rust-lang.net \
    --output-http-workers-min 500 --output-http-workers 5000 \
    --output-http-timeout 10s \
    --http-disallow-url '^/releases/search' \
    --stats --output-http-stats \
    "$@" 2>&1 | tee -i "$log"
