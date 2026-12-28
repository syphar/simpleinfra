# Load test

Replays legacy docs.rs nginx access logs against the new load balancer with
[GoReplay](https://github.com/buger/goreplay) (`gor`, tested with 1.3.3). The
legacy nginx only sees what Fastly passes to the origin, so the replay
reproduces the origin load 1:1. Only GET and HEAD requests are replayed, since
the log has no request bodies.

## Before running

- The new environment has the full prod database, S3 is in sync, and the
  build queue and builds are locked.
- Once the load balancer only accepts Fastly (`restrict_ingress_to_fastly`,
  `require_origin_auth`), allow the `gor` machine's IP and add
  `--http-set-header "x-origin-auth: <value>"`.
- Run `gor` in the load balancer's region, so client latency stays small.

## Run

```sh
# one record per request, timestamps taken from the log; .gz files work too,
# pass them oldest first
./nginx-to-gor.py access.log access.log.2.gz > requests.gor

# replay at 2x speed ("|100%" is real time)
gor --input-file 'requests.gor|200%' \
    --output-http https://ecs.docs-rs-prod.rust-lang.net \
    --output-http-timeout 120s \
    --stats --output-http-stats
```

- `gor` replaces the Host header with the `--output-http` host, which is
  what the load balancer's listener rule expects.
- `--stats --output-http-stats` prints, every 5s, the output queue (latest,
  mean, max), requests sent, requests per second and goroutines. A growing
  queue means the origin can't keep up. Both flags are needed. There are no
  latencies or status codes here; take those from Datadog.
- For lag, latencies and status codes, add `--output-http-track-response
  --middleware "./replay-stats.py 200"` (same speed as the input). See
  `replay-stats.py` for its output. It gets every response body through a
  pipe, so watch its CPU at high rates.
- `--input-file-dry-run` prints the record count and replay duration without
  sending anything. `--input-file-loop` repeats the file.
- `|100%` replays at the log's own pace, gaps included. Don't pass
  `--input-file-max-wait`, which shortens gaps.
- `gor` sleeps from one record to the next and never catches up, so any delay
  adds up. `replay-stats.py` shows it as `lag`. nginx logs whole seconds; the
  converter spreads each second's requests over 10 slots, which kept a local
  500 rps replay on schedule (one slot per request fell ~3% behind).

## Shorter runs

`gor` has `--exit-after <duration>` for a fixed duration, but no request
count limit. For a count or a time window, convert only part of the log:

```sh
# replay for 30 minutes, then stop
gor --input-file 'requests.gor|100%' --exit-after 30m ...

# the first 100k requests
zcat access.log.2.gz | head -n 100000 | ./nginx-to-gor.py /dev/stdin > first-100k.gor

# one hour of the log, e.g. 14:00-14:59 UTC
zcat access.log.2.gz | grep -F '[25/Dec/2026:14:' | ./nginx-to-gor.py /dev/stdin > hour.gor
```

Start at 1x with a peak hour, then raise the speed to find the headroom.
Watch APM latency and errors, load balancer 5xx and target response time,
ECS CPU and memory, and RDS CPU and connections in Datadog. Compare latencies
with the legacy `$request_time` field. Check that the machine running `gor`
isn't the bottleneck.

Test the converter with `python3 -m unittest test_nginx_to_gor.py`.
